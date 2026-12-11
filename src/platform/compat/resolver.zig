// Platform resolver configuration discovery for default DNS servers.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");
const net_addr = @import("net_addr.zig");
const windows = std.os.windows;
const ws2 = windows.ws2_32;

pub const AddressFamily = net.AddressFamily;

pub fn systemDnsServers(io: std.Io, allocator: std.mem.Allocator, family: AddressFamily) !std.ArrayList([]u8) {
    var out: std.ArrayList([]u8) = .empty;
    errdefer deinitServers(allocator, &out);
    if (builtin.target.os.tag == .windows) {
        try appendWindowsDnsServers(allocator, family, &out);
    } else {
        appendUnixResolvConf(io, allocator, family, &out) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {},
        };
    }
    return out;
}

/// Parses nameserver IP literals from resolv.conf text, supporting `#` and `;`
/// comments (including inline comments) and deduplicating results.
pub fn parseResolvConf(allocator: std.mem.Allocator, content: []const u8, family: AddressFamily, out: *std.ArrayList([]u8)) !void {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const uncommented = stripComment(raw_line);
        const line = std.mem.trim(u8, uncommented, " \t\r");
        if (line.len == 0) continue;
        var tokens = std.mem.tokenizeAny(u8, line, " \t");
        const key = tokens.next() orelse continue;
        if (!std.mem.eql(u8, key, "nameserver")) continue;
        const addr_text = tokens.next() orelse continue;
        const parsed_family = classifyIpLiteral(addr_text) orelse continue;
        if (family == .ipv4 and parsed_family != .ipv4) continue;
        if (family == .ipv6 and parsed_family != .ipv6) continue;
        if (contains(out.items, addr_text)) continue;
        const host = try allocator.dupe(u8, addr_text);
        errdefer allocator.free(host);
        try out.append(allocator, host);
    }
}

pub fn deinitServers(allocator: std.mem.Allocator, servers: *std.ArrayList([]u8)) void {
    for (servers.items) |server| allocator.free(server);
    servers.deinit(allocator);
}

fn appendUnixResolvConf(io: std.Io, allocator: std.mem.Allocator, family: AddressFamily, out: *std.ArrayList([]u8)) !void {
    const content = try std.Io.Dir.cwd().readFileAlloc(io, "/etc/resolv.conf", allocator, .limited(64 * 1024));
    defer allocator.free(content);
    try parseResolvConf(allocator, content, family, out);
}

fn stripComment(line: []const u8) []const u8 {
    if (std.mem.findAny(u8, line, "#;")) |idx| return line[0..idx];
    return line;
}

fn classifyIpLiteral(text: []const u8) ?AddressFamily {
    if (std.mem.findScalar(u8, text, ':') != null) {
        if (std.mem.findScalar(u8, text, '%') != null) return null;
        _ = std.Io.net.Ip6Address.parse(text, 0) catch return null;
        return .ipv6;
    }
    var parts = std.mem.splitScalar(u8, text, '.');
    var count: usize = 0;
    while (parts.next()) |part| : (count += 1) {
        if (count >= 4 or part.len == 0 or part.len > 3) return null;
        if (part.len > 1 and part[0] == '0') return null;
        var val: u16 = 0;
        for (part) |ch| {
            if (!std.ascii.isDigit(ch)) return null;
            val = val * 10 + (ch - '0');
        }
        if (val > 255) return null;
    }
    return if (count == 4) .ipv4 else null;
}

const win = struct {
    const NO_ERROR: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_NO_DATA: u32 = 232;
    const AF_UNSPEC: u32 = 0;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const IF_OPER_STATUS_UP: u32 = 1;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const GAA_FLAG_SKIP_UNICAST: u32 = 0x0001;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_FRIENDLY_NAME: u32 = 0x0020;

    const SocketAddress = extern struct {
        sockaddr: ?*ws2.sockaddr,
        sockaddr_length: c_int,
    };

    const DnsServerAddress = extern struct {
        alignment: u64,
        next: ?*DnsServerAddress,
        address: SocketAddress,
    };

    // Prefix of IP_ADAPTER_ADDRESSES_LH through OperStatus.
    const AdapterAddresses = extern struct {
        alignment: u64,
        next: ?*AdapterAddresses,
        adapter_name: ?[*:0]u8,
        first_unicast_address: ?*anyopaque,
        first_anycast_address: ?*anyopaque,
        first_multicast_address: ?*anyopaque,
        first_dns_server_address: ?*DnsServerAddress,
        dns_suffix: ?[*:0]u16,
        description: ?[*:0]u16,
        friendly_name: ?[*:0]u16,
        physical_address: [8]u8,
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
    };

    extern "iphlpapi" fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: ?*anyopaque,
        adapter_addresses: ?*AdapterAddresses,
        size_pointer: *u32,
    ) callconv(.winapi) u32;
};

fn appendWindowsDnsServers(allocator: std.mem.Allocator, family: AddressFamily, out: *std.ArrayList([]u8)) !void {
    var size: u32 = 15 * 1024;
    var buffer = try allocator.alignedAlloc(u8, .of(win.AdapterAddresses), size);
    defer allocator.free(buffer);

    const flags = win.GAA_FLAG_SKIP_UNICAST | win.GAA_FLAG_SKIP_ANYCAST | win.GAA_FLAG_SKIP_MULTICAST | win.GAA_FLAG_SKIP_FRIENDLY_NAME;
    var rc: u32 = win.ERROR_BUFFER_OVERFLOW;
    for (0..3) |_| {
        rc = win.GetAdaptersAddresses(windowsFamily(family), flags, null, @ptrCast(@alignCast(buffer.ptr)), &size);
        if (rc != win.ERROR_BUFFER_OVERFLOW) break;
        const next_buffer = try allocator.alignedAlloc(u8, .of(win.AdapterAddresses), size);
        allocator.free(buffer);
        buffer = next_buffer;
    }
    if (rc == win.ERROR_NO_DATA) return;
    if (rc != win.NO_ERROR) return error.ResolveFailed;

    var adapter: ?*win.AdapterAddresses = @ptrCast(@alignCast(buffer.ptr));
    while (adapter) |a| : (adapter = a.next) {
        if (a.oper_status != win.IF_OPER_STATUS_UP) continue;
        if (a.if_type == win.IF_TYPE_SOFTWARE_LOOPBACK) continue;
        var dns_server = a.first_dns_server_address;
        while (dns_server) |dns| : (dns_server = dns.next) {
            const addr = dns.address.sockaddr orelse continue;
            const host = hostFromSockaddr(allocator, family, addr, dns.address.sockaddr_length) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            if (contains(out.items, host)) {
                allocator.free(host);
            } else {
                out.append(allocator, host) catch |err| {
                    allocator.free(host);
                    return err;
                };
            }
        }
    }
}

fn isWindowsDeprecatedSiteLocalDns(bytes: [16]u8) bool {
    const prefix = [_]u8{ 0xfe, 0xc0, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    return std.mem.eql(u8, bytes[0..15], &prefix) and (bytes[15] >= 1 and bytes[15] <= 3);
}

fn hostFromSockaddr(allocator: std.mem.Allocator, family: AddressFamily, sockaddr: *ws2.sockaddr, addr_len: c_int) ![]u8 {
    if (addr_len < @sizeOf(ws2.sockaddr)) return error.AddressFamilyUnsupported;
    return switch (sockaddr.family) {
        ws2.AF.INET => {
            if (family == .ipv6 or addr_len < @sizeOf(ws2.sockaddr.in)) return error.AddressFamilyUnsupported;
            const addr: *const ws2.sockaddr.in = @ptrCast(@alignCast(sockaddr));
            return net_addr.formatIpv4(allocator, @bitCast(addr.addr));
        },
        ws2.AF.INET6 => {
            if (family == .ipv4 or addr_len < @sizeOf(ws2.sockaddr.in6)) return error.AddressFamilyUnsupported;
            const addr: *const ws2.sockaddr.in6 = @ptrCast(@alignCast(sockaddr));
            if (isWindowsDeprecatedSiteLocalDns(addr.addr)) return error.AddressFamilyUnsupported;
            return net_addr.formatIpv6(allocator, &addr.addr, addr.scope_id);
        },
        else => error.AddressFamilyUnsupported,
    };
}

fn contains(items: []const []const u8, needle: []const u8) bool {
    for (items) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn windowsFamily(family: AddressFamily) u32 {
    return switch (family) {
        .any => win.AF_UNSPEC,
        .ipv4 => win.AF_INET,
        .ipv6 => win.AF_INET6,
    };
}
