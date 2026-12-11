// TCP transport connection and DNS-over-stream length-prefixed framing helpers.
const std = @import("std");
const options = @import("../options.zig");
const net = @import("../platform/compat/net.zig");
const socks5 = @import("socks5.zig");
const diag_types = @import("../query_diagnostics.zig");

const AddressFamily = options.AddressFamily;
const Proxy = options.Proxy;

pub const Connection = struct {
    fd: net.Socket,

    pub fn init(host: []const u8, port: u16, timeout_ms: u32, address_family: AddressFamily, bind_host: ?[]const u8, bind_port: u16, proxy: ?Proxy) !Connection {
        return .{ .fd = try connectQuerySocket(host, port, timeout_ms, address_family, bind_host, bind_port, proxy) };
    }

    pub fn deinit(self: *Connection) void {
        net.close(self.fd);
        self.* = undefined;
    }

    pub fn query(self: *Connection, allocator: std.mem.Allocator, packet: []const u8, timeout_ms: u32) ![]u8 {
        return queryConnectedDeadline(allocator, self.fd, packet, .init(timeout_ms));
    }

    pub fn peerAddr(self: *Connection, allocator: std.mem.Allocator) ![]u8 {
        return net.peerAddr(allocator, self.fd);
    }
};

pub fn query(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    packet: []const u8,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: ?Proxy,
) ![]u8 {
    const deadline = net.Deadline.init(timeout_ms);
    const fd = try connectQuerySocketDeadline(host, port, address_family, bind_host, bind_port, proxy, deadline);
    defer net.close(fd);
    return queryConnectedDeadline(allocator, fd, packet, deadline);
}

pub fn queryWithPeer(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    packet: []const u8,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: ?Proxy,
) !struct { response: []u8, peer_ip: ?[]u8, timing: diag_types.StageTiming } {
    const deadline = net.Deadline.init(timeout_ms);
    const t0 = net.monotonicNs();
    const fd = try connectQuerySocketDeadline(host, port, address_family, bind_host, bind_port, proxy, deadline);
    const t1 = net.monotonicNs();
    var conn: Connection = .{ .fd = fd };
    defer conn.deinit();
    const peer_ip = if (proxy == null) conn.peerAddr(allocator) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);
    const response = try queryConnectedDeadline(allocator, conn.fd, packet, deadline);
    const t2 = net.monotonicNs();
    return .{
        .response = response,
        .peer_ip = peer_ip,
        .timing = .{
            .connect_ms = (t1 -| t0) / std.time.ns_per_ms,
            .query_ms = (t2 -| t1) / std.time.ns_per_ms,
        },
    };
}

pub fn connectQuerySocket(
    host: []const u8,
    port: u16,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: ?Proxy,
) !net.Socket {
    return connectQuerySocketDeadline(host, port, address_family, bind_host, bind_port, proxy, .init(timeout_ms));
}

pub fn connectQuerySocketDeadline(host: []const u8, port: u16, address_family: AddressFamily, bind_host: ?[]const u8, bind_port: u16, proxy: ?Proxy, deadline: net.Deadline) !net.Socket {
    if (proxy) |p| return connectViaProxy(p, host, port, bind_host, bind_port, deadline);
    return connectSocketDeadline(host, port, address_family, bind_host, bind_port, deadline);
}

pub fn connectSocketDeadline(host: []const u8, port: u16, address_family: AddressFamily, bind_host: ?[]const u8, bind_port: u16, deadline: net.Deadline) !net.Socket {
    const fd = try net.connectStreamDeadline(host, port, netFamily(address_family), bind_host, bind_port, deadline);
    errdefer net.close(fd);
    try net.setTcpNoDelay(fd);
    return fd;
}

/// Sends a 2-byte length-prefixed DNS query and reads one framed response over any
/// stream providing `writeAll(bytes, deadline)` and `readExact(out, deadline)`.
pub fn queryFramedDeadline(allocator: std.mem.Allocator, stream: anytype, packet: []const u8, deadline: net.Deadline) ![]u8 {
    if (packet.len == 0) return error.InvalidDnsPacket;
    if (packet.len > std.math.maxInt(u16)) return error.MessageTooLarge;
    var send_buf: [4096]u8 = undefined;
    if (packet.len + 2 <= send_buf.len) {
        std.mem.writeInt(u16, send_buf[0..2], @intCast(packet.len), .big);
        @memcpy(send_buf[2 .. 2 + packet.len], packet);
        try stream.writeAll(send_buf[0 .. 2 + packet.len], deadline);
    } else {
        var prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &prefix, @intCast(packet.len), .big);
        try stream.writeAll(&prefix, deadline);
        try stream.writeAll(packet, deadline);
    }

    var len_buf: [2]u8 = undefined;
    try stream.readExact(&len_buf, deadline);
    const response_len = std.mem.readInt(u16, &len_buf, .big);
    if (response_len == 0) return error.EmptyResponse;
    const response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);
    try stream.readExact(response, deadline);
    return response;
}

pub fn netFamily(family: AddressFamily) net.AddressFamily {
    return switch (family) {
        .any => .any,
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
    };
}

fn connectViaProxy(proxy: Proxy, host: []const u8, port: u16, bind_host: ?[]const u8, bind_port: u16, deadline: net.Deadline) !net.Socket {
    // Dial the proxy using `.any` so target `-4`/`-6` does not block connecting to the proxy.
    const fd = try connectSocketDeadline(proxy.host, proxy.port, .any, bind_host, bind_port, deadline);
    errdefer net.close(fd);
    try socks5.handshake(fd, proxy, deadline);
    try socks5.connectDomain(fd, host, port, deadline);
    return fd;
}

const PlainStream = struct {
    fd: net.Socket,

    fn writeAll(self: PlainStream, bytes: []const u8, deadline: net.Deadline) !void {
        return net.sendAllDeadline(self.fd, bytes, deadline);
    }

    fn readExact(self: PlainStream, out: []u8, deadline: net.Deadline) !void {
        return net.readAllDeadline(self.fd, out, deadline);
    }
};

fn queryConnectedDeadline(allocator: std.mem.Allocator, fd: net.Socket, packet: []const u8, deadline: net.Deadline) ![]u8 {
    return queryFramedDeadline(allocator, PlainStream{ .fd = fd }, packet, deadline);
}
