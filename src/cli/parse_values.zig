// Typed parsers for CLI values such as servers, DNS types, and flags.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const options_mod = @import("../options.zig");
const Options = options_mod.Options;
const Protocol = options_mod.Protocol;
const Server = options_mod.Server;

pub fn appendServer(allocator: std.mem.Allocator, opts: *Options, raw: []const u8, port_override: ?u16) !void {
    const server = try parseServer(raw, port_override);
    var fixed = server;
    if (opts.doh_path_set) fixed.doh_path = opts.doh_path;
    if (server.protocol_hint) |hint| try setProtocol(opts, hint);
    if (!fixed.port_explicit and fixed.protocol_hint == null and opts.protocol_set) fixed.port = defaultPort(opts.protocol);
    try opts.servers.append(allocator, fixed);
}

pub fn appendTraceRoot(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    const root = try parseTraceRoot(raw);
    try opts.trace_roots.append(allocator, root);
}

pub fn appendDohHeader(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    const colon = std.mem.findScalar(u8, raw, ':') orelse return error.InvalidDohHeader;
    const name = raw[0..colon];
    if (name.len == 0) return error.InvalidDohHeader;
    for (name) |ch| {
        if (!isHttpTokenChar(ch)) return error.InvalidDohHeader;
    }

    const value = std.mem.trim(u8, raw[colon + 1 ..], " \t");
    for (value) |ch| {
        if (ch != '\t' and (ch < 0x20 or ch > 0x7e)) return error.InvalidDohHeader;
    }
    if (isReservedDohHeader(name)) return error.ReservedDohHeader;

    const lower_name = try allocator.alloc(u8, name.len);
    errdefer allocator.free(lower_name);
    for (name, 0..) |ch, idx| lower_name[idx] = std.ascii.toLower(ch);

    try opts.doh_headers.append(allocator, .{
        .name = name,
        .lower_name = lower_name,
        .value = value,
    });
}

pub fn parsePlus(allocator: std.mem.Allocator, text: []const u8, opts: *Options) !void {
    if (std.mem.eql(u8, text, "short")) {
        opts.short_requested = true;
        opts.output = .short;
    } else if (std.mem.eql(u8, text, "idn")) {
        opts.idn_enabled = true;
    } else if (std.mem.eql(u8, text, "noidn")) {
        opts.idn_enabled = false;
    } else if (std.mem.eql(u8, text, "dnssec")) {
        opts.dnssec_ok = true;
        opts.dns_flags_set = true;
        opts.trace_fixed_flags_set = true;
    } else if (std.mem.eql(u8, text, "nord")) {
        opts.rd = false;
        opts.dns_flags_set = true;
        opts.trace_fixed_flags_set = true;
    } else if (std.mem.eql(u8, text, "rd")) {
        opts.rd = true;
        opts.dns_flags_set = true;
        opts.trace_fixed_flags_set = true;
    } else if (std.mem.eql(u8, text, "nocd")) {
        opts.cd = false;
        opts.dns_flags_set = true;
    } else if (std.mem.eql(u8, text, "cd")) {
        opts.cd = true;
        opts.dns_flags_set = true;
    } else if (std.mem.eql(u8, text, "noad")) {
        opts.ad = false;
        opts.dns_flags_set = true;
    } else if (std.mem.eql(u8, text, "ad")) {
        opts.ad = true;
        opts.dns_flags_set = true;
    } else if (std.mem.eql(u8, text, "tcp")) {
        try setProtocol(opts, .tcp);
    } else if (std.mem.eql(u8, text, "udp")) {
        try setProtocol(opts, .udp);
    } else if (std.mem.eql(u8, text, "dot")) {
        try setProtocol(opts, .dot);
    } else if (std.mem.eql(u8, text, "doh")) {
        try setProtocol(opts, .doh);
    } else if (std.mem.eql(u8, text, "doq")) {
        try setProtocol(opts, .doq);
    } else if (std.mem.eql(u8, text, "edns")) {
        opts.edns = true;
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "noedns")) {
        opts.edns = false;
        opts.edns_options_set = true;
    } else if (std.mem.startsWith(u8, text, "retry=")) {
        opts.retries = try std.fmt.parseInt(u8, text["retry=".len..], 10);
        opts.retries_set = true;
    } else if (std.mem.startsWith(u8, text, "bufsize=")) {
        opts.udp_size = try std.fmt.parseInt(u16, text["bufsize=".len..], 10);
        opts.udp_size_set = true;
        opts.edns_options_set = true;
    } else if (std.mem.startsWith(u8, text, "ednsopt=")) {
        try appendRawEdnsOption(allocator, opts, text["ednsopt=".len..]);
        opts.edns_options_set = true;
    } else if (std.mem.startsWith(u8, text, "subnet=")) {
        opts.ecs = text["subnet=".len..];
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "nosubnet")) {
        opts.ecs = null;
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "cookie")) {
        opts.cookie = "";
        opts.edns_options_set = true;
    } else if (std.mem.startsWith(u8, text, "cookie=")) {
        opts.cookie = text["cookie=".len..];
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "nocookie")) {
        opts.cookie = null;
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "nsid")) {
        opts.nsid = true;
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "nonsid")) {
        opts.nsid = false;
        opts.edns_options_set = true;
    } else if (std.mem.startsWith(u8, text, "padding=")) {
        opts.padding = try parsePadding(text["padding=".len..]);
        opts.edns_options_set = true;
    } else if (std.mem.eql(u8, text, "nopadding")) {
        opts.padding = null;
        opts.edns_options_set = true;
    } else {
        return error.UnknownPlusOption;
    }
}

pub fn parsePadding(text: []const u8) !usize {
    if (text.len == 0) return error.InvalidPadding;
    return std.fmt.parseInt(usize, text, 10) catch error.InvalidPadding;
}

/// Only consume a space-separated token after `--cookie` when it is valid hex of
/// RFC 7873 client/server cookie length (16 or 32..80 even hex chars), so domain
/// names like `mail.example.com` are never mistaken for cookies.
pub fn looksLikeCookieValue(text: []const u8) bool {
    if (text.len % 2 != 0 or text.len > 80 or (text.len != 16 and text.len < 32)) return false;
    for (text) |ch| {
        if (!std.ascii.isHex(ch)) return false;
    }
    return true;
}

pub fn setQueryType(allocator: std.mem.Allocator, opts: *Options, text: []const u8) !void {
    const qtype = try parseType(text);
    if (opts.command == .bench) {
        try opts.bench_types.append(allocator, qtype);
        if (!opts.qtype_explicit) opts.qtype = qtype;
    } else {
        opts.qtype = qtype;
    }
    opts.qtype_explicit = true;
}

pub fn appendRawEdnsOption(allocator: std.mem.Allocator, opts: *Options, text: []const u8) !void {
    const sep = std.mem.findScalar(u8, text, ':');
    const code_text = if (sep) |i| text[0..i] else text;
    const hex = if (sep) |i| text[i + 1 ..] else "";
    if (hex.len % 2 != 0) return error.InvalidEdnsOption;
    const code = std.fmt.parseInt(u16, code_text, 10) catch return error.InvalidEdnsOption;

    const data = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(data);
    _ = std.fmt.hexToBytes(data, hex) catch return error.InvalidEdnsOption;
    try opts.raw_edns_options.append(allocator, .{
        .code = code,
        .data = data,
    });
}

pub fn parseBind(opts: *Options, text: []const u8) !void {
    if (text.len == 0) return error.InvalidBindAddress;
    var addr = text;
    var port: u16 = 0;
    if (std.mem.findScalarLast(u8, text, '#')) |sep| {
        addr = text[0..sep];
        port = std.fmt.parseInt(u16, text[sep + 1 ..], 10) catch return error.InvalidBindAddress;
    }
    if (addr.len == 0) return error.InvalidBindAddress;
    _ = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
    opts.bind_addr = addr;
    opts.bind_port = port;
}

pub fn addFailCondition(opts: *Options, text: []const u8) !void {
    if (std.mem.eql(u8, text, "timeout")) {
        opts.fail_timeout = true;
    } else if (std.mem.eql(u8, text, "network")) {
        opts.fail_network = true;
    } else if (std.mem.eql(u8, text, "rcode")) {
        opts.fail_rcode = true;
    } else if (std.mem.eql(u8, text, "negative")) {
        opts.fail_negative = true;
    } else if (std.mem.eql(u8, text, "idmismatch")) {
        opts.fail_idmismatch = true;
    } else if (std.mem.eql(u8, text, "validation")) {
        opts.fail_validation = true;
    } else {
        return error.UnknownFailCondition;
    }
}

pub fn parseDurationMs(text: []const u8) !u64 {
    if (text.len == 0) return error.InvalidDuration;
    inline for (.{
        .{ "ms", @as(u64, 1) },
        .{ "s", @as(u64, 1000) },
        .{ "m", @as(u64, 60_000) },
        .{ "h", @as(u64, 3_600_000) },
    }) |suffix| {
        if (std.mem.endsWith(u8, text, suffix[0])) {
            const n = std.fmt.parseInt(u64, text[0 .. text.len - suffix[0].len], 10) catch return error.InvalidDuration;
            return std.math.mul(u64, n, suffix[1]) catch error.InvalidDuration;
        }
    }
    return std.fmt.parseInt(u64, text, 10) catch error.InvalidDuration;
}

pub fn parseWarmup(opts: *Options, text: []const u8) !void {
    if (std.mem.endsWith(u8, text, "ms") or std.mem.endsWith(u8, text, "s") or
        std.mem.endsWith(u8, text, "m") or std.mem.endsWith(u8, text, "h"))
    {
        opts.bench_warmup_count = 0;
        opts.bench_warmup_duration_ms = try parseDurationMs(text);
    } else {
        opts.bench_warmup_count = try std.fmt.parseInt(u32, text, 10);
        opts.bench_warmup_duration_ms = null;
    }
}

pub fn setProtocol(opts: *Options, protocol: Protocol) !void {
    if (opts.protocol_set and opts.protocol != protocol) return error.ProtocolConflict;
    opts.protocol = protocol;
    opts.protocol_set = true;
    for (opts.servers.items) |*server| {
        if (!server.port_explicit and server.protocol_hint == null) server.port = defaultPort(protocol);
    }
}

pub fn implyDoh(opts: *Options) !void {
    if (!opts.protocol_set) try setProtocol(opts, .doh);
}

pub fn parseProtocol(text: []const u8) !Protocol {
    if (std.ascii.eqlIgnoreCase(text, "udp")) return .udp;
    if (std.ascii.eqlIgnoreCase(text, "tcp")) return .tcp;
    if (std.ascii.eqlIgnoreCase(text, "dot")) return .dot;
    if (std.ascii.eqlIgnoreCase(text, "doh")) return .doh;
    if (std.ascii.eqlIgnoreCase(text, "doq")) return .doq;
    return error.UnknownProtocol;
}

fn defaultPort(protocol: Protocol) u16 {
    return switch (protocol) {
        .udp, .tcp => 53,
        .dot, .doq => 853,
        .doh => 443,
    };
}

pub fn parseColorMode(text: []const u8) !options_mod.ColorMode {
    if (std.ascii.eqlIgnoreCase(text, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(text, "always")) return .always;
    if (std.ascii.eqlIgnoreCase(text, "never")) return .never;
    return error.InvalidColor;
}

pub fn parseServerStrategy(text: []const u8) !options_mod.ServerStrategy {
    if (std.ascii.eqlIgnoreCase(text, "first")) return .first;
    if (std.ascii.eqlIgnoreCase(text, "all")) return .all;
    if (std.ascii.eqlIgnoreCase(text, "race")) return .race;
    return error.UnknownServerStrategy;
}

pub fn parseBenchFileMode(text: []const u8) !options_mod.BenchFileMode {
    if (std.ascii.eqlIgnoreCase(text, "cycle")) return .cycle;
    if (std.ascii.eqlIgnoreCase(text, "random")) return .random;
    return error.UnknownBenchFileMode;
}

pub fn parseDohMethod(text: []const u8) !options_mod.DohMethod {
    if (std.ascii.eqlIgnoreCase(text, "post")) return .post;
    if (std.ascii.eqlIgnoreCase(text, "get")) return .get;
    return error.UnknownDohMethod;
}

pub fn parseHttpVersion(text: []const u8) !options_mod.HttpVersion {
    if (std.mem.eql(u8, text, "1.0") or std.mem.eql(u8, text, "1.1")) return .http1;
    if (std.mem.eql(u8, text, "2")) return .http2;
    if (std.mem.eql(u8, text, "3")) return .http3;
    return error.UnknownHttpVersion;
}

fn parseServer(raw: []const u8, port_override: ?u16) !Server {
    var text = raw;
    var hint: ?Protocol = null;
    var default_port: u16 = 53;
    var doh_path: []const u8 = "/dns-query";

    inline for (.{
        .{ "udp://", Protocol.udp, 53 },
        .{ "tcp://", Protocol.tcp, 53 },
        .{ "tls://", Protocol.dot, 853 },
        .{ "https://", Protocol.doh, 443 },
        .{ "quic://", Protocol.doq, 853 },
    }) |scheme| {
        if (std.ascii.startsWithIgnoreCase(text, scheme[0])) {
            hint = scheme[1];
            default_port = scheme[2];
            text = text[scheme[0].len..];
            break;
        }
    }

    if (hint == .doh) {
        if (std.mem.findScalar(u8, text, '/')) |slash| {
            doh_path = text[slash..];
            text = text[0..slash];
        }
    } else if (std.mem.findScalar(u8, text, '/') != null) {
        return error.InvalidServer;
    }

    var host = text;
    var port = port_override orelse default_port;
    var port_explicit = port_override != null;
    if (text.len > 0 and text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidServer;
        host = text[1..end];
        if (end + 1 < text.len) {
            if (text[end + 1] != ':') return error.InvalidServer;
            const uri_port = try std.fmt.parseInt(u16, text[end + 2 ..], 10);
            if (port_override == null) port = uri_port;
            port_explicit = true;
        }
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        if (std.mem.findScalar(u8, text, ':') == colon) {
            host = text[0..colon];
            const uri_port = try std.fmt.parseInt(u16, text[colon + 1 ..], 10);
            if (port_override == null) port = uri_port;
            port_explicit = true;
        }
    }
    if (host.len == 0) return error.InvalidServer;
    return .{
        .original = raw,
        .host = host,
        .port = port,
        .port_explicit = port_explicit,
        .protocol_hint = hint,
        .doh_path = doh_path,
    };
}

fn parseTraceRoot(raw: []const u8) !Server {
    if (raw.len == 0 or std.mem.findAny(u8, raw, "@/#?\\") != null) return error.InvalidTraceRoot;
    for (raw) |ch| {
        if (ch <= ' ' or ch == 0x7f) return error.InvalidTraceRoot;
    }

    var host = raw;
    var port: u16 = 53;
    var port_explicit = false;
    if (raw[0] == '[') {
        const end = std.mem.findScalar(u8, raw, ']') orelse return error.InvalidTraceRoot;
        host = raw[1..end];
        const parsed = dns.ip_literal.parse(host) catch return error.InvalidTraceRoot;
        if (parsed != .ip6) return error.InvalidTraceRoot;
        if (end + 1 < raw.len) {
            if (raw[end + 1] != ':') return error.InvalidTraceRoot;
            port = parseStrictPort(raw[end + 2 ..]) orelse return error.InvalidTraceRoot;
            port_explicit = true;
        }
    } else if (std.mem.findScalarLast(u8, raw, ':')) |colon| {
        if (std.mem.findScalar(u8, raw, ':') == colon) {
            host = raw[0..colon];
            port = parseStrictPort(raw[colon + 1 ..]) orelse return error.InvalidTraceRoot;
            port_explicit = true;
        } else {
            const parsed = dns.ip_literal.parse(raw) catch return error.InvalidTraceRoot;
            if (parsed != .ip6) return error.InvalidTraceRoot;
        }
    }
    if (host.len == 0 or std.mem.findAny(u8, host, "[]") != null) return error.InvalidTraceRoot;
    return .{
        .original = raw,
        .host = host,
        .port = port,
        .port_explicit = port_explicit,
    };
}

fn parseStrictPort(text: []const u8) ?u16 {
    if (text.len == 0) return null;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    return std.fmt.parseInt(u16, text, 10) catch null;
}

fn isHttpTokenChar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or switch (ch) {
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

fn isReservedDohHeader(name: []const u8) bool {
    const reserved = [_][]const u8{
        "host",
        "content-length",
        "content-type",
        "accept",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    };
    for (reserved) |item| {
        if (std.ascii.eqlIgnoreCase(name, item)) return true;
    }
    return false;
}

pub fn parseProxy(raw: []const u8) !options_mod.Proxy {
    const prefix = "socks5://";
    if (!std.mem.startsWith(u8, raw, prefix)) return error.UnsupportedProxyScheme;
    var text = raw[prefix.len..];

    var username: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    if (std.mem.findScalarLast(u8, text, '@')) |at| {
        const auth = text[0..at];
        const colon = std.mem.findScalar(u8, auth, ':') orelse return error.InvalidProxy;
        username = auth[0..colon];
        password = auth[colon + 1 ..];
        if (username.?.len == 0 or password.?.len == 0) return error.InvalidProxy;
        if (username.?.len > 255 or password.?.len > 255) return error.Socks5CredentialTooLong;
        text = text[at + 1 ..];
    }

    var host = text;
    var port: ?u16 = null;
    if (text.len > 0 and text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidProxy;
        host = text[1..end];
        if (end + 1 < text.len) {
            if (text[end + 1] != ':') return error.InvalidProxy;
            port = try std.fmt.parseInt(u16, text[end + 2 ..], 10);
        }
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        if (std.mem.findScalar(u8, text, ':') == colon) {
            host = text[0..colon];
            port = try std.fmt.parseInt(u16, text[colon + 1 ..], 10);
        }
    }
    if (host.len == 0 or port == null or port.? == 0) return error.InvalidProxy;
    return .{ .host = host, .port = port.?, .username = username, .password = password };
}

pub const parseType = dns.rr_types.parseType;
pub const parseClass = dns.rr_types.parseClass;

pub fn reverseName(allocator: std.mem.Allocator, addr: []const u8) ![]const u8 {
    return switch (dns.ip_literal.parse(addr) catch return error.InvalidAddress) {
        .ip4 => |octets| allocator.print("{d}.{d}.{d}.{d}.in-addr.arpa.", .{ octets[3], octets[2], octets[1], octets[0] }),
        .ip6 => |bytes| reverseIpv6Name(allocator, bytes),
    };
}

fn reverseIpv6Name(allocator: std.mem.Allocator, bytes: [16]u8) ![]const u8 {
    const suffix = "ip6.arpa.";
    var out = try allocator.alloc(u8, 32 * 2 + suffix.len);
    var pos: usize = 0;
    var i: usize = bytes.len;
    while (i > 0) {
        i -= 1;
        const byte = bytes[i];
        out[pos] = hexNibble(byte & 0x0f);
        out[pos + 1] = '.';
        out[pos + 2] = hexNibble(byte >> 4);
        out[pos + 3] = '.';
        pos += 4;
    }
    @memcpy(out[pos..], suffix);
    return out;
}

fn hexNibble(n: u8) u8 {
    return if (n < 10) '0' + n else 'a' + (n - 10);
}
