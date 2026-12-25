// Typed parsers for CLI values such as servers, DNS types, and flags.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const options_mod = @import("../options.zig");
const Options = options_mod.Options;
const Protocol = options_mod.Protocol;
const Server = options_mod.Server;

pub fn appendServer(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    var fixed = try parseServer(allocator, raw);
    errdefer fixed.deinit(allocator);
    try opts.servers.append(allocator, fixed);
}

pub fn finalizeServerDefaults(opts: *Options) void {
    if (opts.command != .diff and opts.servers.items.len == 1 and !opts.protocol_set) {
        if (opts.servers.items[0].protocol_hint) |hint| {
            opts.protocol = hint;
        }
    }
    const supports_doh = switch (opts.command) {
        .query, .verify, .bench, .diff => true,
        .check, .trace, .rdap => false,
    };
    const has_doh_opts = opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0;
    if (supports_doh and !opts.protocol_set and has_doh_opts) {
        var any_scheme = false;
        for (opts.servers.items) |server| {
            if (server.protocol_hint != null) {
                any_scheme = true;
                break;
            }
        }
        if (!any_scheme) opts.protocol = .doh;
    }
    for (opts.servers.items) |*server| {
        if (!server.port_explicit) {
            server.port = opts.port_override orelse defaultPort(server.effectiveProtocol(opts.protocol));
        }
        if (!server.doh_path_explicit and opts.doh_path_set) {
            server.doh_path = opts.doh_path;
        }
    }
}

pub fn appendTraceRoot(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    const root = try parseTraceRoot(raw);
    try opts.trace_roots.append(allocator, root);
}

pub fn appendCheckParent(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    const parent = try parseTraceRoot(raw);
    try opts.check_parents.append(allocator, parent);
    opts.check_options_set = true;
}

pub fn appendDohHeader(allocator: std.mem.Allocator, opts: *Options, raw: []const u8) !void {
    try appendDohHeaderToList(allocator, &opts.doh_headers, raw, null);
}

fn appendDohHeaderToList(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(options_mod.HttpHeader),
    raw: []const u8,
    owned_raw: ?[]u8,
) !void {
    errdefer if (owned_raw) |buf| allocator.free(buf);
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

    try list.append(allocator, .{
        .name = name,
        .lower_name = lower_name,
        .value = value,
        .owned_raw = owned_raw,
    });
}

pub fn parsePadding(text: []const u8) !usize {
    if (text.len == 0) return error.InvalidPadding;
    return std.fmt.parseInt(usize, text, 10) catch error.InvalidPadding;
}

pub fn setQueryType(allocator: std.mem.Allocator, opts: *Options, text: []const u8) !void {
    if (text.len == 0) return error.UnknownType;
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |part| {
        if (part.len == 0) return error.UnknownType;
        const qtype = try parseType(part);
        switch (opts.command) {
            .bench => {
                if (!(opts.reverse and std.mem.findScalar(u16, opts.bench_types.items, qtype) != null)) {
                    try opts.bench_types.append(allocator, qtype);
                }
                if (!opts.qtype_explicit) opts.qtype = qtype;
            },
            .query => {
                if (std.mem.findScalar(u16, opts.query_types.items, qtype) == null) {
                    try opts.query_types.append(allocator, qtype);
                }
                if (!opts.qtype_explicit) opts.qtype = qtype;
            },
            else => {
                if (opts.qtype_explicit) return error.MultipleTypesUnsupported;
                opts.qtype = qtype;
            },
        }
        opts.qtype_explicit = true;
    }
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
    if (text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidBindAddress;
        addr = text[1..end];
        const parsed = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
        if (parsed != .ip6) return error.InvalidBindAddress;
        if (end + 1 < text.len) {
            if (text[end + 1] != ':') return error.InvalidBindAddress;
            port = parseStrictPort(text[end + 2 ..]) orelse return error.InvalidBindAddress;
        }
    } else if (std.mem.findScalarLast(u8, text, '#')) |sep| {
        addr = text[0..sep];
        port = parseStrictPort(text[sep + 1 ..]) orelse return error.InvalidBindAddress;
        if (addr.len == 0) return error.InvalidBindAddress;
        _ = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        if (std.mem.findScalar(u8, text, ':') == colon) {
            addr = text[0..colon];
            port = parseStrictPort(text[colon + 1 ..]) orelse return error.InvalidBindAddress;
            const parsed = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
            if (parsed != .ip4) return error.InvalidBindAddress;
        } else {
            const parsed = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
            if (parsed != .ip6) return error.InvalidBindAddress;
        }
    } else {
        _ = dns.ip_literal.parse(addr) catch return error.InvalidBindAddress;
    }
    opts.bind_addr = addr;
    opts.bind_port = port;
}

pub fn addFailCondition(opts: *Options, text: []const u8) !void {
    if (text.len == 0) return error.UnknownFailCondition;
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |part| {
        if (part.len == 0) return error.UnknownFailCondition;
        if (std.ascii.eqlIgnoreCase(part, "timeout")) {
            opts.fail_timeout = true;
        } else if (std.ascii.eqlIgnoreCase(part, "network")) {
            opts.fail_network = true;
        } else if (std.ascii.eqlIgnoreCase(part, "rcode")) {
            opts.fail_rcode = true;
        } else if (std.ascii.eqlIgnoreCase(part, "negative")) {
            opts.fail_negative = true;
        } else if (std.ascii.eqlIgnoreCase(part, "idmismatch")) {
            opts.fail_idmismatch = true;
        } else if (std.ascii.eqlIgnoreCase(part, "validation")) {
            opts.fail_validation = true;
        } else if (std.ascii.eqlIgnoreCase(part, "all") or std.ascii.eqlIgnoreCase(part, "any")) {
            opts.fail_timeout = true;
            opts.fail_network = true;
            opts.fail_rcode = true;
            opts.fail_negative = true;
            opts.fail_idmismatch = true;
            opts.fail_validation = true;
        } else {
            return error.UnknownFailCondition;
        }
    }
}

pub fn parseDurationSec(text: []const u8) !u32 {
    if (text.len == 0) return error.InvalidTtlTolerance;
    inline for (.{
        .{ "s", @as(u32, 1) },
        .{ "m", @as(u32, 60) },
        .{ "h", @as(u32, 3600) },
        .{ "d", @as(u32, 86400) },
    }) |suffix| {
        if (std.mem.endsWith(u8, text, suffix[0])) {
            const digits = text[0 .. text.len - suffix[0].len];
            if (digits.len == 0) return error.InvalidTtlTolerance;
            for (digits) |c| if (!std.ascii.isDigit(c)) return error.InvalidTtlTolerance;
            const n = std.fmt.parseInt(u32, digits, 10) catch return error.InvalidTtlTolerance;
            return std.math.mul(u32, n, suffix[1]) catch return error.InvalidTtlTolerance;
        }
    }
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidTtlTolerance;
    return std.fmt.parseInt(u32, text, 10) catch return error.InvalidTtlTolerance;
}

pub fn parseDurationMs(text: []const u8) !u64 {
    return parseDurationMsInner(text, false);
}

pub fn parseDurationMsWithUnit(text: []const u8) !u64 {
    return parseDurationMsInner(text, true);
}

fn parseDurationMsInner(text: []const u8, require_unit: bool) !u64 {
    if (text.len == 0) return error.InvalidDuration;
    inline for (.{
        .{ "ms", @as(u64, 1) },
        .{ "s", @as(u64, 1000) },
        .{ "m", @as(u64, 60_000) },
        .{ "h", @as(u64, 3_600_000) },
    }) |suffix| {
        if (std.mem.endsWith(u8, text, suffix[0])) {
            const digits = text[0 .. text.len - suffix[0].len];
            if (digits.len == 0) return error.InvalidDuration;
            const n = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidDuration;
            return std.math.mul(u64, n, suffix[1]) catch error.InvalidDuration;
        }
    }
    if (require_unit) return error.InvalidDuration;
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

pub fn setProtocol(opts: *Options, protocol: Protocol) void {
    opts.protocol = protocol;
    opts.protocol_set = true;
}

pub fn addDiffCompare(opts: *Options, text: []const u8) !void {
    if (text.len == 0) return error.UnknownDiffCompare;
    if (!opts.diff_compare_set) {
        opts.diff_compare = .{
            .answer = false,
            .authority = false,
            .additional = false,
            .flags = false,
            .ttl = opts.diff_ttl_tolerance != null,
        };
        opts.diff_compare_set = true;
    }
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |part| {
        if (part.len == 0) return error.UnknownDiffCompare;
        if (std.ascii.eqlIgnoreCase(part, "answer")) {
            opts.diff_compare.answer = true;
        } else if (std.ascii.eqlIgnoreCase(part, "authority")) {
            opts.diff_compare.authority = true;
        } else if (std.ascii.eqlIgnoreCase(part, "additional")) {
            opts.diff_compare.additional = true;
        } else if (std.ascii.eqlIgnoreCase(part, "flags")) {
            opts.diff_compare.flags = true;
        } else if (std.ascii.eqlIgnoreCase(part, "ttl")) {
            opts.diff_compare.ttl = true;
        } else if (std.ascii.eqlIgnoreCase(part, "all")) {
            opts.diff_compare.answer = true;
            opts.diff_compare.authority = true;
            opts.diff_compare.additional = true;
            opts.diff_compare.flags = true;
        } else {
            return error.UnknownDiffCompare;
        }
    }
    opts.diff_options_set = true;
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
    if (std.mem.eql(u8, text, "1") or std.mem.eql(u8, text, "1.1")) return .http1;
    if (std.mem.eql(u8, text, "2")) return .http2;
    if (std.mem.eql(u8, text, "3")) return .http3;
    return error.UnknownHttpVersion;
}

fn parseServer(allocator: std.mem.Allocator, raw: []const u8) !Server {
    const hash_pos = std.mem.findScalar(u8, raw, '#');
    const base_raw = if (hash_pos) |idx| raw[0..idx] else raw;
    const fragment = if (hash_pos) |idx| raw[idx + 1 ..] else null;

    var text = base_raw;
    var hint: ?Protocol = null;
    var default_port: u16 = 53;
    var doh_path: []const u8 = "/dns-query";
    var doh_path_explicit = false;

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
            doh_path_explicit = true;
            text = text[0..slash];
        }
    } else if (std.mem.findScalar(u8, text, '/') != null) {
        return error.InvalidServer;
    }

    var host = text;
    var port = default_port;
    var port_explicit = false;
    if (text.len > 0 and text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidServer;
        host = text[1..end];
        const parsed = dns.ip_literal.parse(host) catch return error.InvalidServer;
        if (parsed != .ip6) return error.InvalidServer;
        if (end + 1 < text.len) {
            if (text[end + 1] != ':') return error.InvalidServer;
            port = parseStrictPort(text[end + 2 ..]) orelse return error.InvalidServer;
            port_explicit = true;
        }
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        if (std.mem.findScalar(u8, text, ':') == colon) {
            host = text[0..colon];
            port = parseStrictPort(text[colon + 1 ..]) orelse return error.InvalidServer;
            port_explicit = true;
        }
    }
    if (host.len == 0 or std.mem.findAny(u8, host, "[]?#@\\") != null) return error.InvalidServer;
    for (host) |ch| {
        if (ch <= ' ' or ch == 0x7f) return error.InvalidServer;
    }
    var server: Server = .{
        .original = base_raw,
        .host = host,
        .port = port,
        .port_explicit = port_explicit,
        .protocol_hint = hint,
        .doh_path = doh_path,
        .doh_path_explicit = doh_path_explicit,
    };
    errdefer server.deinit(allocator);
    if (fragment) |frag| {
        if (hint == null) return error.InvalidServerOption;
        try parseServerFragment(allocator, &server, frag);
    }
    return server;
}

const DecodedSlice = struct {
    slice: []const u8,
    owned_buf: ?[]u8,
};

fn parseServerFragment(allocator: std.mem.Allocator, server: *Server, frag: []const u8) !void {
    if (frag.len == 0) return error.InvalidServerOption;
    var it = std.mem.splitScalar(u8, frag, '&');
    while (it.next()) |part| {
        if (part.len == 0) return error.InvalidServerOption;
        const eq = std.mem.findScalar(u8, part, '=');
        const key = if (eq) |idx| part[0..idx] else part;
        const raw_val = if (eq) |idx| part[idx + 1 ..] else null;

        if (std.mem.eql(u8, key, "tls-server-name")) {
            const val = raw_val orelse return error.InvalidServerOption;
            if (server.tls_server_name != null) return error.InvalidServerOption;
            const decoded = try percentDecode(allocator, val);
            server.tls_server_name = decoded.slice;
            server.owned_tls_server_name = decoded.owned_buf != null;
        } else if (std.mem.eql(u8, key, "tls-ca-file")) {
            const val = raw_val orelse return error.InvalidServerOption;
            if (server.tls_ca_file != null) return error.InvalidServerOption;
            const decoded = try percentDecode(allocator, val);
            server.tls_ca_file = decoded.slice;
            server.owned_tls_ca_file = decoded.owned_buf != null;
        } else if (std.mem.eql(u8, key, "insecure")) {
            if (raw_val != null or server.insecure != null) return error.InvalidServerOption;
            server.insecure = true;
        } else if (std.mem.eql(u8, key, "http-version")) {
            const val = raw_val orelse return error.InvalidServerOption;
            if (server.http_version != null) return error.InvalidServerOption;
            const decoded = try percentDecode(allocator, val);
            defer if (decoded.owned_buf) |buf| allocator.free(buf);
            server.http_version = try parseHttpVersion(decoded.slice);
        } else if (std.mem.eql(u8, key, "http1")) {
            if (raw_val != null or server.http_version != null) return error.InvalidServerOption;
            server.http_version = .http1;
        } else if (std.mem.eql(u8, key, "http2")) {
            if (raw_val != null or server.http_version != null) return error.InvalidServerOption;
            server.http_version = .http2;
        } else if (std.mem.eql(u8, key, "http3")) {
            if (raw_val != null or server.http_version != null) return error.InvalidServerOption;
            server.http_version = .http3;
        } else if (std.mem.eql(u8, key, "doh-method")) {
            const val = raw_val orelse return error.InvalidServerOption;
            if (server.doh_method != null) return error.InvalidServerOption;
            const decoded = try percentDecode(allocator, val);
            defer if (decoded.owned_buf) |buf| allocator.free(buf);
            server.doh_method = try parseDohMethod(decoded.slice);
        } else if (std.mem.eql(u8, key, "doh-header")) {
            const val = raw_val orelse return error.InvalidServerOption;
            const decoded = try percentDecode(allocator, val);
            try appendDohHeaderToList(allocator, &server.doh_headers, decoded.slice, decoded.owned_buf);
        } else {
            return error.InvalidServerOption;
        }
    }
}

fn percentDecode(allocator: std.mem.Allocator, raw: []const u8) !DecodedSlice {
    var has_pct = false;
    for (raw) |ch| {
        if (ch < 0x20 or ch == 0x7f) return error.InvalidServerOption;
        if (ch == '%') has_pct = true;
    }
    if (!has_pct) return .{ .slice = raw, .owned_buf = null };

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, raw.len);

    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '%') {
            if (i + 2 >= raw.len) return error.InvalidServerOption;
            const hi = hexDigit(raw[i + 1]) orelse return error.InvalidServerOption;
            const lo = hexDigit(raw[i + 2]) orelse return error.InvalidServerOption;
            const byte = (hi << 4) | lo;
            if (byte < 0x20 or byte == 0x7f) return error.InvalidServerOption;
            out.appendAssumeCapacity(byte);
            i += 3;
        } else {
            out.appendAssumeCapacity(raw[i]);
            i += 1;
        }
    }
    const owned = try out.toOwnedSlice(allocator);
    return .{ .slice = owned, .owned_buf = owned };
}

fn hexDigit(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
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

pub fn parseProxy(allocator: std.mem.Allocator, raw: []const u8) !options_mod.Proxy {
    const prefix = "socks5://";
    if (!std.ascii.startsWithIgnoreCase(raw, prefix)) return error.UnsupportedProxyScheme;
    var text = raw[prefix.len..];

    var username: ?[]const u8 = null;
    var owned_username_buf: ?[]u8 = null;
    errdefer if (owned_username_buf) |buf| allocator.free(buf);
    var password: ?[]const u8 = null;
    var owned_password_buf: ?[]u8 = null;
    errdefer if (owned_password_buf) |buf| allocator.free(buf);

    if (std.mem.findScalarLast(u8, text, '@')) |at| {
        const auth = text[0..at];
        const colon = std.mem.findScalar(u8, auth, ':') orelse return error.InvalidProxy;
        const raw_user = auth[0..colon];
        const raw_pass = auth[colon + 1 ..];
        if (raw_user.len == 0 or raw_pass.len == 0) return error.InvalidProxy;

        const decoded_user = percentDecode(allocator, raw_user) catch |err| switch (err) {
            error.InvalidServerOption => return error.InvalidProxy,
            else => return err,
        };
        username = decoded_user.slice;
        owned_username_buf = decoded_user.owned_buf;

        const decoded_pass = percentDecode(allocator, raw_pass) catch |err| switch (err) {
            error.InvalidServerOption => return error.InvalidProxy,
            else => return err,
        };
        password = decoded_pass.slice;
        owned_password_buf = decoded_pass.owned_buf;

        if (username.?.len == 0 or password.?.len == 0) return error.InvalidProxy;
        if (username.?.len > 255 or password.?.len > 255) return error.Socks5CredentialTooLong;
        text = text[at + 1 ..];
    }

    var host = text;
    var port: ?u16 = null;
    if (text.len > 0 and text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidProxy;
        host = text[1..end];
        const parsed = dns.ip_literal.parse(host) catch return error.InvalidProxy;
        if (parsed != .ip6) return error.InvalidProxy;
        if (end + 1 < text.len) {
            if (text[end + 1] != ':') return error.InvalidProxy;
            port = parseStrictPort(text[end + 2 ..]) orelse return error.InvalidProxy;
        }
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        if (std.mem.findScalar(u8, text, ':') == colon) {
            host = text[0..colon];
            port = parseStrictPort(text[colon + 1 ..]) orelse return error.InvalidProxy;
        }
    }
    if (host.len == 0 or port == null or port.? == 0 or std.mem.findAny(u8, host, "[]/?#\\") != null) return error.InvalidProxy;
    for (host) |ch| {
        if (ch <= ' ' or ch == 0x7f) return error.InvalidProxy;
    }
    return .{
        .host = host,
        .port = port.?,
        .username = username,
        .password = password,
        .owned_username = owned_username_buf != null,
        .owned_password = owned_password_buf != null,
    };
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
