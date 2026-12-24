// Shared DNS textual formatting helpers for output modules.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const HttpVersion = @import("../options.zig").HttpVersion;
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Style = @import("style.zig").Style;

pub fn writeHex(w: *std.Io.Writer, bytes: []const u8) !void {
    for (bytes) |b| try w.print("{x:0>2}", .{b});
}

pub fn writeWireHex(w: *std.Io.Writer, label: []const u8, bytes: []const u8) !void {
    return writeWireHexStyled(w, Style.init(false), label, bytes);
}

pub fn writeWireHexStyled(w: *std.Io.Writer, s: Style, label: []const u8, bytes: []const u8) !void {
    try s.write(w, .label, label);
    try s.print(w, .muted, " {d} B", .{bytes.len});
    try w.writeByte('\n');
    var i: usize = 0;
    while (i < bytes.len) : (i += 16) {
        try s.print(w, .muted, "{x:0>4}:", .{i});
        for (bytes[i..@min(i + 16, bytes.len)]) |b| try w.print(" {x:0>2}", .{b});
        try w.writeByte('\n');
    }
}

/// Writes a valid RFC 8259 JSON string, escaping control characters and invalid UTF-8 bytes.
pub fn writeJsonString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    var i: usize = 0;
    while (i < text.len) {
        const c = text[i];
        switch (c) {
            '"' => {
                try w.writeAll("\\\"");
                i += 1;
            },
            '\\' => {
                try w.writeAll("\\\\");
                i += 1;
            },
            '\n' => {
                try w.writeAll("\\n");
                i += 1;
            },
            '\r' => {
                try w.writeAll("\\r");
                i += 1;
            },
            '\t' => {
                try w.writeAll("\\t");
                i += 1;
            },
            0x08 => {
                try w.writeAll("\\b");
                i += 1;
            },
            0x0c => {
                try w.writeAll("\\f");
                i += 1;
            },
            else => {
                if (c < 0x20 or c == 0x7f) {
                    try w.print("\\u00{x:0>2}", .{c});
                    i += 1;
                } else if (c < 0x80) {
                    try w.writeByte(c);
                    i += 1;
                } else {
                    const seq_len = std.unicode.utf8ByteSequenceLength(c) catch {
                        try w.print("\\u00{x:0>2}", .{c});
                        i += 1;
                        continue;
                    };
                    if (i + seq_len <= text.len) {
                        if (std.unicode.utf8Decode(text[i .. i + seq_len])) |_| {
                            try w.writeAll(text[i .. i + seq_len]);
                            i += seq_len;
                            continue;
                        } else |_| {}
                    }
                    try w.print("\\u00{x:0>2}", .{c});
                    i += 1;
                }
            },
        }
    }
    try w.writeByte('"');
}

pub fn isPrintable(bytes: []const u8) bool {
    for (bytes) |b| if (b < 0x20 or b > 0x7e) return false;
    return bytes.len > 0;
}

pub fn isPrintableUtf8(bytes: []const u8) bool {
    if (bytes.len == 0 or !std.unicode.utf8ValidateSlice(bytes)) return false;
    var i: usize = 0;
    while (i < bytes.len) {
        const len = std.unicode.utf8ByteSequenceLength(bytes[i]) catch return false;
        const cp = std.unicode.utf8Decode(bytes[i .. i + len]) catch return false;
        if (cp < 0x20 or cp == 0x7f) return false;
        i += len;
    }
    return true;
}

pub fn writeName(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, name: []const u8) !void {
    const trimmed = trimTrailingDot(name);
    if (trimmed.len == 0) {
        try w.writeByte('.');
        return;
    }
    const display = displayName(allocator, opts, trimmed) catch idn.Name{ .text = trimmed, .owned = false };
    defer display.deinit(allocator);
    try w.print("{s}.", .{display.text});
}

pub fn writeJsonName(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, name: []const u8) !void {
    const trimmed = trimTrailingDot(name);
    const display = displayName(allocator, opts, trimmed) catch idn.Name{ .text = trimmed, .owned = false };
    defer display.deinit(allocator);
    try writeJsonString(w, display.text);
}

pub fn trimTrailingDot(name: []const u8) []const u8 {
    return if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
}

pub fn writeHostPort(w: *std.Io.Writer, host: []const u8, port: u16) !void {
    const parsed = dns.ip_literal.parse(host) catch {
        if (std.mem.findScalar(u8, host, ':') != null) {
            try w.print("[{s}]:{d}", .{ host, port });
        } else {
            try w.print("{s}:{d}", .{ host, port });
        }
        return;
    };
    switch (parsed) {
        .ip4 => |ip| try w.print("{d}.{d}.{d}.{d}:{d}", .{ ip[0], ip[1], ip[2], ip[3], port }),
        .ip6 => |ip| {
            try w.writeByte('[');
            try dns.writeIpv6(w, ip);
            try w.print("]:{d}", .{port});
        },
    }
}

pub fn printPadded(w: *std.Io.Writer, text: []const u8, width: usize) !void {
    try w.writeAll(text);
    if (text.len >= width) return;
    for (text.len..width) |_| try w.writeByte(' ');
}

pub fn writeDuration(w: *std.Io.Writer, seconds_total: u32) !void {
    var rest = seconds_total;
    const days = rest / 86400;
    rest %= 86400;
    const hours = rest / 3600;
    rest %= 3600;
    const minutes = rest / 60;
    const seconds = rest % 60;
    var wrote = false;
    if (days != 0) {
        try w.print("{d}d", .{days});
        wrote = true;
    }
    if (hours != 0) {
        try w.print("{d}h", .{hours});
        wrote = true;
    }
    if (minutes != 0) {
        try w.print("{d}m", .{minutes});
        wrote = true;
    }
    if (seconds != 0 or !wrote) try w.print("{d}s", .{seconds});
}

/// Formats a Unix epoch timestamp in seconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn formatIso8601Utc(epoch_sec: i64, buf: *[32]u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    const days = @divFloor(epoch_sec, 86400);
    const day_secs: u64 = @intCast(@mod(epoch_sec, 86400));
    const hour = day_secs / 3600;
    const minute = (day_secs % 3600) / 60;
    const second = day_secs % 60;

    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = y + @as(i64, @intFromBool(month <= 2));
    if (year >= 0) {
        const uyear: u64 = @intCast(year);
        w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{ uyear, month, day, hour, minute, second }) catch unreachable;
    } else {
        w.print("-{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{ @abs(year), month, day, hour, minute, second }) catch unreachable;
    }
    return buf[0..w.end];
}

pub fn typeName(t: u16, buf: *[16]u8) []const u8 {
    const qt = dns.rr_types.QueryType.fromU16(t);
    const s = qt.toString();
    return if (std.mem.eql(u8, s, "UNKNOWN")) std.mem.print(buf, "TYPE{d}", .{t}) catch "TYPE" else s;
}

pub fn className(c: u16, buf: *[16]u8) []const u8 {
    return switch (c) {
        1 => "IN",
        2 => "CS",
        3 => "CH",
        4 => "HS",
        255 => "ANY",
        else => std.mem.print(buf, "CLASS{d}", .{c}) catch "CLASS",
    };
}

pub fn opcodeName(opcode: u4, buf: *[16]u8) []const u8 {
    return switch (opcode) {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        6 => "DSO",
        else => std.mem.print(buf, "OPCODE{d}", .{opcode}) catch "OPCODE",
    };
}

pub fn responseRcode(packet: []const u8, header_rcode: u4) !u16 {
    const ext = (try dns.edns.extendedRcodeFromPacket(packet)) orelse return header_rcode;
    return (@as(u16, ext) << 4) | header_rcode;
}

pub fn rcodeName(rcode: u16, buf: *[16]u8) []const u8 {
    return switch (rcode) {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        11 => "DSOTYPENI",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        else => std.mem.print(buf, "RCODE{d}", .{rcode}) catch "RCODE",
    };
}

pub fn edeName(code: u16) []const u8 {
    return switch (code) {
        0 => "Other",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        25 => "Signature Expired before Valid",
        26 => "Too Early",
        27 => "Unsupported NSEC3 Iterations Value",
        28 => "Unable to conform to policy",
        29 => "Synthesized",
        30 => "Invalid Query Type",
        else => "Unknown",
    };
}

pub fn isTcpFallback(opts: *const Options, protocol: Protocol) bool {
    return opts.protocol == .udp and protocol == .tcp;
}

pub fn formatTtlBuf(buf: *[40]u8, ttl: u32, verbose: bool) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    if (verbose) {
        w.print("{d}s (", .{ttl}) catch unreachable;
        writeDuration(&w, ttl) catch unreachable;
        w.writeByte(')') catch unreachable;
    } else {
        writeDuration(&w, ttl) catch unreachable;
    }
    return buf[0..w.end];
}

pub fn httpVersionName(version: HttpVersion) []const u8 {
    return switch (version) {
        .http1 => "1.1",
        .http2 => "2",
        .http3 => "3",
    };
}

pub fn protocolLabel(http_version: HttpVersion, protocol: Protocol) []const u8 {
    if (protocol != .doh) return switch (protocol) {
        .udp => "UDP",
        .tcp => "TCP",
        .dot => "DoT",
        .doq => "DoQ",
        .doh => unreachable,
    };
    return switch (http_version) {
        .http1 => "DoH1",
        .http2 => "DoH2",
        .http3 => "DoH3",
    };
}

pub fn effectiveTlsSni(opts: *const Options, host: []const u8) ?[]const u8 {
    const target = opts.tls_server_name orelse host;
    if (dns.ip_literal.parse(target)) |_| return null else |_| return target;
}

pub fn errorDescription(err: anyerror) []const u8 {
    return switch (err) {
        error.Timeout => "request timed out",
        error.ConnectionRefused => "connection refused",
        error.ConnectionClosed => "connection closed by peer",
        error.NetworkFailed => "network request failed",
        error.TlsHandshakeFailed => "TLS handshake failed",
        error.AlpnNotNegotiated => "required ALPN protocol was not negotiated",
        error.CertificateBundleLoadFailure => "failed to load TLS CA certificate bundle",
        error.HttpStatus => "DoH server returned non-200 HTTP status",
        error.HttpProtocolError, error.Http2ProtocolError => "HTTP protocol error",
        error.QuicProtocolError => "QUIC protocol error",
        error.EmptyResponse => "empty response from server",
        error.InvalidDnsResponse => "invalid DNS response packet",
        error.TruncatedDnsPacket, error.PacketTooShort => "truncated DNS packet",
        error.TransactionIdMismatch => "DNS response transaction ID mismatch",
        error.CookieMismatch => "EDNS server cookie did not echo client cookie",
        error.PayloadTooLarge, error.MessageTooLarge => "DNS message exceeds size limit",
        error.HostNameTooLong => "server hostname exceeds 255 bytes",
        error.InvalidIdnName => "invalid IDN domain name",
        error.InvalidDnsName => "invalid DNS domain name",
        error.Socks5AuthFailed => "SOCKS5 proxy authentication failed",
        else => @errorName(err),
    };
}

fn displayName(allocator: std.mem.Allocator, opts: *const Options, name: []const u8) !idn.Name {
    return if (opts.idn_enabled) idn.toUnicode(allocator, name) else .{ .text = name, .owned = false };
}
