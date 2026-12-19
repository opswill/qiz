// JSON DNS response formatting with structured RR and EDNS fields.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const dns_text = @import("dns_text.zig");
const rr_text = @import("rr_text.zig");
const HttpVersion = @import("../options.zig").HttpVersion;
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const diag_types = @import("../query_diagnostics.zig");

pub fn printDocument(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    packet: []const u8,
    header: dns.Header,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    diagnostics: ?*const diag_types.QueryDiagnostics,
) !void {
    try w.writeByte('{');
    try printFields(w, allocator, opts, protocol, server_index, packet, header, elapsed_ms, retries, http_version, resolved_ip, diagnostics);
    try w.writeAll("}\n");
}

pub fn printValue(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    packet: []const u8,
    header: dns.Header,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    diagnostics: ?*const diag_types.QueryDiagnostics,
) !void {
    try w.writeByte('{');
    try printFields(w, allocator, opts, protocol, server_index, packet, header, elapsed_ms, retries, http_version, resolved_ip, diagnostics);
    try w.writeByte('}');
}

pub fn printErrorValue(
    w: *std.Io.Writer,
    opts: *const Options,
    server_index: ?usize,
    err: anyerror,
    elapsed_ms: u64,
    retries: u16,
) !void {
    var qtype_buf: [16]u8 = undefined;
    var qclass_buf: [16]u8 = undefined;
    try w.writeAll("{\"query\":{\"name\":");
    try dns_text.writeJsonString(w, opts.name.?);
    try w.print(",\"type\":\"{s}\",\"class\":\"{s}\",\"flags\":{{\"rd\":{},\"cd\":{},\"ad\":{}}}}}", .{
        dns_text.typeName(opts.qtype, &qtype_buf),
        dns_text.className(opts.qclass, &qclass_buf),
        opts.rd,
        opts.cd,
        opts.ad,
    });
    if (opts.servers.items.len != 0) {
        const idx = @min(server_index orelse 0, opts.servers.items.len - 1);
        const server = opts.servers.items[idx];
        try w.writeAll(",\"server\":{\"address\":");
        try dns_text.writeJsonString(w, server.host);
        try w.print(",\"port\":{d},\"protocol\":\"{s}\"", .{ server.port, @tagName(opts.protocol) });
        if (opts.proxy) |proxy| {
            try w.writeAll(",\"proxy\":{\"scheme\":\"socks5\",\"address\":");
            try dns_text.writeJsonString(w, proxy.host);
            try w.print(",\"port\":{d},\"auth\":{}}}", .{ proxy.port, proxy.username != null });
        }
        try w.writeByte('}');
    }
    const err_code = @errorName(err);
    const err_msg = dns_text.errorDescription(err);
    try w.writeAll(",\"error\":{\"code\":");
    try dns_text.writeJsonString(w, err_code);
    try w.writeAll(",\"message\":");
    try dns_text.writeJsonString(w, err_msg);
    try w.print("}},\"timing\":{{\"query_ms\":{d},\"retries\":{d}}}}}", .{ elapsed_ms, retries });
}

fn printFields(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    packet: []const u8,
    header: dns.Header,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    diagnostics: ?*const diag_types.QueryDiagnostics,
) !void {
    const server = opts.servers.items[server_index];
    const response_edns = try dns.edns.parseEdnsFromPacket(packet, allocator);
    defer if (response_edns) |edns| edns.deinitView(allocator);
    const full_rcode: u16 = if (response_edns) |edns|
        (@as(u16, edns.extended_rcode) << 4) | header.rcode
    else
        header.rcode;

    var rcode_buf: [16]u8 = undefined;
    var qtype_buf: [16]u8 = undefined;
    var qclass_buf: [16]u8 = undefined;
    try w.writeAll("\"query\":{\"name\":");
    try dns_text.writeJsonString(w, opts.name.?);
    try w.print(
        ",\"type\":\"{s}\",\"class\":\"{s}\",\"id\":{d},\"flags\":{{\"rd\":{},\"cd\":{},\"ad\":{}}}}},\"response\":{{\"rcode\":\"{s}\",\"answer_count\":{d},\"flags\":{{\"aa\":{},\"tc\":{},\"rd\":{},\"ra\":{},\"ad\":{},\"cd\":{}}}",
        .{
            dns_text.typeName(opts.qtype, &qtype_buf),
            dns_text.className(opts.qclass, &qclass_buf),
            header.id,
            opts.rd,
            opts.cd,
            opts.ad,
            dns_text.rcodeName(full_rcode, &rcode_buf),
            header.ancount,
            header.aa == 1,
            header.tc == 1,
            header.rd == 1,
            header.ra == 1,
            header.ad == 1,
            header.cd == 1,
        },
    );
    try printSections(w, allocator, opts, packet, header);
    try w.writeAll("},\"server\":{\"address\":");
    try dns_text.writeJsonString(w, server.host);
    try w.print(",\"port\":{d},\"protocol\":\"{s}\"", .{ server.port, @tagName(protocol) });
    if (resolved_ip) |ip| {
        try w.writeAll(",\"resolved_ip\":");
        try dns_text.writeJsonString(w, ip);
    }
    if (opts.proxy) |proxy| {
        try w.writeAll(",\"proxy\":{\"scheme\":\"socks5\",\"address\":");
        try dns_text.writeJsonString(w, proxy.host);
        try w.print(",\"port\":{d},\"auth\":{}}}", .{ proxy.port, proxy.username != null });
    }
    if (protocol == .dot or protocol == .doh or protocol == .doq) {
        try w.writeAll(",\"tls\":{\"server_name\":");
        if (dns_text.effectiveTlsSni(opts, server.host)) |sni| {
            try dns_text.writeJsonString(w, sni);
        } else {
            try w.writeAll("null");
        }
        try w.print(",\"insecure\":{},\"ca_file\":{}}}", .{ opts.insecure, opts.tls_ca_file != null });
    }
    if (protocol == .doh) {
        try w.writeAll(",\"http\":{\"version\":");
        try dns_text.writeJsonString(w, httpVersionName(http_version));
        try w.writeAll(",\"method\":");
        try dns_text.writeJsonString(w, @tagName(opts.doh_method));
        try w.writeAll(",\"path\":");
        try dns_text.writeJsonString(w, server.doh_path);
        try w.writeByte('}');
    }
    try w.print("}},\"timing\":{{\"query_ms\":{d},\"tcp_fallback\":{},\"retries\":{d}}}", .{
        elapsed_ms,
        dns_text.isTcpFallback(opts, protocol),
        retries,
    });
    if (response_edns) |edns| try printEdns(w, &edns);
    if (opts.verbose) {
        if (diagnostics) |diag| try printDiagnostics(w, diag);
    }
}

fn printDiagnostics(w: *std.Io.Writer, diag: *const diag_types.QueryDiagnostics) !void {
    const has_timing = diag.timing.connect_ms != null or diag.timing.tls_ms != null or diag.timing.query_ms != null;
    if (!has_timing and diag.tls == null and diag.http == null) return;
    try w.writeAll(",\"diagnostics\":{");
    var first = true;
    if (has_timing) {
        first = false;
        try w.writeAll("\"timing\":{");
        var t_first = true;
        if (diag.timing.connect_ms) |ms| {
            try w.print("\"connect_ms\":{d}", .{ms});
            t_first = false;
        }
        if (diag.timing.tls_ms) |ms| {
            if (!t_first) try w.writeByte(',');
            try w.print("\"tls_ms\":{d}", .{ms});
            t_first = false;
        }
        if (diag.timing.query_ms) |ms| {
            if (!t_first) try w.writeByte(',');
            try w.print("\"query_ms\":{d}", .{ms});
        }
        try w.writeByte('}');
    }
    if (diag.tls) |*tls_info| {
        if (!first) try w.writeByte(',');
        first = false;
        try w.writeAll("\"tls\":{");
        var f = true;
        try writeOptionalJsonField(w, &f, "version", tls_info.version);
        try writeOptionalJsonField(w, &f, "cipher", tls_info.cipher);
        try writeOptionalJsonField(w, &f, "alpn", tls_info.alpn);
        try writeOptionalJsonField(w, &f, "cert_subject", tls_info.cert_subject);
        try writeOptionalJsonField(w, &f, "cert_issuer", tls_info.cert_issuer);
        try writeOptionalJsonField(w, &f, "cert_not_after", tls_info.cert_not_after);
        try writeOptionalJsonField(w, &f, "cert_san", tls_info.cert_san);
        try w.writeByte('}');
    }
    if (diag.http) |*http_info| {
        if (!first) try w.writeByte(',');
        try w.print("\"http\":{{\"status\":{d},\"headers\":[", .{http_info.status});
        for (http_info.headers.items, 0..) |hdr, idx| {
            if (idx != 0) try w.writeByte(',');
            try w.writeAll("{\"name\":");
            try dns_text.writeJsonString(w, hdr.name);
            try w.writeAll(",\"value\":");
            try dns_text.writeJsonString(w, hdr.value);
            try w.writeByte('}');
        }
        try w.writeAll("]}");
    }
    try w.writeByte('}');
}

fn writeOptionalJsonField(w: *std.Io.Writer, first: *bool, key: []const u8, value: ?[]const u8) !void {
    const v = value orelse return;
    if (!first.*) try w.writeByte(',');
    first.* = false;
    try w.print("\"{s}\":", .{key});
    try dns_text.writeJsonString(w, v);
}

pub fn printSections(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, header: dns.Header) !void {
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);

    try w.writeAll(",\"sections\":{\"answer\":");
    try printRecordSection(w, allocator, opts, packet, &pos, header.ancount, false);
    try w.writeAll(",\"authority\":");
    try printRecordSection(w, allocator, opts, packet, &pos, header.nscount, false);
    try w.writeAll(",\"additional\":");
    try printRecordSection(w, allocator, opts, packet, &pos, header.arcount, true);
    try w.writeByte('}');
}

fn printRecordSection(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, pos: *usize, count: u16, skip_opt: bool) !void {
    try w.writeByte('[');
    var wrote = false;
    for (0..count) |_| {
        const rr = try dns.parseResourceRecord(packet, pos, allocator);
        defer allocator.free(rr.name);
        if (skip_opt and rr.rtype == 41) continue;
        if (wrote) try w.writeByte(',');
        wrote = true;

        var rdata_writer: std.Io.Writer.Allocating = .init(allocator);
        defer rdata_writer.deinit();
        rr_text.print(&rdata_writer.writer, allocator, opts, packet, rr.rtype, rr.rdata) catch |err| switch (err) {
            error.WriteFailed => return error.OutOfMemory,
            else => |e| return e,
        };
        const data = std.mem.trim(u8, rdata_writer.written(), "\r\n");

        var type_buf: [16]u8 = undefined;
        var class_buf: [16]u8 = undefined;
        try w.writeAll("{\"name\":");
        try dns_text.writeJsonName(w, allocator, opts, rr.name);
        try w.writeAll(",\"type\":");
        try dns_text.writeJsonString(w, dns_text.typeName(rr.rtype, &type_buf));
        try w.writeAll(",\"class\":");
        try dns_text.writeJsonString(w, dns_text.className(rr.class, &class_buf));
        try w.print(",\"ttl\":{d},\"data\":", .{rr.ttl});
        try dns_text.writeJsonString(w, data);
        try printStructuredRdata(w, allocator, opts, packet, rr.rtype, rr.rdata, data);
        try w.writeByte('}');
    }
    try w.writeByte(']');
}

fn printStructuredRdata(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rtype: u16, rdata: []const u8, text_data: []const u8) !void {
    switch (rtype) {
        1 => if (rdata.len == 4) {
            try w.writeAll(",\"address\":");
            try dns_text.writeJsonString(w, text_data);
        },
        28 => if (rdata.len == 16) {
            try w.writeAll(",\"address\":");
            try dns_text.writeJsonString(w, text_data);
        },
        15 => if (rdata.len >= 3) {
            const p_start = @intFromPtr(packet.ptr);
            const r_start = @intFromPtr(rdata.ptr);
            if (r_start < p_start) return;
            const off = r_start - p_start;
            if (off > packet.len or rdata.len > packet.len - off) return;
            var name_pos: usize = off + 2;
            var buf: [255]u8 = undefined;
            const exchange = dns.reconstructNameInto(packet, &name_pos, &buf) catch return;
            if (name_pos != off + rdata.len) return;
            try w.print(",\"preference\":{d},\"exchange\":", .{std.mem.readInt(u16, rdata[0..2], .big)});
            try dns_text.writeJsonName(w, allocator, opts, exchange);
        },
        else => {},
    }
}

pub fn printEdns(w: *std.Io.Writer, edns: *const dns.edns.EdnsOpt) !void {
    try w.print(",\"edns\":{{\"version\":{d},\"bufsize\":{d},\"do\":{},\"option_count\":{d},\"options\":[", .{
        edns.version,
        edns.udp_size,
        edns.dnssec_ok,
        edns.options.len,
    });
    for (edns.options, 0..) |opt, i| {
        if (i != 0) try w.writeByte(',');
        try printEdnsOption(w, opt);
    }
    try w.writeAll("]}");
}

fn printEdnsOption(w: *std.Io.Writer, opt: dns.edns.EdnsOption) !void {
    try w.print("{{\"code\":{d},\"name\":", .{@backingInt(opt.code)});
    try dns_text.writeJsonString(w, ednsOptionName(opt.code));
    switch (opt.code) {
        .CLIENT_SUBNET => if (dns.edns.EcsOption.parse(opt.data)) |ecs| {
            try w.print(",\"family\":{d},\"source_prefix\":{d},\"scope_prefix\":{d}", .{ ecs.family, ecs.source_prefix_length, ecs.scope_prefix_length });
            if (ecs.family == 1) {
                var addr: [4]u8 = @splat(0);
                if (ecs.address.len <= addr.len) {
                    @memcpy(addr[0..ecs.address.len], ecs.address);
                    try w.print(",\"address\":\"{d}.{d}.{d}.{d}\"", .{ addr[0], addr[1], addr[2], addr[3] });
                }
            } else if (ecs.family == 2) {
                var addr: [16]u8 = @splat(0);
                if (ecs.address.len <= addr.len) {
                    @memcpy(addr[0..ecs.address.len], ecs.address);
                    try w.writeAll(",\"address\":\"");
                    try dns.writeIpv6(w, addr);
                    try w.writeByte('"');
                }
            }
        } else |_| {
            try w.writeAll(",\"malformed\":true,\"data\":\"");
            try dns_text.writeHex(w, opt.data);
            try w.writeByte('"');
        },
        .COOKIE => {
            if (opt.data.len >= 8) {
                try w.writeAll(",\"client\":\"");
                try dns_text.writeHex(w, opt.data[0..8]);
                try w.writeByte('"');
                if (opt.data.len > 8) {
                    try w.writeAll(",\"server\":\"");
                    try dns_text.writeHex(w, opt.data[8..]);
                    try w.writeByte('"');
                }
            }
        },
        .NSID => {
            try w.writeAll(",\"hex\":\"");
            try dns_text.writeHex(w, opt.data);
            try w.writeByte('"');
            if (dns_text.isPrintable(opt.data)) {
                try w.writeAll(",\"text\":");
                try dns_text.writeJsonString(w, opt.data);
            }
        },
        .DAU, .DHU, .N3U => {
            try w.writeAll(",\"algorithms\":[");
            for (opt.data, 0..) |b, i| {
                if (i != 0) try w.writeByte(',');
                try w.print("{d}", .{b});
            }
            try w.writeByte(']');
        },
        .TCP_KEEPALIVE => {
            if (opt.data.len == 2) {
                const tenths = std.mem.readInt(u16, opt.data[0..2], .big);
                try w.print(",\"timeout_ms\":{d}", .{@as(u32, tenths) * 100});
            }
        },
        .REPORT_CHANNEL => {
            var pos: usize = 0;
            var buf: [255]u8 = undefined;
            if (dns.reconstructNameInto(opt.data, &pos, &buf)) |agent| {
                if (pos == opt.data.len) {
                    try w.writeAll(",\"agent_domain\":");
                    try dns_text.writeJsonString(w, agent);
                }
            } else |_| {}
        },
        .EXTENDED_DNS_ERROR => if (opt.data.len >= 2) {
            const code = std.mem.readInt(u16, opt.data[0..2], .big);
            try w.print(",\"ede_code\":{d},\"ede_name\":", .{code});
            try dns_text.writeJsonString(w, dns_text.edeName(code));
            if (opt.data.len > 2 and dns_text.isPrintableUtf8(opt.data[2..])) {
                try w.writeAll(",\"text\":");
                try dns_text.writeJsonString(w, opt.data[2..]);
            }
        },
        .PADDING => try w.print(",\"length\":{d}", .{opt.data.len}),
        else => {},
    }
    try w.writeAll(",\"raw\":\"");
    try dns_text.writeHex(w, opt.data);
    try w.writeAll("\"}");
}

fn ednsOptionName(code: dns.edns.OptionCode) []const u8 {
    return switch (code) {
        .CLIENT_SUBNET => "ecs",
        .COOKIE => "cookie",
        .NSID => "nsid",
        .DAU => "dau",
        .DHU => "dhu",
        .N3U => "n3u",
        .TCP_KEEPALIVE => "tcp_keepalive",
        .EXTENDED_DNS_ERROR => "ede",
        .PADDING => "padding",
        .REPORT_CHANNEL => "report_channel",
        else => "unknown",
    };
}

fn httpVersionName(version: HttpVersion) []const u8 {
    return switch (version) {
        .http1 => "1.1",
        .http2 => "2",
        .http3 => "3",
    };
}
