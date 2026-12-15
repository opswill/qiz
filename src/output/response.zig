// Human, short, and JSON DNS response formatting.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const dns_text = @import("dns_text.zig");
const edns_text = @import("edns_text.zig");
const json_output = @import("json.zig");
const rr_text = @import("rr_text.zig");
const HttpVersion = @import("../options.zig").HttpVersion;
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const diag_types = @import("../query_diagnostics.zig");

const Question = struct {
    name: []u8,
    qtype: u16,
    qclass: u16,
};

const Row = struct {
    name: []u8,
    value: []u8,
    ttl_raw: u32,
    rtype: u16,
    rdata: []const u8,
    class_buf: [16]u8 = undefined,
    class_len: u8 = 0,
    type_buf: [16]u8 = undefined,
    type_len: u8 = 0,

    fn classSlice(self: *const Row) []const u8 {
        return self.class_buf[0..self.class_len];
    }

    fn typeSlice(self: *const Row) []const u8 {
        return self.type_buf[0..self.type_len];
    }

    fn deinit(self: Row, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.value);
    }
};

const Section = struct {
    rows: std.ArrayList(Row) = .empty,

    fn deinit(self: *Section, allocator: std.mem.Allocator) void {
        for (self.rows.items) |row| row.deinit(allocator);
        self.rows.deinit(allocator);
    }
};

const ParsedSections = struct {
    questions: std.ArrayList(Question) = .empty,
    answer: Section = .{},
    authority: Section = .{},
    additional: Section = .{},

    fn deinit(self: *ParsedSections, allocator: std.mem.Allocator) void {
        freeQuestions(allocator, &self.questions);
        self.answer.deinit(allocator);
        self.authority.deinit(allocator);
        self.additional.deinit(allocator);
    }
};

pub fn printResponse(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    query_packet: []const u8,
    packet: []const u8,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
) !void {
    return printResponseWithDiagnostics(w, allocator, opts, protocol, server_index, query_packet, packet, elapsed_ms, retries, http_version, resolved_ip, null);
}

pub fn printResponseWithDiagnostics(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    query_packet: []const u8,
    packet: []const u8,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    diagnostics: ?*const diag_types.QueryDiagnostics,
) !void {
    const header = try dns.parseHeader(packet);
    if (opts.output == .json) {
        return json_output.printDocument(w, allocator, opts, protocol, server_index, packet, header, elapsed_ms, retries, http_version);
    }

    if (opts.output == .short) {
        var pos: usize = 12;
        try dns.skipQuestions(packet, &pos, header.qdcount);
        try printShortAnswers(w, allocator, opts, packet, &pos, header.ancount);
        return;
    }

    var sections = try parseAllSections(allocator, opts, packet, header);
    defer sections.deinit(allocator);

    const response_edns = try dns.edns.parseEdnsFromPacket(packet, allocator);
    defer if (response_edns) |edns| edns.deinitView(allocator);
    const full_rcode: u16 = if (response_edns) |edns|
        (@as(u16, edns.extended_rcode) << 4) | header.rcode
    else
        header.rcode;

    try printHumanSummary(w, allocator, opts, protocol, server_index, full_rcode, elapsed_ms, http_version, resolved_ip, &sections.questions);
    try printSection(w, "Answers", &sections.answer, false, false);
    if (sections.authority.rows.items.len != 0) try printSection(w, "Authority", &sections.authority, false, false);
    if (sections.additional.rows.items.len != 0) try printSection(w, "Additional", &sections.additional, false, false);
    try printDefaultFlags(w, header);
    try edns_text.printDefault(w, response_edns);
    try printDefaultDnssec(w, opts, header);
    if (dns_text.isTcpFallback(opts, protocol)) try w.writeAll("Transport: UDP -> TCP\n");

    if (opts.verbose) {
        try w.writeByte('\n');
        try printVerbose(w, allocator, opts, protocol, server_index, query_packet, packet, header, full_rcode, elapsed_ms, retries, http_version, resolved_ip, diagnostics, &sections, response_edns, false);
    }
}

pub fn printTraceRecords(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    packet: []const u8,
    include_authority_soa: bool,
) !void {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    var answer = try readSection(allocator, opts, packet, &pos, header.ancount, false, null);
    defer answer.deinit(allocator);
    try printSection(w, "Answers", &answer, false, false);
    if (include_authority_soa and header.nscount != 0) {
        var authority_soa = try readSection(allocator, opts, packet, &pos, header.nscount, false, 6);
        defer authority_soa.deinit(allocator);
        try printSection(w, "Authority", &authority_soa, false, false);
    }
}

pub fn printVerboseQueryWire(w: *std.Io.Writer, query_packet: []const u8) !void {
    try w.writeAll("Wire\n");
    try dns_text.writeWireHex(w, "Query", query_packet);
}

pub fn printTraceVerbose(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    query_packet: []const u8,
    packet: []const u8,
    elapsed_ms: u64,
    retries: u16,
    diagnostics: ?*const diag_types.QueryDiagnostics,
) !void {
    const header = try dns.parseHeader(packet);
    var sections = try parseAllSections(allocator, opts, packet, header);
    defer sections.deinit(allocator);
    const response_edns = try dns.edns.parseEdnsFromPacket(packet, allocator);
    defer if (response_edns) |edns| edns.deinitView(allocator);
    const full_rcode: u16 = if (response_edns) |edns|
        (@as(u16, edns.extended_rcode) << 4) | header.rcode
    else
        header.rcode;
    try printVerbose(w, allocator, opts, protocol, 0, query_packet, packet, header, full_rcode, elapsed_ms, retries, opts.http_version, null, diagnostics, &sections, response_edns, true);
}

pub fn printQueryFailure(w: *std.Io.Writer, opts: *const Options, server_index: ?usize, err: anyerror) !void {
    const index = server_index orelse 0;
    const server = if (opts.servers.items.len == 0) null else opts.servers.items[@min(index, opts.servers.items.len - 1)];
    try w.print("Query failed: {s}\n", .{failureName(err)});
    if (server) |s| {
        try w.writeAll("Server: ");
        try dns_text.writeHostPort(w, s.host, s.port);
        const label = if (opts.protocol == .doh and !opts.http_version_set)
            "DoH"
        else
            dns_text.protocolLabel(opts.http_version, opts.protocol);
        try w.print(" {s}\n", .{label});
    }
    try w.writeAll("Timeout: ");
    try writeMillisDuration(w, opts.timeout_ms);
    try w.print("\nAttempts: {d}\n", .{@as(u32, opts.retries) + 1});
}

pub fn printJsonValue(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    query_packet: []const u8,
    packet: []const u8,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
) !void {
    _ = query_packet;
    const header = try dns.parseHeader(packet);
    try json_output.printValue(w, allocator, opts, protocol, server_index, packet, header, elapsed_ms, retries, http_version);
}

pub fn printJsonErrorValue(
    w: *std.Io.Writer,
    opts: *const Options,
    server_index: ?usize,
    err: anyerror,
    elapsed_ms: u64,
    retries: u16,
) !void {
    try json_output.printErrorValue(w, opts, server_index, err, elapsed_ms, retries);
}

fn parseAllSections(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, header: dns.Header) !ParsedSections {
    var out: ParsedSections = .{};
    errdefer out.deinit(allocator);
    var pos: usize = 12;
    out.questions = try parseQuestions(allocator, packet, &pos, header.qdcount);
    out.answer = try readSection(allocator, opts, packet, &pos, header.ancount, false, null);
    out.authority = try readSection(allocator, opts, packet, &pos, header.nscount, false, null);
    out.additional = try readSection(allocator, opts, packet, &pos, header.arcount, true, null);
    return out;
}

fn printHumanSummary(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    full_rcode: u16,
    elapsed_ms: u64,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    questions: *const std.ArrayList(Question),
) !void {
    const qname = if (questions.items.len == 0) try renderName(allocator, opts, opts.name.?) else try renderName(allocator, opts, questions.items[0].name);
    defer allocator.free(qname);
    const qtype = if (questions.items.len == 0) opts.qtype else questions.items[0].qtype;
    var type_buf: [16]u8 = undefined;
    var rcode_buf: [16]u8 = undefined;
    const server = opts.servers.items[server_index];
    const display_host = resolved_ip orelse server.host;
    try w.print("{s} {s} -> {s} via ", .{
        qname,
        dns_text.typeName(qtype, &type_buf),
        dns_text.rcodeName(full_rcode, &rcode_buf),
    });
    try dns_text.writeHostPort(w, display_host, server.port);
    try w.print(" {s}, {d} ms\n\n", .{
        dns_text.protocolLabel(http_version, protocol),
        elapsed_ms,
    });
}

fn printVerbose(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    protocol: Protocol,
    server_index: usize,
    query_packet: []const u8,
    packet: []const u8,
    header: dns.Header,
    full_rcode: u16,
    elapsed_ms: u64,
    retries: u16,
    http_version: HttpVersion,
    resolved_ip: ?[]const u8,
    diagnostics: ?*const diag_types.QueryDiagnostics,
    sections: *const ParsedSections,
    response_edns: ?dns.edns.EdnsOpt,
    trace_mode: bool,
) !void {
    const request_edns = try dns.edns.parseEdnsFromPacket(query_packet, allocator);
    defer if (request_edns) |edns| edns.deinitView(allocator);

    var rcode_buf: [16]u8 = undefined;
    var opcode_buf: [16]u8 = undefined;
    try w.writeAll("DNS Header\n");
    try w.print("ID: {d}\nOpcode: {s}\nRCODE: {s} ({d})\n", .{
        header.id,
        dns_text.opcodeName(header.opcode, &opcode_buf),
        dns_text.rcodeName(full_rcode, &rcode_buf),
        full_rcode,
    });
    try w.writeAll("Flags: ");
    try printFlagAbbrev(w, header);
    try w.writeByte('\n');
    try w.writeAll("       ");
    try printFlagWords(w, header);
    try w.writeByte('\n');
    try printVerboseCounts(w, header.qdcount, header.ancount, header.nscount, header.arcount, response_edns != null);
    try w.writeByte('\n');

    try w.print("Question ({d})\n", .{sections.questions.items.len});
    if (sections.questions.items.len != 0) {
        try w.writeAll("NAME  CLASS  TYPE\n");
        for (sections.questions.items) |q| {
            const qname = try renderName(allocator, opts, q.name);
            defer allocator.free(qname);
            var type_buf: [16]u8 = undefined;
            var class_buf: [16]u8 = undefined;
            try w.print("{s}  {s}  {s}\n", .{ qname, dns_text.className(q.qclass, &class_buf), dns_text.typeName(q.qtype, &type_buf) });
        }
    }
    try w.writeByte('\n');

    const show_empty_sections = !trace_mode;
    try printSection(w, "Answers", &sections.answer, show_empty_sections, true);
    try printSection(w, if (trace_mode) "Delegation / Authority" else "Authority", &sections.authority, show_empty_sections, true);
    const show_empty_additional = response_edns == null or sections.additional.rows.items.len != 0;
    try printSection(w, if (trace_mode) "Additional records" else "Additional", &sections.additional, show_empty_sections and show_empty_additional, true);
    try printVerboseRecordDetails(w, allocator, opts, packet, sections);

    try edns_text.printVerbose(w, request_edns, response_edns);

    const server = opts.servers.items[server_index];
    try w.writeAll("Transport\n");
    try w.print("Protocol: {s}\nServer: ", .{dns_text.protocolLabel(http_version, protocol)});
    try dns_text.writeHostPort(w, server.host, server.port);
    try w.writeByte('\n');
    if (resolved_ip) |ip| try w.print("Resolved IP: {s}\n", .{ip});
    if (dns_text.isTcpFallback(opts, protocol)) try w.writeAll("TCP fallback: yes\n");
    if (retries != 0) try w.print("Retries: {d}\n", .{retries});
    if (protocol == .dot or protocol == .doh or protocol == .doq) {
        const sni_label = dns_text.effectiveTlsSni(opts, server.host) orelse "none (IP target)";
        try w.print("TLS SNI: {s}\nTLS insecure: {}\nTLS custom CA: {}\n", .{ sni_label, opts.insecure, opts.tls_ca_file != null });
        if (diagnostics) |diag| {
            if (diag.tls) |tls_info| {
                if (tls_info.version) |v| try w.print("TLS version: {s}\n", .{v});
                if (tls_info.cipher) |v| try w.print("TLS cipher: {s}\n", .{v});
                if (tls_info.alpn) |v| try w.print("TLS ALPN: {s}\n", .{v});
                if (tls_info.cert_subject) |v| try w.print("TLS cert subject: {s}\n", .{v});
                if (tls_info.cert_issuer) |v| try w.print("TLS cert issuer: {s}\n", .{v});
                if (tls_info.cert_not_after) |v| try w.print("TLS cert valid until: {s}\n", .{v});
                if (tls_info.cert_san) |v| try printTlsCertSan(w, v);
            }
        }
    }
    if (protocol == .doh) {
        try w.print("DoH method: {s}\nDoH path: {s}\nHTTP version: {s}\n", .{ @tagName(opts.doh_method), server.doh_path, dns_text.protocolLabel(http_version, protocol) });
        if (opts.doh_headers.items.len != 0) {
            try w.print("DoH custom headers: {d}\n", .{opts.doh_headers.items.len});
        }
        if (diagnostics) |diag| {
            if (diag.http) |http_info| {
                if (http_info.status != 0) try w.print("HTTP status: {d}\n", .{http_info.status});
                if (http_info.headers.items.len != 0) {
                    try w.writeAll("HTTP headers:\n");
                    for (http_info.headers.items) |hdr| {
                        try w.print("  {s}: {s}\n", .{ hdr.name, hdr.value });
                    }
                }
            }
        }
    }
    try w.print("\nTiming\nTotal: {d} ms\n", .{elapsed_ms});
    if (diagnostics) |diag| {
        if (diag.timing.connect_ms) |ms| try w.print("Connect: {d} ms\n", .{ms});
        if (diag.timing.tls_ms) |ms| {
            const label = if (protocol == .doq or (protocol == .doh and http_version == .http3)) "QUIC/TLS handshake" else "TLS handshake";
            try w.print("{s}: {d} ms\n", .{ label, ms });
        }
        if (diag.timing.query_ms) |ms| try w.print("Query: {d} ms\n", .{ms});
    }
    try w.writeByte('\n');
    try printVerboseWire(w, query_packet, packet);
}

fn printVerboseCounts(w: *std.Io.Writer, qdcount: u16, ancount: u16, nscount: u16, arcount: u16, has_opt: bool) !void {
    try w.print("Counts: question={d}, answer={d}, authority={d}, additional={d}", .{ qdcount, ancount, nscount, arcount });
    if (has_opt and arcount != 0) {
        const record_count = arcount - 1;
        if (record_count == 0) {
            try w.writeAll(" (OPT only)");
        } else {
            try w.print(" ({d} records + OPT)", .{record_count});
        }
    }
    try w.writeByte('\n');
}

fn parseQuestions(allocator: std.mem.Allocator, packet: []const u8, pos: *usize, count: u16) !std.ArrayList(Question) {
    var out: std.ArrayList(Question) = .empty;
    errdefer freeQuestions(allocator, &out);
    for (0..count) |_| {
        const q = try parseQuestionAt(packet, pos, allocator);
        errdefer allocator.free(q.name);
        try out.append(allocator, q);
    }
    return out;
}

fn freeQuestions(allocator: std.mem.Allocator, questions: *std.ArrayList(Question)) void {
    for (questions.items) |q| allocator.free(q.name);
    questions.deinit(allocator);
}

fn readSection(
    allocator: std.mem.Allocator,
    opts: *const Options,
    packet: []const u8,
    pos: *usize,
    count: u16,
    skip_opt: bool,
    only_rtype: ?u16,
) !Section {
    var section: Section = .{};
    errdefer section.deinit(allocator);
    for (0..count) |_| {
        const rr = try dns.parseResourceRecord(packet, pos, allocator);
        defer allocator.free(rr.name);
        if (skip_opt and rr.rtype == 41) continue;
        if (only_rtype) |rtype| if (rr.rtype != rtype) continue;
        const row = try makeRow(allocator, opts, packet, rr);
        errdefer row.deinit(allocator);
        try section.rows.append(allocator, row);
    }
    return section;
}

fn makeRow(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rr: dns.ResourceRecord) !Row {
    var rdata_writer: std.Io.Writer.Allocating = .init(allocator);
    defer rdata_writer.deinit();
    rr_text.print(&rdata_writer.writer, allocator, opts, packet, rr.rtype, rr.rdata) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    const trimmed = std.mem.trim(u8, rdata_writer.written(), "\r\n");

    const name = try renderName(allocator, opts, rr.name);
    errdefer allocator.free(name);
    const value = try allocator.dupe(u8, trimmed);
    errdefer allocator.free(value);

    var row: Row = .{
        .name = name,
        .value = value,
        .ttl_raw = rr.ttl,
        .rtype = rr.rtype,
        .rdata = rr.rdata,
    };
    var class_tmp: [16]u8 = undefined;
    const cls = dns_text.className(rr.class, &class_tmp);
    @memcpy(row.class_buf[0..cls.len], cls);
    row.class_len = @intCast(cls.len);

    var type_tmp: [16]u8 = undefined;
    const tp = dns_text.typeName(rr.rtype, &type_tmp);
    @memcpy(row.type_buf[0..tp.len], tp);
    row.type_len = @intCast(tp.len);
    return row;
}

fn printShortAnswers(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, pos: *usize, count: u16) !void {
    for (0..count) |_| {
        const rr = try dns.parseResourceRecord(packet, pos, allocator);
        defer allocator.free(rr.name);
        try rr_text.print(w, allocator, opts, packet, rr.rtype, rr.rdata);
    }
}

fn formatTtlBuf(buf: *[40]u8, ttl: u32, verbose: bool) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    if (verbose) {
        w.print("{d}s (", .{ttl}) catch unreachable;
        dns_text.writeDuration(&w, ttl) catch unreachable;
        w.writeByte(')') catch unreachable;
    } else {
        dns_text.writeDuration(&w, ttl) catch unreachable;
    }
    return buf[0..w.end];
}

fn printSection(w: *std.Io.Writer, title: []const u8, section: *const Section, show_empty: bool, verbose_ttl: bool) !void {
    if (section.rows.items.len == 0 and !show_empty) return;
    try w.print("{s} ({d})\n", .{ title, section.rows.items.len });
    if (section.rows.items.len == 0) {
        try w.writeByte('\n');
        return;
    }

    var name_w: usize = "NAME".len;
    var ttl_w: usize = "TTL".len;
    var class_w: usize = "CLASS".len;
    var type_w: usize = "TYPE".len;
    var show_class = false;
    var ttl_buf: [40]u8 = undefined;
    for (section.rows.items) |*row| {
        name_w = @max(name_w, row.name.len);
        ttl_w = @max(ttl_w, formatTtlBuf(&ttl_buf, row.ttl_raw, verbose_ttl).len);
        type_w = @max(type_w, row.typeSlice().len);
        const cls = row.classSlice();
        if (!std.mem.eql(u8, cls, "IN")) {
            show_class = true;
            class_w = @max(class_w, cls.len);
        }
    }

    try dns_text.printPadded(w, "NAME", name_w);
    try w.writeAll("  ");
    try dns_text.printPadded(w, "TTL", ttl_w);
    try w.writeAll("  ");
    if (show_class) {
        try dns_text.printPadded(w, "CLASS", class_w);
        try w.writeAll("  ");
    }
    try dns_text.printPadded(w, "TYPE", type_w);
    try w.writeAll("  VALUE\n");

    for (section.rows.items) |*row| {
        const ttl_text = formatTtlBuf(&ttl_buf, row.ttl_raw, verbose_ttl);
        try dns_text.printPadded(w, row.name, name_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, ttl_text, ttl_w);
        try w.writeAll("  ");
        if (show_class) {
            try dns_text.printPadded(w, row.classSlice(), class_w);
            try w.writeAll("  ");
        }
        try dns_text.printPadded(w, row.typeSlice(), type_w);
        try w.writeAll("  ");
        try w.writeAll(row.value);
        try w.writeByte('\n');
    }
    try w.writeByte('\n');
}

fn printVerboseRecordDetails(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, sections: *const ParsedSections) !void {
    var wrote_header = false;
    try printVerboseRecordDetailsSection(w, allocator, opts, packet, &sections.answer, &wrote_header);
    try printVerboseRecordDetailsSection(w, allocator, opts, packet, &sections.authority, &wrote_header);
    try printVerboseRecordDetailsSection(w, allocator, opts, packet, &sections.additional, &wrote_header);
}

fn printVerboseRecordDetailsSection(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, section: *const Section, wrote_header: *bool) !void {
    for (section.rows.items) |row| {
        if (row.rtype != 6 and row.rtype != 16) continue;
        if (!wrote_header.*) {
            try w.writeAll("Record Details\n");
            wrote_header.* = true;
        }
        if (row.rtype == 6) try rr_text.printVerboseSoa(w, allocator, opts, packet, row.rdata);
        if (row.rtype == 16) try rr_text.printVerboseTxt(w, row.rdata);
        try w.writeByte('\n');
    }
}

fn renderName(allocator: std.mem.Allocator, opts: *const Options, name: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    dns_text.writeName(&out.writer, allocator, opts, name) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    return out.toOwnedSlice();
}

fn writeMillisDuration(w: *std.Io.Writer, ms_total: u64) !void {
    if (ms_total % 1000 == 0) return w.print("{d}s", .{ms_total / 1000});
    if (ms_total >= 1000) return w.print("{d}.{d:0>3}s", .{ ms_total / 1000, ms_total % 1000 });
    try w.print("{d}ms", .{ms_total});
}

fn failureName(err: anyerror) []const u8 {
    if (err == error.Timeout) return "timeout";
    return @errorName(err);
}

fn printDefaultFlags(w: *std.Io.Writer, header: dns.Header) !void {
    if (header.qr == 0 and header.aa == 0 and header.rd == 0 and header.ra == 0 and header.ad == 0 and header.tc == 0 and header.cd == 0) return;
    try w.writeAll("Flags: ");
    try printFlagWords(w, header);
    try w.writeByte('\n');
}

fn printFlagWords(w: *std.Io.Writer, header: dns.Header) !void {
    var first = true;
    if (header.qr == 1) try printFlagWord(w, &first, "response");
    if (header.aa == 1) try printFlagWord(w, &first, "authoritative-answer");
    if (header.tc == 1) try printFlagWord(w, &first, "truncated");
    if (header.rd == 1) try printFlagWord(w, &first, "recursion-desired");
    if (header.ra == 1) try printFlagWord(w, &first, "recursion-available");
    if (header.ad == 1) try printFlagWord(w, &first, "authenticated-data");
    if (header.cd == 1) try printFlagWord(w, &first, "checking-disabled");
    if (first) try w.writeAll("none");
}

fn printFlagWord(w: *std.Io.Writer, first: *bool, text: []const u8) !void {
    if (!first.*) try w.writeAll(", ");
    first.* = false;
    try w.writeAll(text);
}

fn printFlagAbbrev(w: *std.Io.Writer, header: dns.Header) !void {
    var first = true;
    if (header.qr == 1) try printFlagWord(w, &first, "qr");
    if (header.aa == 1) try printFlagWord(w, &first, "aa");
    if (header.tc == 1) try printFlagWord(w, &first, "tc");
    if (header.rd == 1) try printFlagWord(w, &first, "rd");
    if (header.ra == 1) try printFlagWord(w, &first, "ra");
    if (header.ad == 1) try printFlagWord(w, &first, "ad");
    if (header.cd == 1) try printFlagWord(w, &first, "cd");
    if (first) try w.writeAll("none");
}

fn printDefaultDnssec(w: *std.Io.Writer, opts: *const Options, header: dns.Header) !void {
    if (header.ad == 1) return w.writeAll("DNSSEC: authenticated by resolver (AD)\n");
    if (opts.dnssec_ok) return w.writeAll("DNSSEC: requested, not authenticated\n");
}

fn printVerboseWire(w: *std.Io.Writer, query_packet: []const u8, packet: []const u8) !void {
    try w.writeAll("Wire\n");
    try dns_text.writeWireHex(w, "Query", query_packet);
    try dns_text.writeWireHex(w, "Response", packet);
}

const SanKind = enum { dns, ip, other };

fn classifySanEntry(entry: []const u8) struct { kind: SanKind, value: []const u8 } {
    if (std.mem.startsWith(u8, entry, "DNS:")) {
        return .{ .kind = .dns, .value = std.mem.trim(u8, entry["DNS:".len..], " \t") };
    }
    if (std.mem.startsWith(u8, entry, "IP Address:")) {
        return .{ .kind = .ip, .value = std.mem.trim(u8, entry["IP Address:".len..], " \t") };
    }
    if (std.mem.startsWith(u8, entry, "IP:")) {
        return .{ .kind = .ip, .value = std.mem.trim(u8, entry["IP:".len..], " \t") };
    }
    return .{ .kind = .other, .value = entry };
}

fn formatSanValue(item_kind: SanKind, raw_value: []const u8, buf: *[64]u8) []const u8 {
    if (item_kind != .ip) return raw_value;
    const parsed = dns.ip_literal.parse(raw_value) catch return raw_value;
    var w = std.Io.Writer.fixed(buf);
    switch (parsed) {
        .ip4 => |ip| w.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch return raw_value,
        .ip6 => |ip| dns.writeIpv6(&w, ip) catch return raw_value,
    }
    return buf[0..w.end];
}

fn printTlsCertSan(w: *std.Io.Writer, raw_san: []const u8) !void {
    var total: usize = 0;
    var dns_count: usize = 0;
    var ip_count: usize = 0;
    var other_count: usize = 0;
    var inline_len: usize = 0;
    var val_buf: [64]u8 = undefined;

    var scan = std.mem.splitScalar(u8, raw_san, ',');
    while (scan.next()) |piece| {
        const entry = std.mem.trim(u8, piece, " \t\r\n");
        if (entry.len == 0) continue;
        const item = classifySanEntry(entry);
        const val = formatSanValue(item.kind, item.value, &val_buf);
        if (total != 0) inline_len += 2;
        inline_len += switch (item.kind) {
            .dns => "DNS:".len + val.len,
            .ip => "IP:".len + val.len,
            .other => val.len,
        };
        total += 1;
        switch (item.kind) {
            .dns => dns_count += 1,
            .ip => ip_count += 1,
            .other => other_count += 1,
        }
    }
    if (total == 0) return;

    if (total <= 3 and inline_len <= 72) {
        try w.writeAll("TLS cert SAN: ");
        var wrote = false;
        var it = std.mem.splitScalar(u8, raw_san, ',');
        while (it.next()) |piece| {
            const entry = std.mem.trim(u8, piece, " \t\r\n");
            if (entry.len == 0) continue;
            const item = classifySanEntry(entry);
            const val = formatSanValue(item.kind, item.value, &val_buf);
            if (wrote) try w.writeAll(", ");
            wrote = true;
            switch (item.kind) {
                .dns => try w.print("DNS:{s}", .{val}),
                .ip => try w.print("IP:{s}", .{val}),
                .other => try w.writeAll(val),
            }
        }
        try w.writeByte('\n');
        return;
    }

    try w.print("TLS cert SAN ({d}):\n", .{total});
    if (dns_count != 0) try printSanGroup(w, raw_san, .dns, "DNS", dns_count);
    if (ip_count != 0) try printSanGroup(w, raw_san, .ip, "IP", ip_count);
    if (other_count != 0) try printSanGroup(w, raw_san, .other, "Other", other_count);
}

fn printSanGroup(w: *std.Io.Writer, raw_san: []const u8, kind: SanKind, label: []const u8, count: usize) !void {
    const max_col: usize = 78;
    var prefix_buf: [32]u8 = undefined;
    var val_buf: [64]u8 = undefined;
    const prefix = std.fmt.bufPrint(&prefix_buf, "  {s} ({d}): ", .{ label, count }) catch "  SAN: ";
    try w.writeAll(prefix);
    var col: usize = prefix.len;
    var first = true;

    var it = std.mem.splitScalar(u8, raw_san, ',');
    while (it.next()) |piece| {
        const entry = std.mem.trim(u8, piece, " \t\r\n");
        if (entry.len == 0) continue;
        const item = classifySanEntry(entry);
        if (item.kind != kind) continue;
        const val = formatSanValue(item.kind, item.value, &val_buf);
        if (!first) {
            if (col + 2 + val.len > max_col) {
                try w.writeAll(",\n");
                for (0..prefix.len) |_| try w.writeByte(' ');
                col = prefix.len;
            } else {
                try w.writeAll(", ");
                col += 2;
            }
        }
        first = false;
        try w.writeAll(val);
        col += val.len;
    }
    try w.writeByte('\n');
}

fn parseQuestionAt(packet: []const u8, pos: *usize, allocator: std.mem.Allocator) !Question {
    const name = try dns.reconstructName(packet, pos, allocator);
    errdefer allocator.free(name);
    if (pos.* + 4 > packet.len) return error.PacketTooShort;
    const qtype = std.mem.readInt(u16, packet[pos.*..][0..2], .big);
    const qclass = std.mem.readInt(u16, packet[pos.* + 2 ..][0..2], .big);
    pos.* += 4;
    return .{ .name = name, .qtype = qtype, .qclass = qclass };
}
