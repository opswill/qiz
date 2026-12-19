// Human and JSON output formatting for qiz diff multi-server comparison results.
const std = @import("std");
const Options = @import("../options.zig").Options;
const diff_types = @import("../diff_types.zig");
const dns_text = @import("dns_text.zig");
const rr_text = @import("rr_text.zig");
const Style = @import("style.zig").Style;

const DiffResult = diff_types.DiffResult;
const ServerResult = diff_types.ServerResult;
const Record = diff_types.Record;

pub fn print(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, result: *const DiffResult) !void {
    if (opts.output == .json) {
        return printJson(w, allocator, opts, result);
    }
    return printHuman(w, allocator, opts, result);
}

fn printHuman(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, result: *const DiffResult) !void {
    const s = Style.init(opts.color_enabled);
    var type_buf: [16]u8 = undefined;
    var class_buf: [16]u8 = undefined;
    var rcode_buf: [16]u8 = undefined;

    try s.write(w, .heading, "DNS Diff");
    try w.writeByte('\n');

    try s.write(w, .label, "Query:    ");
    try s.write(w, .primary, result.query_name);
    try w.writeByte(' ');
    try s.write(w, .rr_type, dns_text.typeName(result.qtype, &type_buf));
    try w.writeByte(' ');
    try s.write(w, .muted, dns_text.className(result.qclass, &class_buf));
    try w.writeByte('\n');

    try s.write(w, .label, "Status:   ");
    if (result.equal) {
        try s.write(w, .ok, "EQUAL");
    } else if (!result.all_succeeded) {
        try s.write(w, .err, "ERROR");
    } else {
        try s.write(w, .warn, "DIFFER");
    }
    try w.writeByte('\n');

    try s.write(w, .label, "Compare:  ");
    try writeCompareSummary(w, result);
    try w.writeByte('\n');

    try w.writeByte('\n');
    try s.write(w, .heading, "Servers");
    try w.writeByte('\n');
    for (result.servers, 0..) |*srv, idx| {
        try s.print(w, .muted, "  [{d}] ", .{idx + 1});
        try writeServerLabel(w, srv);
        try w.writeAll("  ");
        if (srv.err_name) |err_name| {
            try s.write(w, .err, err_name);
            try s.print(w, .muted, "  ({d}ms)", .{srv.elapsed_ms});
        } else {
            const rc_name = dns_text.rcodeName(srv.rcode, &rcode_buf);
            try s.write(w, if (srv.rcode == 0) .ok else .warn, rc_name);
            try s.print(w, .muted, "  {d}ms  ans={d}", .{ srv.elapsed_ms, srv.answers.items.len });
            if (result.compare.authority or opts.verbose) {
                try s.print(w, .muted, " auth={d}", .{srv.authority.items.len});
            }
            if (result.compare.additional or opts.verbose) {
                try s.print(w, .muted, " add={d}", .{srv.additional.items.len});
            }
            if (result.compare.flags or opts.verbose) {
                try w.writeAll("  flags=");
                try writeFlags(w, srv.flags);
            }
            if (opts.verbose) {
                if (srv.resolved_ip) |ip| {
                    try s.print(w, .muted, "  ip={s}", .{ip});
                }
            }
        }
        try w.writeByte('\n');
    }

    if (!result.equal) {
        try w.writeByte('\n');
        try s.write(w, .heading, "Differences");
        try w.writeByte('\n');
        if (!result.all_succeeded) {
            try s.write(w, .err, "  - One or more servers failed to respond\n");
        } else {
            if (!result.rcode_equal) {
                try s.write(w, .warn, "  - RCODE differs across servers\n");
            }
            if (result.compare.flags and !result.flags_equal) {
                try s.write(w, .warn, "  - Header flags differ across servers\n");
            }
            if (result.compare.answer and !result.answer_equal) {
                try s.write(w, .warn, "  - Answer RRset differs across servers\n");
            }
            if (result.compare.authority and !result.authority_equal) {
                try s.write(w, .warn, "  - Authority RRset differs across servers\n");
            }
            if (result.compare.additional and !result.additional_equal) {
                try s.write(w, .warn, "  - Additional RRset differs across servers\n");
            }
            if (result.compare.ttl and !result.ttl_equal) {
                try s.write(w, .warn, "  - Record TTL differs beyond tolerance\n");
            }
        }
    }

    if (result.compare.answer or opts.verbose) {
        try printSectionComparison(w, allocator, opts, s, result, "Answer", .answer);
    }
    if (result.compare.authority or opts.verbose) {
        try printSectionComparison(w, allocator, opts, s, result, "Authority", .authority);
    }
    if (result.compare.additional or opts.verbose) {
        try printSectionComparison(w, allocator, opts, s, result, "Additional", .additional);
    }
}

const SectionKind = enum { answer, authority, additional };

fn sectionRecords(srv: *const ServerResult, kind: SectionKind) []const Record {
    return switch (kind) {
        .answer => srv.answers.items,
        .authority => srv.authority.items,
        .additional => srv.additional.items,
    };
}

fn printSectionComparison(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    s: Style,
    result: *const DiffResult,
    title: []const u8,
    kind: SectionKind,
) !void {
    var any_records = false;
    for (result.servers) |*srv| {
        if (sectionRecords(srv, kind).len != 0) {
            any_records = true;
            break;
        }
    }
    if (!any_records and !opts.verbose) return;

    try w.writeByte('\n');
    try s.write(w, .heading, title);
    try w.writeByte('\n');

    if (result.equal and !opts.verbose) {
        const srv = &result.servers[0];
        const recs = sectionRecords(srv, kind);
        if (recs.len == 0) {
            try s.write(w, .muted, "  (empty)\n");
            return;
        }
        for (recs) |*rec| {
            try w.writeAll("  = ");
            try writeRecordLine(w, allocator, opts, srv, rec);
        }
        return;
    }

    for (result.servers, 0..) |*srv, idx| {
        try s.print(w, .info, "  [{d}] ", .{idx + 1});
        try writeServerLabel(w, srv);
        try w.writeByte('\n');
        if (srv.err_name) |err_name| {
            try s.print(w, .err, "    ! {s}\n", .{err_name});
            continue;
        }
        const recs = sectionRecords(srv, kind);
        if (recs.len == 0) {
            try s.write(w, .muted, "    (empty)\n");
            continue;
        }
        for (recs) |*rec| {
            const in_all = recordPresentInAll(result.servers, kind, rec);
            if (in_all) {
                try s.write(w, .muted, "    = ");
            } else {
                try s.write(w, .warn, "    * ");
            }
            try writeRecordLine(w, allocator, opts, srv, rec);
        }
    }
}

fn recordPresentInAll(servers: []const ServerResult, kind: SectionKind, target: *const Record) bool {
    for (servers) |*srv| {
        if (srv.err_name != null) return false;
        var found = false;
        for (sectionRecords(srv, kind)) |*rec| {
            if (rec.keyEql(target)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn writeRecordLine(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    srv: *const ServerResult,
    rec: *const Record,
) !void {
    var type_buf: [16]u8 = undefined;
    var class_buf: [16]u8 = undefined;
    try w.print("{s}  {d}  {s}  {s}  ", .{
        rec.owner,
        rec.ttl,
        dns_text.className(rec.class, &class_buf),
        dns_text.typeName(rec.rtype, &type_buf),
    });
    if (srv.response) |packet| {
        const end = rec.rdata_offset + rec.rdata_len;
        if (end <= packet.len) {
            try rr_text.print(w, allocator, opts, packet, rec.rtype, packet[rec.rdata_offset..end]);
            return;
        }
    }
    try dns_text.writeHex(w, rec.canonical_rdata);
    try w.writeByte('\n');
}

fn writeCompareSummary(w: *std.Io.Writer, result: *const DiffResult) !void {
    var first = true;
    inline for (.{
        .{ "answer", result.compare.answer },
        .{ "authority", result.compare.authority },
        .{ "additional", result.compare.additional },
        .{ "flags", result.compare.flags },
        .{ "ttl", result.compare.ttl },
    }) |item| {
        if (item[1]) {
            if (!first) try w.writeAll(", ");
            try w.writeAll(item[0]);
            first = false;
        }
    }
    if (result.ttl_tolerance) |tol| {
        try w.print(" (tolerance {d}s)", .{tol});
    }
}

fn httpVersionName(v: diff_types.HttpVersion) []const u8 {
    return switch (v) {
        .http1 => "1.1",
        .http2 => "2",
        .http3 => "3",
    };
}

fn writeServerLabel(w: *std.Io.Writer, srv: *const ServerResult) !void {
    if (std.mem.findScalar(u8, srv.host, ':') != null) {
        try w.print("[{s}]:{d}", .{ srv.host, srv.port });
    } else {
        try w.print("{s}:{d}", .{ srv.host, srv.port });
    }
    try w.print(" ({s}", .{@tagName(srv.protocol)});
    if (srv.protocol == .doh) {
        try w.print("/{s}", .{httpVersionName(srv.http_version)});
    }
    try w.writeByte(')');
}

fn writeFlags(w: *std.Io.Writer, flags: diff_types.Flags) !void {
    var any = false;
    inline for (.{
        .{ "aa", flags.aa },
        .{ "tc", flags.tc },
        .{ "rd", flags.rd },
        .{ "ra", flags.ra },
        .{ "ad", flags.ad },
        .{ "cd", flags.cd },
    }) |item| {
        if (item[1]) {
            if (any) try w.writeByte(' ');
            try w.writeAll(item[0]);
            any = true;
        }
    }
    if (!any) try w.writeAll("none");
}

fn printJson(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, result: *const DiffResult) !void {
    var type_buf: [16]u8 = undefined;
    var class_buf: [16]u8 = undefined;
    var rcode_buf: [16]u8 = undefined;

    try w.writeAll("{\"diff\":{\"equal\":");
    try w.writeAll(if (result.equal) "true" else "false");
    try w.writeAll(",\"all_succeeded\":");
    try w.writeAll(if (result.all_succeeded) "true" else "false");
    try w.writeAll(",\"query\":{\"name\":");
    try dns_text.writeJsonString(w, result.query_name);
    try w.writeAll(",\"type\":");
    try dns_text.writeJsonString(w, dns_text.typeName(result.qtype, &type_buf));
    try w.writeAll(",\"class\":");
    try dns_text.writeJsonString(w, dns_text.className(result.qclass, &class_buf));
    try w.writeAll("},\"compare\":{\"answer\":");
    try w.writeAll(if (result.compare.answer) "true" else "false");
    try w.writeAll(",\"authority\":");
    try w.writeAll(if (result.compare.authority) "true" else "false");
    try w.writeAll(",\"additional\":");
    try w.writeAll(if (result.compare.additional) "true" else "false");
    try w.writeAll(",\"flags\":");
    try w.writeAll(if (result.compare.flags) "true" else "false");
    try w.writeAll(",\"ttl\":");
    try w.writeAll(if (result.compare.ttl) "true" else "false");
    if (result.ttl_tolerance) |tol| {
        try w.print(",\"ttl_tolerance\":{d}", .{tol});
    }
    try w.writeAll("},\"checks\":{\"rcode_equal\":");
    try w.writeAll(if (result.rcode_equal) "true" else "false");
    try w.writeAll(",\"flags_equal\":");
    try w.writeAll(if (result.flags_equal) "true" else "false");
    try w.writeAll(",\"answer_equal\":");
    try w.writeAll(if (result.answer_equal) "true" else "false");
    try w.writeAll(",\"authority_equal\":");
    try w.writeAll(if (result.authority_equal) "true" else "false");
    try w.writeAll(",\"additional_equal\":");
    try w.writeAll(if (result.additional_equal) "true" else "false");
    try w.writeAll(",\"ttl_equal\":");
    try w.writeAll(if (result.ttl_equal) "true" else "false");
    try w.writeAll("},\"servers\":[");

    for (result.servers, 0..) |*srv, idx| {
        if (idx != 0) try w.writeByte(',');
        try w.writeAll("{\"server\":{\"address\":");
        try dns_text.writeJsonString(w, srv.host);
        try w.print(",\"port\":{d},\"protocol\":\"{s}\"", .{ srv.port, @tagName(srv.protocol) });
        if (srv.protocol == .doh) {
            try w.print(",\"http_version\":\"{s}\"", .{httpVersionName(srv.http_version)});
        }
        try w.writeByte('}');
        try w.print(",\"elapsed_ms\":{d},\"retries\":{d}", .{ srv.elapsed_ms, srv.retries });
        if (srv.resolved_ip) |ip| {
            try w.writeAll(",\"resolved_ip\":");
            try dns_text.writeJsonString(w, ip);
        }
        if (srv.err_name) |err_name| {
            try w.writeAll(",\"error\":{\"code\":");
            try dns_text.writeJsonString(w, err_name);
            try w.writeByte('}');
        } else {
            try w.writeAll(",\"rcode\":");
            try dns_text.writeJsonString(w, dns_text.rcodeName(srv.rcode, &rcode_buf));
            try w.print(",\"rcode_num\":{d}", .{srv.rcode});
            try w.print(",\"flags\":{{\"aa\":{},\"tc\":{},\"rd\":{},\"ra\":{},\"ad\":{},\"cd\":{}}}", .{
                srv.flags.aa,
                srv.flags.tc,
                srv.flags.rd,
                srv.flags.ra,
                srv.flags.ad,
                srv.flags.cd,
            });
            try w.writeAll(",\"answers\":");
            try writeJsonRecords(w, allocator, opts, srv, srv.answers.items);
            try w.writeAll(",\"authority\":");
            try writeJsonRecords(w, allocator, opts, srv, srv.authority.items);
            try w.writeAll(",\"additional\":");
            try writeJsonRecords(w, allocator, opts, srv, srv.additional.items);
        }
        try w.writeByte('}');
    }

    try w.writeAll("]}}\n");
}

fn writeJsonRecords(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    srv: *const ServerResult,
    records: []const Record,
) !void {
    var type_buf: [16]u8 = undefined;
    var class_buf: [16]u8 = undefined;
    try w.writeByte('[');
    for (records, 0..) |*rec, idx| {
        if (idx != 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try dns_text.writeJsonString(w, rec.owner);
        try w.writeAll(",\"type\":");
        try dns_text.writeJsonString(w, dns_text.typeName(rec.rtype, &type_buf));
        try w.writeAll(",\"class\":");
        try dns_text.writeJsonString(w, dns_text.className(rec.class, &class_buf));
        try w.print(",\"ttl\":{d},\"data\":", .{rec.ttl});

        var rdata_buf: std.Io.Writer.Allocating = .init(allocator);
        defer rdata_buf.deinit();
        if (srv.response) |packet| {
            const end = rec.rdata_offset + rec.rdata_len;
            if (end <= packet.len) {
                try rr_text.print(&rdata_buf.writer, allocator, opts, packet, rec.rtype, packet[rec.rdata_offset..end]);
            }
        }
        const trimmed = std.mem.trimEnd(u8, rdata_buf.written(), "\r\n");
        try dns_text.writeJsonString(w, trimmed);
        try w.writeByte('}');
    }
    try w.writeByte(']');
}
