// Human-readable (default / verbose) and JSON output formatting for `qiz verify`.
const std = @import("std");
const Options = @import("../options.zig").Options;
const types = @import("../dnssec_types.zig");
const dns_text = @import("dns_text.zig");
const json_output = @import("json.zig");
const rr_text = @import("rr_text.zig");
const style_mod = @import("style.zig");
const Style = style_mod.Style;

pub fn print(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    result: *const types.VerifyResult,
) !void {
    if (opts.output == .json) {
        return printJson(w, allocator, opts, result);
    }
    return printHuman(w, allocator, opts, result);
}

fn printHuman(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    result: *const types.VerifyResult,
) !void {
    const s = Style.init(opts.color_enabled);
    var qtype_buf: [16]u8 = undefined;
    var rcode_buf: [16]u8 = undefined;
    const display_host = result.resolved_ip orelse result.server_host;

    try s.write(w, .label, "Verify");
    try w.writeByte(' ');
    try s.write(w, .primary, result.query_name);
    try w.writeByte(' ');
    try s.write(w, .rr_type, dns_text.typeName(result.query_type, &qtype_buf));
    try w.writeByte(' ');
    try s.write(w, .muted, "->");
    try w.writeByte(' ');
    try s.write(w, style_mod.verifyStatusRole(result.status, true), result.status.label());
    if (result.response_rcode) |rc| {
        try w.writeAll(" (");
        try s.write(w, style_mod.rcodeRole(rc), dns_text.rcodeName(rc, &rcode_buf));
        try w.writeByte(')');
    }
    try w.writeByte(' ');
    try s.write(w, .muted, "via");
    try w.writeByte(' ');
    if (display_host.len != 0) {
        try dns_text.writeHostPort(w, display_host, result.server_port);
    } else {
        try w.writeAll("unknown");
    }
    try w.writeByte(' ');
    try s.write(w, .info, verifyProtocolLabel(result));
    try s.print(w, .muted, ", {d} ms", .{result.elapsed_ms});
    try w.writeAll("\n\n");

    if (result.chain.items.len != 0) {
        try s.write(w, .heading, "Trust chain");
        try w.writeByte('\n');
        var zone_w: usize = "ZONE".len;
        for (result.chain.items) |step| zone_w = @max(zone_w, step.zone.len);
        try s.begin(w, .table_header);
        try dns_text.printPadded(w, "ZONE", zone_w);
        try w.writeAll("  STATUS");
        try s.end(w, .table_header);
        try w.writeByte('\n');
        for (result.chain.items) |step| {
            try dns_text.printPadded(w, step.zone, zone_w);
            try w.writeAll("  ");
            try s.write(w, style_mod.verifyStatusRole(step.status, false), step.status.label());
            try w.writeByte('\n');
        }
        try w.writeByte('\n');
    }

    if (result.answers.items.len != 0) {
        try printAnswers(w, allocator, opts, s, result.answers.items);
    }

    if (result.proof) |p| {
        try s.write(w, .label, "Proof:");
        try w.print(" {s}\n", .{p.description});
    }
    if (result.reason) |r| {
        try s.write(w, .label, "Reason:");
        try w.writeByte(' ');
        try s.write(w, style_mod.verifyStatusRole(result.status, false), r.code());
        try w.print(" ({s})\n", .{r.description()});
    } else if (result.error_detail) |detail| {
        try s.write(w, .err, "Error:");
        try w.print(" {s}\n", .{detail});
    }
    if (result.verify_time_overridden) {
        var qt_buf: [32]u8 = undefined;
        var vt_buf: [32]u8 = undefined;
        try s.write(w, .label, "Query time:");
        try w.print(" {s}\n", .{dns_text.formatIso8601Utc(result.query_time, &qt_buf)});
        try s.write(w, .label, "Verification time:");
        try w.print(" {s}\n", .{dns_text.formatIso8601Utc(result.verification_time, &vt_buf)});
    }
    try s.write(w, .label, "Queries:");
    try w.print(" {d}\n", .{result.total_queries});

    if (opts.verbose) {
        try w.writeByte('\n');
        try printVerboseDetails(w, opts, s, result);
    }
}

fn printAnswers(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    s: Style,
    answers: []const types.AnswerRecord,
) !void {
    const Rendered = struct {
        value: []u8,
        type_buf: [16]u8 = undefined,
        type_len: u8 = 0,
        ttl_buf: [40]u8 = undefined,
        ttl_len: u8 = 0,
    };

    var rows = try allocator.alloc(Rendered, answers.len);
    var init_count: usize = 0;
    defer {
        for (rows[0..init_count]) |row| allocator.free(row.value);
        allocator.free(rows);
    }

    var name_w: usize = "NAME".len;
    var ttl_w: usize = "TTL".len;
    var type_w: usize = "TYPE".len;
    var status_w: usize = "STATUS".len;
    var mixed_status = false;
    const first_status = answers[0].status;

    for (answers, 0..) |ans, i| {
        if (ans.status != first_status) mixed_status = true;
        status_w = @max(status_w, ans.status.label().len);
        const val = try formatAnswerValue(allocator, opts, ans.rtype, ans.rdata);
        rows[i] = .{ .value = val };
        init_count += 1;

        var type_tmp: [16]u8 = undefined;
        const tp = dns_text.typeName(ans.rtype, &type_tmp);
        @memcpy(rows[i].type_buf[0..tp.len], tp);
        rows[i].type_len = @intCast(tp.len);

        const ttl_slice = dns_text.formatTtlBuf(&rows[i].ttl_buf, ans.ttl, opts.verbose);
        rows[i].ttl_len = @intCast(ttl_slice.len);

        name_w = @max(name_w, ans.name.len);
        ttl_w = @max(ttl_w, ttl_slice.len);
        type_w = @max(type_w, tp.len);
    }

    try s.sectionHeading(w, "Answers", answers.len);
    try s.begin(w, .table_header);
    try dns_text.printPadded(w, "NAME", name_w);
    try w.writeAll("  ");
    try dns_text.printPadded(w, "TTL", ttl_w);
    try w.writeAll("  ");
    try dns_text.printPadded(w, "TYPE", type_w);
    if (mixed_status) {
        try w.writeAll("  ");
        try dns_text.printPadded(w, "STATUS", status_w);
        try w.writeAll("  VALUE");
    } else {
        try w.writeAll("  VALUE");
    }
    try s.end(w, .table_header);
    try w.writeByte('\n');

    for (answers, 0..) |ans, i| {
        try dns_text.printPadded(w, ans.name, name_w);
        try w.writeAll("  ");
        try s.printPadded(w, .muted, rows[i].ttl_buf[0..rows[i].ttl_len], ttl_w);
        try w.writeAll("  ");
        try s.printPadded(w, .rr_type, rows[i].type_buf[0..rows[i].type_len], type_w);
        if (mixed_status) {
            try w.writeAll("  ");
            try s.printPadded(w, style_mod.verifyStatusRole(ans.status, false), ans.status.label(), status_w);
        }
        try w.writeAll("  ");
        const val_role: style_mod.Role = if (style_mod.isPrimaryAnswerRtype(ans.rtype)) .primary else .plain;
        try s.write(w, val_role, rows[i].value);
        try w.writeByte('\n');
    }
    try w.writeByte('\n');
}

fn printVerboseDetails(w: *std.Io.Writer, opts: *const Options, s: Style, result: *const types.VerifyResult) !void {
    try s.headingLine(w, "Validation Details");
    var qt_buf: [32]u8 = undefined;
    var vt_buf: [32]u8 = undefined;
    try s.labelFmt(w, "Mode:", " {s}\n", .{result.mode.label()});
    try s.labelFmt(w, "Query time:", " {s}\n", .{dns_text.formatIso8601Utc(result.query_time, &qt_buf)});
    try s.labelFmt(w, "Verification time:", " {s}\n", .{dns_text.formatIso8601Utc(result.verification_time, &vt_buf)});

    if (result.trust_anchors.items.len != 0) {
        try s.write(w, .label, "Trust anchors:");
        try w.writeByte('\n');
        for (result.trust_anchors.items) |ta| {
            if (ta.digest_type) |dt| {
                try w.print("  {s} ", .{ta.zone});
                try s.write(w, .info, ta.kind);
                try w.print(" key_tag={d} alg={d} digest={d} ", .{ ta.key_tag, ta.algorithm, dt });
                try s.print(w, .muted, "({s})", .{ta.source});
                try w.writeByte('\n');
            } else {
                try w.print("  {s} ", .{ta.zone});
                try s.write(w, .info, ta.kind);
                try w.print(" key_tag={d} alg={d} ", .{ ta.key_tag, ta.algorithm });
                try s.print(w, .muted, "({s})", .{ta.source});
                try w.writeByte('\n');
            }
        }
    }

    if (result.events.items.len != 0) {
        try s.write(w, .label, "Steps:");
        try w.writeByte('\n');
        for (result.events.items) |ev| {
            try w.writeAll("  ");
            try s.print(w, .info, "[{s}]", .{ev.zone});
            try w.print(" {s}\n", .{ev.message});
        }
    }

    var any_ede = false;
    for (result.queries.items) |q| {
        if (q.ede) |e| {
            if (!any_ede) {
                try s.write(w, .warn, "Upstream EDE (diagnostic, not local verdict):");
                try w.writeByte('\n');
                any_ede = true;
            }
            if (e.text) |txt| {
                if (dns_text.isPrintableUtf8(txt)) {
                    try w.print("  {s}: ", .{q.qname});
                    try s.print(w, .warn, "EDE {d} ({s})", .{ e.code, dns_text.edeName(e.code) });
                    try w.print(" - {s}\n", .{txt});
                    continue;
                }
            }
            try w.print("  {s}: ", .{q.qname});
            try s.print(w, .warn, "EDE {d} ({s})", .{ e.code, dns_text.edeName(e.code) });
            try w.writeByte('\n');
        }
    }
    try w.writeByte('\n');

    if (result.queries.items.len != 0) {
        try s.sectionHeading(w, "Queries", result.queries.items.len);
        var stage_w: usize = "STAGE".len;
        var name_w: usize = "NAME".len;
        var type_w: usize = "TYPE".len;
        var srv_w: usize = "SERVER".len;
        var proto_w: usize = "PROTO".len;
        var rcode_w: usize = "RCODE".len;
        var tb: [16]u8 = undefined;
        var rb: [16]u8 = undefined;

        for (result.queries.items) |q| {
            stage_w = @max(stage_w, q.stage.label().len);
            name_w = @max(name_w, q.qname.len);
            type_w = @max(type_w, dns_text.typeName(q.qtype, &tb).len);
            srv_w = @max(srv_w, q.server.len);
            proto_w = @max(proto_w, dns_text.protocolLabel(q.http_version, q.protocol).len);
            const rc_str = if (q.rcode) |rc| dns_text.rcodeName(rc, &rb) else (q.error_name orelse "ERROR");
            rcode_w = @max(rcode_w, rc_str.len);
        }

        try s.begin(w, .table_header);
        try w.writeAll("#   ");
        try dns_text.printPadded(w, "STAGE", stage_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, "NAME", name_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, "TYPE", type_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, "SERVER", srv_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, "PROTO", proto_w);
        try w.writeAll("  ");
        try dns_text.printPadded(w, "RCODE", rcode_w);
        try w.writeAll("  TIME");
        try s.end(w, .table_header);
        try w.writeByte('\n');

        for (result.queries.items, 0..) |q, idx| {
            var num_buf: [16]u8 = undefined;
            const num_str = std.fmt.bufPrint(&num_buf, "{d}", .{idx + 1}) catch "0";
            try s.printPadded(w, .muted, num_str, 3);
            try w.writeByte(' ');
            try s.printPadded(w, .muted, q.stage.label(), stage_w);
            try w.writeAll("  ");
            try dns_text.printPadded(w, q.qname, name_w);
            try w.writeAll("  ");
            try s.printPadded(w, .rr_type, dns_text.typeName(q.qtype, &tb), type_w);
            try w.writeAll("  ");
            try dns_text.printPadded(w, q.server, srv_w);
            try w.writeAll("  ");
            try s.printPadded(w, .info, dns_text.protocolLabel(q.http_version, q.protocol), proto_w);
            try w.writeAll("  ");
            const rc_str = if (q.rcode) |rc| dns_text.rcodeName(rc, &rb) else (q.error_name orelse "ERROR");
            const rc_role = if (q.rcode) |rc| style_mod.rcodeRole(rc) else .err;
            try s.printPadded(w, rc_role, rc_str, rcode_w);
            try s.print(w, .muted, "  {d} ms", .{q.elapsed_ms});
            if (q.referral_zone) |ref_zone| {
                try w.writeByte(' ');
                try s.print(w, .info, "[referral -> {s}]", .{ref_zone});
            }
            if (q.tcp_fallback) {
                try w.writeByte(' ');
                try s.write(w, .warn, "[TCP fallback]");
            }
            if (q.retries != 0) {
                try w.writeByte(' ');
                try s.print(w, .warn, "[retries={d}]", .{q.retries});
            }
            try w.writeByte('\n');
        }
        try w.writeByte('\n');
    }

    try s.headingLine(w, "Transport");
    try s.write(w, .label, "Protocol:");
    try w.writeByte(' ');
    try s.write(w, .info, verifyProtocolLabel(result));
    try w.writeByte('\n');
    try s.write(w, .label, "Server:");
    try w.writeByte(' ');
    if (result.server_host.len != 0) {
        try dns_text.writeHostPort(w, result.server_host, result.server_port);
    } else {
        try w.writeAll("unknown");
    }
    try w.writeByte('\n');
    if (opts.proxy) |proxy| {
        try s.write(w, .label, "Proxy:");
        try w.writeAll(" socks5://");
        try dns_text.writeHostPort(w, proxy.host, proxy.port);
        if (proxy.username != null) try s.write(w, .muted, " (auth)");
        try w.writeByte('\n');
    }
    if (result.resolved_ip) |ip| try s.labelFmt(w, "Resolved IP:", " {s}\n", .{ip});
    if (result.protocol == .dot or result.protocol == .doh or result.protocol == .doq) {
        const sni_label = dns_text.effectiveTlsSni(opts, result.server_host) orelse "none (IP target)";
        try s.labelFmt(w, "TLS SNI:", " {s}\n", .{sni_label});
        try s.write(w, .label, "TLS insecure:");
        try w.writeByte(' ');
        try s.print(w, if (opts.insecure) .warn else .plain, "{}", .{opts.insecure});
        try w.writeByte('\n');
        try s.labelFmt(w, "TLS custom CA:", " {}\n", .{opts.tls_ca_file != null});
        if (result.diagnostics.tls) |tls_info| {
            if (tls_info.version) |v| try s.labelFmt(w, "TLS version:", " {s}\n", .{v});
            if (tls_info.cipher) |v| try s.labelFmt(w, "TLS cipher:", " {s}\n", .{v});
            if (tls_info.alpn) |v| try s.labelFmt(w, "TLS ALPN:", " {s}\n", .{v});
        }
    }
    if (result.protocol == .doh and opts.servers.items.len != 0) {
        try s.labelFmt(w, "DoH method:", " {s}\n", .{@tagName(opts.doh_method)});
        try s.labelFmt(w, "DoH path:", " {s}\n", .{opts.servers.items[0].doh_path});
    }
}

fn printJson(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    result: *const types.VerifyResult,
) !void {
    var qtype_buf: [16]u8 = undefined;
    var qclass_buf: [16]u8 = undefined;
    var rcode_buf: [16]u8 = undefined;
    var qt_buf: [32]u8 = undefined;
    var vt_buf: [32]u8 = undefined;

    try w.writeAll("{\"status\":");
    try dns_text.writeJsonString(w, result.status.label());

    try w.writeAll(",\"query\":{\"name\":");
    try dns_text.writeJsonString(w, result.query_name);
    try w.print(",\"type\":\"{s}\",\"class\":\"{s}\"}}", .{
        dns_text.typeName(result.query_type, &qtype_buf),
        dns_text.className(result.query_class, &qclass_buf),
    });

    try w.writeAll(",\"server\":{\"address\":");
    try dns_text.writeJsonString(w, result.server_host);
    try w.print(",\"port\":{d},\"protocol\":\"{s}\"", .{ result.server_port, @tagName(result.protocol) });
    if (result.resolved_ip) |ip| {
        try w.writeAll(",\"resolved_ip\":");
        try dns_text.writeJsonString(w, ip);
    }
    if (opts.proxy) |proxy| {
        try w.writeAll(",\"proxy\":{\"scheme\":\"socks5\",\"address\":");
        try dns_text.writeJsonString(w, proxy.host);
        try w.print(",\"port\":{d},\"auth\":{}}}", .{ proxy.port, proxy.username != null });
    }
    if (result.protocol == .dot or result.protocol == .doh or result.protocol == .doq) {
        try w.writeAll(",\"tls\":{\"server_name\":");
        if (dns_text.effectiveTlsSni(opts, result.server_host)) |sni| {
            try dns_text.writeJsonString(w, sni);
        } else {
            try w.writeAll("null");
        }
        try w.print(",\"insecure\":{},\"ca_file\":{}}}", .{ opts.insecure, opts.tls_ca_file != null });
    }
    if (result.protocol == .doh) {
        const doh_path = if (opts.servers.items.len != 0) opts.servers.items[0].doh_path else opts.doh_path;
        try w.writeAll(",\"http\":{\"version\":");
        if (result.http_version_known) {
            try dns_text.writeJsonString(w, dns_text.httpVersionName(result.http_version));
        } else {
            try w.writeAll("null");
        }
        try w.writeAll(",\"method\":");
        try dns_text.writeJsonString(w, @tagName(opts.doh_method));
        try w.writeAll(",\"path\":");
        try dns_text.writeJsonString(w, doh_path);
        try w.writeByte('}');
    }
    try w.writeByte('}');

    try w.writeAll(",\"response\":{\"rcode\":");
    if (result.response_rcode) |rc| {
        try dns_text.writeJsonString(w, dns_text.rcodeName(rc, &rcode_buf));
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"kind\":");
    try dns_text.writeJsonString(w, result.response_kind.label());
    try w.writeByte('}');

    try w.print(",\"validation\":{{\"mode\":\"{s}\",\"query_time\":", .{result.mode.label()});
    try dns_text.writeJsonString(w, dns_text.formatIso8601Utc(result.query_time, &qt_buf));
    try w.writeAll(",\"verification_time\":");
    try dns_text.writeJsonString(w, dns_text.formatIso8601Utc(result.verification_time, &vt_buf));

    try w.writeAll(",\"trust_anchors\":[");
    for (result.trust_anchors.items, 0..) |ta, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"zone\":");
        try dns_text.writeJsonString(w, ta.zone);
        try w.writeAll(",\"type\":");
        try dns_text.writeJsonString(w, ta.kind);
        try w.print(",\"key_tag\":{d},\"algorithm\":{d}", .{ ta.key_tag, ta.algorithm });
        if (ta.digest_type) |dt| {
            try w.print(",\"digest_type\":{d}", .{dt});
        } else {
            try w.writeAll(",\"digest_type\":null");
        }
        try w.writeAll(",\"source\":");
        try dns_text.writeJsonString(w, ta.source);
        try w.writeByte('}');
    }
    try w.writeAll("],\"chain\":[");
    for (result.chain.items, 0..) |step, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"zone\":");
        try dns_text.writeJsonString(w, step.zone);
        try w.writeAll(",\"status\":");
        try dns_text.writeJsonString(w, step.status.label());
        try w.writeByte('}');
    }
    try w.writeAll("],\"proof\":");
    if (result.proof) |p| {
        try w.writeAll("{\"type\":");
        try dns_text.writeJsonString(w, p.kind.label());
        try w.writeAll(",\"description\":");
        try dns_text.writeJsonString(w, p.description);
        try w.writeByte('}');
    } else {
        try w.writeAll("null");
    }
    try w.writeByte('}');

    try w.writeAll(",\"answer\":[");
    for (result.answers.items, 0..) |ans, i| {
        if (i != 0) try w.writeByte(',');
        const val = try formatAnswerValue(allocator, opts, ans.rtype, ans.rdata);
        defer allocator.free(val);
        var tb: [16]u8 = undefined;
        var cb: [16]u8 = undefined;
        try w.writeAll("{\"name\":");
        try dns_text.writeJsonString(w, ans.name);
        try w.print(",\"ttl\":{d},\"class\":\"{s}\",\"type\":\"{s}\",\"data\":", .{
            ans.ttl,
            dns_text.className(ans.class, &cb),
            dns_text.typeName(ans.rtype, &tb),
        });
        try dns_text.writeJsonString(w, val);
        try w.writeAll(",\"status\":");
        try dns_text.writeJsonString(w, ans.status.label());
        try w.writeByte('}');
    }
    try w.writeByte(']');

    try w.writeAll(",\"reason\":");
    if (result.reason) |r| {
        try dns_text.writeJsonString(w, r.code());
    } else {
        try w.writeAll("null");
    }

    try w.writeAll(",\"error\":");
    if (result.status == .@"error") {
        const err_code = if (result.reason) |r| r.code() else "ERROR";
        const err_msg = result.error_detail orelse (if (result.reason) |r| r.description() else "validation error");
        try w.writeAll("{\"code\":");
        try dns_text.writeJsonString(w, err_code);
        try w.writeAll(",\"message\":");
        try dns_text.writeJsonString(w, err_msg);
        try w.writeByte('}');
    } else {
        try w.writeAll("null");
    }

    try w.print(",\"stats\":{{\"queries\":{d},\"elapsed_ms\":{d}}}", .{ result.total_queries, result.elapsed_ms });

    if (opts.verbose) {
        try w.writeAll(",\"queries\":[");
        for (result.queries.items, 0..) |q, i| {
            if (i != 0) try w.writeByte(',');
            var tb: [16]u8 = undefined;
            var rb: [16]u8 = undefined;
            try w.writeAll("{\"stage\":");
            try dns_text.writeJsonString(w, q.stage.label());
            try w.writeAll(",\"name\":");
            try dns_text.writeJsonString(w, q.qname);
            try w.print(",\"type\":\"{s}\",\"server\":", .{dns_text.typeName(q.qtype, &tb)});
            try dns_text.writeJsonString(w, q.server);
            try w.print(",\"protocol\":\"{s}\",\"rcode\":", .{@tagName(q.protocol)});
            if (q.rcode) |rc| {
                try dns_text.writeJsonString(w, dns_text.rcodeName(rc, &rb));
            } else {
                try w.writeAll("null");
            }
            try w.print(",\"elapsed_ms\":{d},\"retries\":{d},\"tcp_fallback\":{}", .{ q.elapsed_ms, q.retries, q.tcp_fallback });
            if (q.referral_zone) |ref_zone| {
                try w.writeAll(",\"referral_zone\":");
                try dns_text.writeJsonString(w, ref_zone);
            }
            if (q.error_name) |en| {
                try w.writeAll(",\"error\":");
                try dns_text.writeJsonString(w, en);
            }
            if (q.ede) |e| {
                try w.print(",\"ede\":{{\"code\":{d},\"name\":", .{e.code});
                try dns_text.writeJsonString(w, dns_text.edeName(e.code));
                if (e.text) |txt| {
                    if (dns_text.isPrintableUtf8(txt)) {
                        try w.writeAll(",\"text\":");
                        try dns_text.writeJsonString(w, txt);
                    }
                }
                try w.writeByte('}');
            }
            try w.writeByte('}');
        }
        try w.writeAll("],\"events\":[");
        for (result.events.items, 0..) |ev, i| {
            if (i != 0) try w.writeByte(',');
            try w.writeAll("{\"zone\":");
            try dns_text.writeJsonString(w, ev.zone);
            try w.writeAll(",\"message\":");
            try dns_text.writeJsonString(w, ev.message);
            try w.writeByte('}');
        }
        try w.writeByte(']');
        try json_output.printDiagnostics(w, &result.diagnostics);
    }

    try w.writeAll("}\n");
}

fn verifyProtocolLabel(result: *const types.VerifyResult) []const u8 {
    if (result.protocol == .doh and !result.http_version_known) return "DoH";
    return dns_text.protocolLabel(result.http_version, result.protocol);
}

fn formatAnswerValue(allocator: std.mem.Allocator, opts: *const Options, rtype: u16, rdata: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    rr_text.print(&out.writer, allocator, opts, rdata, rtype, rdata) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    const trimmed = std.mem.trim(u8, out.written(), "\r\n");
    return allocator.dupe(u8, trimmed);
}
