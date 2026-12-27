// Human and JSON output formatting for qiz check delegation and NS health reports.
const std = @import("std");
const Options = @import("../options.zig").Options;
const check_types = @import("../check_types.zig");
const dns_text = @import("dns_text.zig");
const Style = @import("style.zig").Style;

const CheckResult = check_types.CheckResult;
const CheckStatus = check_types.CheckStatus;

pub fn print(w: *std.Io.Writer, opts: *const Options, result: *const CheckResult) !void {
    if (opts.output == .json) {
        return printJson(w, result);
    }
    return printHuman(w, opts, result);
}

fn printHuman(w: *std.Io.Writer, opts: *const Options, result: *const CheckResult) !void {
    const s = Style.init(opts.color_enabled);
    var rcode_buf: [16]u8 = undefined;

    try s.write(w, .heading, "DNS Delegation Check");
    try w.writeByte('\n');

    try s.write(w, .label, "Zone:     ");
    try s.write(w, .primary, result.zone);
    try w.writeByte('\n');

    try s.write(w, .label, "Status:   ");
    try writeStatusBadge(w, s, result.status);
    try w.writeByte('\n');

    if (result.parent_zone) |pz| {
        try s.write(w, .label, "Parent:   ");
        try w.writeAll(pz);
        if (result.parent_server) |ps| {
            try s.print(w, .muted, " (via {s})", .{ps});
        }
        try w.writeByte('\n');
    } else if (result.parent_server) |ps| {
        try s.write(w, .label, "Parent:   ");
        try w.writeAll(ps);
        try w.writeByte('\n');
    }

    if (opts.verbose) {
        try s.write(w, .label, "Queries:  ");
        try w.print("{d}\n", .{result.queries_sent});
    }

    if (result.parent_ns.items.len != 0) {
        try w.writeByte('\n');
        try s.write(w, .heading, "Parent Delegation");
        try w.writeByte('\n');
        for (result.parent_ns.items) |ns| {
            try w.print("  NS  {s}", .{ns});
            var first_glue = true;
            for (result.parent_glue.items) |g| {
                if (!std.ascii.eqlIgnoreCase(g.ns_name, ns)) continue;
                if (first_glue) {
                    try s.write(w, .muted, "  glue=");
                    first_glue = false;
                } else {
                    try s.write(w, .muted, ",");
                }
                try s.write(w, .muted, g.ip);
            }
            try w.writeByte('\n');
        }
    }

    if (result.probes.items.len != 0) {
        try w.writeByte('\n');
        try s.write(w, .heading, "Authoritative Probes");
        try w.writeByte('\n');
        for (result.probes.items) |probe| {
            try w.print("  {s}", .{probe.ns_name});
            if (probe.ip.len != 0) {
                try s.print(w, .muted, " ({s})", .{probe.ip});
            }
            try w.writeAll("  ");
            if (probe.stopped) |reason| {
                try s.print(w, .warn, "incomplete={s}  ", .{reason});
            }
            if (!probe.reachable) {
                if (probe.stopped == null) try s.write(w, .err, probe.err_name orelse "Unreachable");
            } else {
                const rc_name = dns_text.rcodeName(probe.rcode, &rcode_buf);
                try s.write(w, if (probe.rcode == 0 and probe.aa) .ok else .err, rc_name);
                try w.print("  aa={s}", .{if (probe.aa) "1" else "0"});
                if (probe.soa_serial) |serial| {
                    try w.print("  soa={d}", .{serial});
                } else {
                    try s.write(w, .warn, if (probe.soa_stopped) "  soa=incomplete" else "  soa=missing");
                }
                if (probe.tcp_ok) |ok| {
                    try w.writeAll("  tcp=");
                    try s.write(w, if (ok) .ok else .err, if (ok) "ok" else (probe.tcp_err orelse "fail"));
                }
                if (opts.verbose) {
                    try s.print(w, .muted, "  {d}ms  child_ns={d}", .{ probe.elapsed_ms, probe.child_ns.items.len });
                    if (probe.edns_ok) |ok| {
                        if (!ok) try s.write(w, .warn, "  edns=fail");
                    }
                    if (probe.authoritative_glue_ips.items.len != 0) {
                        try s.print(w, .muted, "  auth_glue={d}", .{probe.authoritative_glue_ips.items.len});
                    }
                }
            }
            try w.writeByte('\n');
        }
    }

    try w.writeByte('\n');
    try s.write(w, .heading, "Checks");
    try w.writeByte('\n');
    for (result.checks.items) |item| {
        try w.writeAll("  [");
        try writeStatusBadge(w, s, item.status);
        try w.print("] {s}: {s}\n", .{ item.id, item.message });
    }
}

fn writeStatusBadge(w: *std.Io.Writer, s: Style, status: CheckStatus) !void {
    switch (status) {
        .pass => try s.write(w, .ok, "PASS"),
        .warn => try s.write(w, .warn, "WARN"),
        .fail => try s.write(w, .err, "FAIL"),
    }
}

fn printJson(w: *std.Io.Writer, result: *const CheckResult) !void {
    var rcode_buf: [16]u8 = undefined;
    try w.writeAll("{\"check\":{\"zone\":");
    try dns_text.writeJsonString(w, result.zone);
    try w.print(",\"status\":\"{s}\",\"queries_sent\":{d}", .{ @tagName(result.status), result.queries_sent });
    if (result.parent_zone) |pz| {
        try w.writeAll(",\"parent_zone\":");
        try dns_text.writeJsonString(w, pz);
    }
    if (result.parent_server) |ps| {
        try w.writeAll(",\"parent_server\":");
        try dns_text.writeJsonString(w, ps);
    }

    try w.writeAll(",\"parent_ns\":[");
    for (result.parent_ns.items, 0..) |ns, idx| {
        if (idx != 0) try w.writeByte(',');
        try dns_text.writeJsonString(w, ns);
    }
    try w.writeAll("],\"parent_glue\":[");
    for (result.parent_glue.items, 0..) |g, idx| {
        if (idx != 0) try w.writeByte(',');
        try w.writeAll("{\"ns\":");
        try dns_text.writeJsonString(w, g.ns_name);
        try w.writeAll(",\"ip\":");
        try dns_text.writeJsonString(w, g.ip);
        try w.print(",\"family\":{d}}}", .{g.family});
    }

    try w.writeAll("],\"probes\":[");
    for (result.probes.items, 0..) |probe, idx| {
        if (idx != 0) try w.writeByte(',');
        try w.writeAll("{\"ns\":");
        try dns_text.writeJsonString(w, probe.ns_name);
        try w.writeAll(",\"ip\":");
        try dns_text.writeJsonString(w, probe.ip);
        try w.print(",\"port\":{d},\"family\":{d},\"from_glue\":{},\"reachable\":{},\"aa\":{},\"elapsed_ms\":{d}", .{
            probe.port,
            probe.family,
            probe.from_glue,
            probe.reachable,
            probe.aa,
            probe.elapsed_ms,
        });
        if (probe.stopped) |reason| {
            try w.writeAll(",\"incomplete\":");
            try dns_text.writeJsonString(w, reason);
        }
        if (probe.err_name) |err_name| {
            try w.writeAll(",\"error\":");
            try dns_text.writeJsonString(w, err_name);
        } else {
            try w.writeAll(",\"rcode\":");
            try dns_text.writeJsonString(w, dns_text.rcodeName(probe.rcode, &rcode_buf));
            try w.print(",\"rcode_num\":{d}", .{probe.rcode});
        }
        if (probe.soa_serial) |serial| {
            try w.print(",\"soa_serial\":{d}", .{serial});
        }
        if (probe.tcp_ok) |ok| {
            try w.print(",\"tcp_ok\":{}", .{ok});
        }
        if (probe.tcp_err) |err_name| {
            try w.writeAll(",\"tcp_error\":");
            try dns_text.writeJsonString(w, err_name);
        }
        if (probe.edns_ok) |ok| {
            try w.print(",\"edns_ok\":{}", .{ok});
        }
        if (probe.edns_rcode) |erc| {
            try w.print(",\"edns_rcode\":{d}", .{erc});
        }
        try w.writeAll(",\"child_ns\":[");
        for (probe.child_ns.items, 0..) |cns, cidx| {
            if (cidx != 0) try w.writeByte(',');
            try dns_text.writeJsonString(w, cns);
        }
        if (probe.authoritative_glue_ips.items.len != 0) {
            try w.writeAll("],\"authoritative_glue_ips\":[");
            for (probe.authoritative_glue_ips.items, 0..) |ip, gidx| {
                if (gidx != 0) try w.writeByte(',');
                try dns_text.writeJsonString(w, ip);
            }
        }
        try w.writeAll("]}");
    }

    try w.writeAll("],\"checks\":[");
    for (result.checks.items, 0..) |item, idx| {
        if (idx != 0) try w.writeByte(',');
        try w.writeAll("{\"id\":");
        try dns_text.writeJsonString(w, item.id);
        try w.print(",\"status\":\"{s}\",\"message\":", .{@tagName(item.status)});
        try dns_text.writeJsonString(w, item.message);
        try w.writeByte('}');
    }
    try w.writeAll("]}}\n");
}
