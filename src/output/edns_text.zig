// Human-readable EDNS summary and verbose option formatting.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const dns_text = @import("dns_text.zig");
const Style = @import("style.zig").Style;

pub fn printDefault(w: *std.Io.Writer, response_edns: ?dns.edns.EdnsOpt) !void {
    return printDefaultStyled(w, Style.init(false), response_edns);
}

pub fn printDefaultStyled(w: *std.Io.Writer, s: Style, response_edns: ?dns.edns.EdnsOpt) !void {
    const edns = response_edns orelse return;
    try s.write(w, .label, "EDNS:");
    try w.print(" v{d}, UDP {d}", .{ edns.version, edns.udp_size });
    if (edns.dnssec_ok) {
        try w.writeAll(", ");
        try s.write(w, .info, "DO");
    }
    for (edns.options) |opt| {
        switch (opt.code) {
            .CLIENT_SUBNET => {
                try w.writeAll(", ");
                try s.write(w, .label, "ECS:");
                try w.writeByte(' ');
                try printEcsValue(w, opt.data);
            },
            .COOKIE => {
                try w.writeAll(", ");
                try s.write(w, .label, "COOKIE:");
                try w.writeByte(' ');
                try printCookieValue(w, opt.data);
            },
            .NSID => {
                try w.writeAll(", ");
                try s.write(w, .label, "NSID:");
                try w.writeByte(' ');
                try printNsidValue(w, opt.data);
            },
            .DAU => {
                try w.writeAll(", ");
                try s.write(w, .label, "DAU:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
            },
            .DHU => {
                try w.writeAll(", ");
                try s.write(w, .label, "DHU:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
            },
            .N3U => {
                try w.writeAll(", ");
                try s.write(w, .label, "N3U:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
            },
            .TCP_KEEPALIVE => {
                try w.writeAll(", ");
                try s.write(w, .label, "KEEPALIVE:");
                try w.writeByte(' ');
                try printKeepaliveValue(w, opt.data);
            },
            .REPORT_CHANNEL => {
                try w.writeAll(", ");
                try s.write(w, .label, "REPORT-CHANNEL:");
                try w.writeByte(' ');
                try printReportChannelValue(w, opt.data);
            },
            .EXTENDED_DNS_ERROR => {
                try w.writeAll(", ");
                try s.begin(w, .warn);
                try w.writeAll("EDE ");
                try printEdeValue(w, opt.data);
                try s.end(w, .warn);
            },
            .PADDING => {
                try w.writeAll(", ");
                try s.write(w, .label, "PADDING:");
                try w.print(" {d} B", .{opt.data.len});
            },
            else => {
                try w.writeAll(", ");
                try s.print(w, .label, "OPT{d}:", .{@backingInt(opt.code)});
                try w.writeByte(' ');
                try dns_text.writeHex(w, opt.data);
            },
        }
    }
    try w.writeByte('\n');
}

pub fn printVerbose(w: *std.Io.Writer, request_edns: ?dns.edns.EdnsOpt, response_edns: ?dns.edns.EdnsOpt) !void {
    return printVerboseStyled(w, Style.init(false), request_edns, response_edns);
}

pub fn printVerboseStyled(w: *std.Io.Writer, s: Style, request_edns: ?dns.edns.EdnsOpt, response_edns: ?dns.edns.EdnsOpt) !void {
    if (request_edns == null and response_edns == null) return;
    try s.write(w, .heading, "EDNS");
    try w.writeByte('\n');
    if (request_edns) |edns| {
        try s.write(w, .label, "Request:");
        try w.writeByte(' ');
        try printSummary(w, &edns);
        try w.writeByte('\n');
        if (edns.options.len != 0) {
            try s.write(w, .table_header, "Request options");
            try w.writeByte('\n');
            try printOptions(w, s, &edns);
        }
    }
    if (response_edns) |edns| {
        try s.write(w, .label, "Response:");
        try w.writeByte(' ');
        try printSummary(w, &edns);
        try w.writeByte('\n');
        if (edns.options.len != 0) {
            try s.write(w, .table_header, "Response options");
            try w.writeByte('\n');
            try printOptions(w, s, &edns);
        }
    }
    try printEcsStatus(w, s, request_edns, response_edns);
    try w.writeByte('\n');
}

fn printEcsStatus(w: *std.Io.Writer, s: Style, request_edns: ?dns.edns.EdnsOpt, response_edns: ?dns.edns.EdnsOpt) !void {
    const request_data = ecsOptionData(request_edns) orelse return;
    try s.write(w, .label, "ECS status:");
    try w.writeByte(' ');
    const response_data = ecsOptionData(response_edns) orelse {
        try s.write(w, .muted, "not returned");
        try w.writeByte('\n');
        return;
    };
    const request = dns.edns.EcsOption.parse(request_data) catch {
        try s.write(w, .warn, "malformed request");
        try w.writeByte('\n');
        return;
    };
    const response = dns.edns.EcsOption.parse(response_data) catch {
        try s.write(w, .warn, "malformed response");
        try w.writeByte('\n');
        return;
    };
    if (request.family != response.family or request.source_prefix_length != response.source_prefix_length or !std.mem.eql(u8, request.address, response.address)) {
        try s.write(w, .warn, "response mismatch");
        try w.writeByte('\n');
        return;
    }
    try s.write(w, .ok, "observed");
    try w.writeByte('\n');
}

fn ecsOptionData(edns: ?dns.edns.EdnsOpt) ?[]const u8 {
    const value = edns orelse return null;
    return dns.edns.findOption(&value, .CLIENT_SUBNET);
}

fn printSummary(w: *std.Io.Writer, edns: *const dns.edns.EdnsOpt) !void {
    try w.print("v{d}, UDP {d}, DO={}", .{ edns.version, edns.udp_size, edns.dnssec_ok });
}

fn printOptions(w: *std.Io.Writer, s: Style, edns: *const dns.edns.EdnsOpt) !void {
    for (edns.options) |opt| {
        switch (opt.code) {
            .CLIENT_SUBNET => {
                try s.write(w, .label, "ECS:");
                try w.writeByte(' ');
                try printEcsValue(w, opt.data);
                try w.writeByte('\n');
            },
            .COOKIE => {
                try s.write(w, .label, "COOKIE:");
                try w.writeByte(' ');
                try printCookieValue(w, opt.data);
                try w.writeByte('\n');
            },
            .NSID => {
                try s.write(w, .label, "NSID:");
                try w.writeByte(' ');
                try printNsidValue(w, opt.data);
                try w.writeByte('\n');
            },
            .DAU => {
                try s.write(w, .label, "DAU:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
                try w.writeByte('\n');
            },
            .DHU => {
                try s.write(w, .label, "DHU:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
                try w.writeByte('\n');
            },
            .N3U => {
                try s.write(w, .label, "N3U:");
                try w.writeByte(' ');
                try printByteList(w, opt.data);
                try w.writeByte('\n');
            },
            .TCP_KEEPALIVE => {
                try s.write(w, .label, "KEEPALIVE:");
                try w.writeByte(' ');
                try printKeepaliveValue(w, opt.data);
                try w.writeByte('\n');
            },
            .REPORT_CHANNEL => {
                try s.write(w, .label, "REPORT-CHANNEL:");
                try w.writeByte(' ');
                try printReportChannelValue(w, opt.data);
                try w.writeByte('\n');
            },
            .EXTENDED_DNS_ERROR => {
                try s.write(w, .warn, "EDE:");
                try w.writeByte(' ');
                try s.begin(w, .warn);
                try printEdeValue(w, opt.data);
                try s.end(w, .warn);
                try w.writeByte('\n');
            },
            .PADDING => {
                try s.write(w, .label, "PADDING:");
                try w.print(" {d} bytes\n", .{opt.data.len});
            },
            else => {
                try s.print(w, .label, "EDNS option {d}:", .{@backingInt(opt.code)});
                try w.writeByte(' ');
                try dns_text.writeHex(w, opt.data);
                try w.writeByte('\n');
            },
        }
    }
}

fn printEcsValue(w: *std.Io.Writer, data: []const u8) !void {
    const ecs = dns.edns.EcsOption.parse(data) catch {
        try w.writeAll("malformed ");
        try dns_text.writeHex(w, data);
        return;
    };
    if (ecs.family == 1) {
        var addr: [4]u8 = @splat(0);
        if (ecs.address.len > addr.len) return dns_text.writeHex(w, data);
        @memcpy(addr[0..ecs.address.len], ecs.address);
        try w.print("{d}.{d}.{d}.{d}/{d} scope/{d}", .{ addr[0], addr[1], addr[2], addr[3], ecs.source_prefix_length, ecs.scope_prefix_length });
    } else {
        var addr: [16]u8 = @splat(0);
        if (ecs.address.len > addr.len) return dns_text.writeHex(w, data);
        @memcpy(addr[0..ecs.address.len], ecs.address);
        try dns.writeIpv6(w, addr);
        try w.print("/{d} scope/{d}", .{ ecs.source_prefix_length, ecs.scope_prefix_length });
    }
}

fn printCookieValue(w: *std.Io.Writer, data: []const u8) !void {
    try w.writeAll("client=");
    if (data.len >= 8) {
        try dns_text.writeHex(w, data[0..8]);
        if (data.len > 8) {
            try w.writeAll(" server=");
            try dns_text.writeHex(w, data[8..]);
        }
    } else {
        try dns_text.writeHex(w, data);
    }
}

fn printNsidValue(w: *std.Io.Writer, data: []const u8) !void {
    try w.writeAll("hex=");
    try dns_text.writeHex(w, data);
    if (dns_text.isPrintable(data)) try w.print(" text=\"{s}\"", .{data});
}

fn printByteList(w: *std.Io.Writer, data: []const u8) !void {
    if (data.len == 0) {
        try w.writeAll("(empty)");
        return;
    }
    for (data, 0..) |b, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{d}", .{b});
    }
}

fn printKeepaliveValue(w: *std.Io.Writer, data: []const u8) !void {
    if (data.len == 0) {
        try w.writeAll("requested");
        return;
    }
    if (data.len != 2) {
        try dns_text.writeHex(w, data);
        return;
    }
    const tenths = std.mem.readInt(u16, data[0..2], .big);
    try w.print("{d}.{d}s", .{ tenths / 10, tenths % 10 });
}

fn printReportChannelValue(w: *std.Io.Writer, data: []const u8) !void {
    var pos: usize = 0;
    var buf: [255]u8 = undefined;
    const agent = dns.reconstructNameInto(data, &pos, &buf) catch {
        try dns_text.writeHex(w, data);
        return;
    };
    if (pos != data.len) {
        try dns_text.writeHex(w, data);
        return;
    }
    try w.writeAll(agent);
    if (!std.mem.endsWith(u8, agent, ".")) try w.writeByte('.');
}

fn printEdeValue(w: *std.Io.Writer, data: []const u8) !void {
    if (data.len < 2) {
        try dns_text.writeHex(w, data);
        return;
    }
    const code = std.mem.readInt(u16, data[0..2], .big);
    try w.print("{d} ({s})", .{ code, dns_text.edeName(code) });
    if (data.len > 2) {
        try w.writeAll(": ");
        if (dns_text.isPrintableUtf8(data[2..])) {
            try w.writeAll(data[2..]);
        } else {
            try dns_text.writeHex(w, data[2..]);
        }
    }
}
