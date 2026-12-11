// Human-readable EDNS summary and verbose option formatting.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const dns_text = @import("dns_text.zig");

pub fn printDefault(w: *std.Io.Writer, response_edns: ?dns.edns.EdnsOpt) !void {
    const edns = response_edns orelse return;
    try w.print("EDNS: v{d}, UDP {d}", .{ edns.version, edns.udp_size });
    if (edns.dnssec_ok) try w.writeAll(", DO");
    for (edns.options) |opt| {
        switch (opt.code) {
            .CLIENT_SUBNET => {
                try w.writeAll(", ECS: ");
                try printEcsValue(w, opt.data);
            },
            .COOKIE => {
                try w.writeAll(", COOKIE: ");
                try printCookieValue(w, opt.data);
            },
            .NSID => {
                try w.writeAll(", NSID: ");
                try printNsidValue(w, opt.data);
            },
            .EXTENDED_DNS_ERROR => {
                try w.writeAll(", EDE ");
                try printEdeValue(w, opt.data);
            },
            .PADDING => try w.print(", PADDING: {d} B", .{opt.data.len}),
            else => {
                try w.print(", OPT{d}: ", .{@backingInt(opt.code)});
                try dns_text.writeHex(w, opt.data);
            },
        }
    }
    try w.writeByte('\n');
}

pub fn printVerbose(w: *std.Io.Writer, request_edns: ?dns.edns.EdnsOpt, response_edns: ?dns.edns.EdnsOpt) !void {
    if (request_edns == null and response_edns == null) return;
    try w.writeAll("EDNS\n");
    if (request_edns) |edns| {
        try w.writeAll("Request: ");
        try printSummary(w, &edns);
        try w.writeByte('\n');
        if (edns.options.len != 0) {
            try w.writeAll("Request options\n");
            try printOptions(w, &edns);
        }
    }
    if (response_edns) |edns| {
        try w.writeAll("Response: ");
        try printSummary(w, &edns);
        try w.writeByte('\n');
        if (edns.options.len != 0) {
            try w.writeAll("Response options\n");
            try printOptions(w, &edns);
        }
    }
    try printEcsStatus(w, request_edns, response_edns);
    try w.writeByte('\n');
}

fn printEcsStatus(w: *std.Io.Writer, request_edns: ?dns.edns.EdnsOpt, response_edns: ?dns.edns.EdnsOpt) !void {
    const request_data = ecsOptionData(request_edns) orelse return;
    const response_data = ecsOptionData(response_edns) orelse return w.writeAll("ECS status: not returned\n");
    const request = dns.edns.EcsOption.parse(request_data) catch return w.writeAll("ECS status: malformed request\n");
    const response = dns.edns.EcsOption.parse(response_data) catch return w.writeAll("ECS status: malformed response\n");
    if (request.family != response.family or request.source_prefix_length != response.source_prefix_length or !std.mem.eql(u8, request.address, response.address)) {
        return w.writeAll("ECS status: response mismatch\n");
    }
    try w.writeAll("ECS status: observed\n");
}

fn ecsOptionData(edns: ?dns.edns.EdnsOpt) ?[]const u8 {
    const value = edns orelse return null;
    return dns.edns.findOption(&value, .CLIENT_SUBNET);
}

fn printSummary(w: *std.Io.Writer, edns: *const dns.edns.EdnsOpt) !void {
    try w.print("v{d}, UDP {d}, DO={}", .{ edns.version, edns.udp_size, edns.dnssec_ok });
}

fn printOptions(w: *std.Io.Writer, edns: *const dns.edns.EdnsOpt) !void {
    for (edns.options) |opt| {
        switch (opt.code) {
            .CLIENT_SUBNET => {
                try w.writeAll("ECS: ");
                try printEcsValue(w, opt.data);
                try w.writeByte('\n');
            },
            .COOKIE => {
                try w.writeAll("COOKIE: ");
                try printCookieValue(w, opt.data);
                try w.writeByte('\n');
            },
            .NSID => {
                try w.writeAll("NSID: ");
                try printNsidValue(w, opt.data);
                try w.writeByte('\n');
            },
            .EXTENDED_DNS_ERROR => {
                try w.writeAll("EDE: ");
                try printEdeValue(w, opt.data);
                try w.writeByte('\n');
            },
            .PADDING => try w.print("PADDING: {d} bytes\n", .{opt.data.len}),
            else => {
                try w.print("EDNS option {d}: ", .{@backingInt(opt.code)});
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
