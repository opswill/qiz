// Human output formatting for iterative DNS trace hops and root hints.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Server = @import("../options.zig").Server;
const dns_text = @import("dns_text.zig");

pub fn printStart(stdout: *std.Io.Writer, opts: *const Options, servers: []const Server) !void {
    var type_buf: [16]u8 = undefined;
    try stdout.writeAll("Trace ");
    try printAbsoluteName(stdout, opts.name.?);
    try stdout.print(" {s} over {s} (iterative, RD=0)\n", .{
        dns_text.typeName(opts.qtype, &type_buf),
        protocolName(opts.protocol),
    });
    if (opts.trace_roots.items.len != 0) {
        if (servers.len == 1) {
            try stdout.writeAll("Bootstrap: custom root ");
            try dns_text.writeHostPort(stdout, servers[0].host, servers[0].port);
            try stdout.writeByte('\n');
        } else {
            const preview_limit: usize = 3;
            const shown = @min(servers.len, preview_limit);
            try stdout.print("Bootstrap: {d} custom roots (", .{servers.len});
            for (servers[0..shown], 0..) |server, i| {
                if (i != 0) try stdout.writeAll(", ");
                try dns_text.writeHostPort(stdout, server.host, server.port);
            }
            if (servers.len > shown) try stdout.print(", +{d} more", .{servers.len - shown});
            try stdout.writeAll(")\n");
        }
    } else {
        try stdout.print("Bootstrap: {d} root servers, {d} addresses\n", .{ countUniqueServerNames(servers), servers.len });
    }
    if (opts.edns) try stdout.writeAll("DNSSEC: DO=1, validation disabled\n");
    if (opts.verbose) {
        if (opts.trace_roots.items.len != 0) {
            if (servers.len > 1) try printCustomRoots(stdout, servers);
        } else {
            try printRootHints(stdout, servers);
        }
    }
}

pub fn printHop(
    stdout: *std.Io.Writer,
    requested_protocol: Protocol,
    used_protocol: Protocol,
    step: u32,
    zone: []const u8,
    host: []const u8,
    server_name: []const u8,
    port: u16,
    elapsed_ms: u64,
    response_len: usize,
) !void {
    try stdout.print("\n{d}. Zone ", .{step});
    try printZoneName(stdout, zone);
    try stdout.writeAll("\n   Server: ");
    if (!std.mem.eql(u8, server_name, host)) {
        try printNamedHostPort(stdout, server_name, host, port);
    } else {
        try dns_text.writeHostPort(stdout, host, port);
    }
    try stdout.writeAll("\n   Transport: ");
    if (requested_protocol == .udp and used_protocol == .tcp) {
        try stdout.writeAll("UDP -> TCP");
    } else {
        try stdout.writeAll(protocolName(used_protocol));
    }
    try stdout.print("\n   Time: {d} ms\n   Response: {d} B\n", .{ elapsed_ms, response_len });
}

pub fn printCnameNotFollowed(
    stdout: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    target: []const u8,
) !void {
    try stdout.writeAll("   Note: CNAME target ");
    try dns_text.writeName(stdout, allocator, opts, target);
    try stdout.writeAll(" was not followed\n");
}

pub fn printResult(stdout: *std.Io.Writer, full_rcode: u16, state: []const u8, referral_owner: ?[]const u8) !void {
    var rcode_buf: [16]u8 = undefined;
    try stdout.print("   Result: {s}, {s}", .{ dns_text.rcodeName(full_rcode, &rcode_buf), state });
    if (referral_owner) |owner| {
        try stdout.writeAll(" to ");
        try printZoneName(stdout, owner);
    }
    try stdout.writeByte('\n');
}

pub fn printDelegation(stdout: *std.Io.Writer, ns_count: usize, address_count: usize, selected: ?Server) !void {
    try stdout.print("   Delegation: {d} NS, {d} addresses\n", .{ ns_count, address_count });
    if (selected) |server| {
        try stdout.writeAll("   Next: ");
        if (std.mem.eql(u8, server.original, server.host)) {
            try writeBracketedHost(stdout, server.host);
        } else {
            try printNamedAddress(stdout, server.original, server.host);
        }
        try stdout.writeByte('\n');
    }
}

fn writeBracketedHost(stdout: *std.Io.Writer, host: []const u8) !void {
    const parsed = dns.ip_literal.parse(host) catch {
        if (std.mem.findScalar(u8, host, ':') != null) {
            try stdout.print("[{s}]", .{host});
        } else {
            try stdout.writeAll(host);
        }
        return;
    };
    switch (parsed) {
        .ip4 => |ip| try stdout.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }),
        .ip6 => |ip| {
            try stdout.writeByte('[');
            try dns.writeIpv6(stdout, ip);
            try stdout.writeByte(']');
        },
    }
}

fn printNamedHostPort(stdout: *std.Io.Writer, name: []const u8, host: []const u8, port: u16) !void {
    try printNamedAddress(stdout, name, host);
    try stdout.print(":{d}", .{port});
}

fn printNamedAddress(stdout: *std.Io.Writer, name: []const u8, host: []const u8) !void {
    try stdout.print("{s} [", .{name});
    try writeAddress(stdout, host);
    try stdout.writeByte(']');
}

fn writeAddress(stdout: *std.Io.Writer, host: []const u8) !void {
    const parsed = dns.ip_literal.parse(host) catch return stdout.writeAll(host);
    switch (parsed) {
        .ip4 => |ip| try stdout.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }),
        .ip6 => |ip| try dns.writeIpv6(stdout, ip),
    }
}

fn protocolName(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .udp => "UDP",
        .tcp => "TCP",
        .dot => "DoT",
        .doh => "DoH",
        .doq => "DoQ",
    };
}

fn printAbsoluteName(stdout: *std.Io.Writer, name: []const u8) !void {
    try stdout.writeAll(name);
    if (!std.mem.endsWith(u8, name, ".")) try stdout.writeByte('.');
}

fn printZoneName(stdout: *std.Io.Writer, name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "root")) return stdout.writeAll(".");
    try printAbsoluteName(stdout, name);
}

fn countUniqueServerNames(servers: []const Server) usize {
    var count: usize = 0;
    for (servers, 0..) |server, i| {
        var seen = false;
        for (servers[0..i]) |prev| {
            if (std.ascii.eqlIgnoreCase(trimDot(prev.original), trimDot(server.original))) {
                seen = true;
                break;
            }
        }
        if (!seen) count += 1;
    }
    return count;
}

fn printCustomRoots(stdout: *std.Io.Writer, servers: []const Server) !void {
    if (servers.len == 0) return;
    try stdout.writeAll("\nCustom roots\n");
    for (servers) |server| {
        try dns_text.writeHostPort(stdout, server.host, server.port);
        try stdout.writeByte('\n');
    }
}

fn printRootHints(stdout: *std.Io.Writer, servers: []const Server) !void {
    if (servers.len == 0) return;
    try stdout.writeAll("\nRoot hints\nNAME                 IPv4             IPv6\n");
    for (servers, 0..) |server, i| {
        var seen = false;
        for (servers[0..i]) |prev| {
            if (std.ascii.eqlIgnoreCase(trimDot(prev.original), trimDot(server.original))) {
                seen = true;
                break;
            }
        }
        if (seen) continue;

        try dns_text.printPadded(stdout, server.original, 20);
        try stdout.writeAll(" ");
        try dns_text.printPadded(stdout, findServerAddress(servers, server.original, false) orelse "-", 16);
        try stdout.writeAll(" ");
        try stdout.writeAll(findServerAddress(servers, server.original, true) orelse "-");
        try stdout.writeByte('\n');
    }
}

fn findServerAddress(servers: []const Server, name: []const u8, want_v6: bool) ?[]const u8 {
    for (servers) |server| {
        if (!std.ascii.eqlIgnoreCase(trimDot(server.original), trimDot(name))) continue;
        const is_v6 = std.mem.findScalar(u8, server.host, ':') != null;
        if (is_v6 == want_v6) return server.host;
    }
    return null;
}

fn trimDot(name: []const u8) []const u8 {
    return if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
}
