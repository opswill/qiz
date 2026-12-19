// Human and JSON output formatting for iterative DNS trace hops and root hints.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Server = @import("../options.zig").Server;
const dns_text = @import("dns_text.zig");
const json_output = @import("json.zig");
const style_mod = @import("style.zig");
const Style = style_mod.Style;

pub fn printStart(stdout: *std.Io.Writer, opts: *const Options, servers: []const Server) !void {
    const s = Style.init(opts.color_enabled);
    var type_buf: [16]u8 = undefined;
    try s.write(stdout, .label, "Trace");
    try stdout.writeByte(' ');
    try s.begin(stdout, .primary);
    try printAbsoluteName(stdout, opts.name.?);
    try s.end(stdout, .primary);
    try stdout.writeByte(' ');
    try s.write(stdout, .rr_type, dns_text.typeName(opts.qtype, &type_buf));
    try stdout.writeByte(' ');
    try s.write(stdout, .muted, "over");
    try stdout.writeByte(' ');
    try s.write(stdout, .info, protocolName(opts.protocol));
    try s.write(stdout, .muted, " (iterative, RD=0)");
    try stdout.writeByte('\n');
    if (opts.trace_roots.items.len != 0) {
        try s.write(stdout, .label, "Bootstrap:");
        if (servers.len == 1) {
            try stdout.writeAll(" custom root ");
            try dns_text.writeHostPort(stdout, servers[0].host, servers[0].port);
            try stdout.writeByte('\n');
        } else {
            const preview_limit: usize = 3;
            const shown = @min(servers.len, preview_limit);
            try stdout.print(" {d} custom roots (", .{servers.len});
            for (servers[0..shown], 0..) |server, i| {
                if (i != 0) try stdout.writeAll(", ");
                try dns_text.writeHostPort(stdout, server.host, server.port);
            }
            if (servers.len > shown) try stdout.print(", +{d} more", .{servers.len - shown});
            try stdout.writeAll(")\n");
        }
    } else {
        try s.write(stdout, .label, "Bootstrap:");
        try stdout.print(" {d} root servers, {d} addresses\n", .{ countUniqueServerNames(servers), servers.len });
    }
    if (opts.edns) {
        try s.write(stdout, .label, "DNSSEC:");
        try stdout.writeByte(' ');
        try s.write(stdout, .muted, "DO=1, validation disabled");
        try stdout.writeByte('\n');
    }
    if (opts.verbose) {
        if (opts.trace_roots.items.len != 0) {
            if (servers.len > 1) try printCustomRoots(stdout, s, servers);
        } else {
            try printRootHints(stdout, s, servers);
        }
    }
}

pub fn printHop(
    stdout: *std.Io.Writer,
    color_enabled: bool,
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
    const s = Style.init(color_enabled);
    try stdout.writeByte('\n');
    try s.begin(stdout, .heading);
    try stdout.print("{d}. Zone ", .{step});
    try printZoneName(stdout, zone);
    try s.end(stdout, .heading);
    try stdout.writeAll("\n   ");
    try s.write(stdout, .label, "Server:");
    try stdout.writeByte(' ');
    if (!std.mem.eql(u8, server_name, host)) {
        try printNamedHostPort(stdout, server_name, host, port);
    } else {
        try dns_text.writeHostPort(stdout, host, port);
    }
    try stdout.writeAll("\n   ");
    try s.write(stdout, .label, "Transport:");
    try stdout.writeByte(' ');
    if (requested_protocol == .udp and used_protocol == .tcp) {
        try s.write(stdout, .warn, "UDP -> TCP");
    } else {
        try s.write(stdout, .info, protocolName(used_protocol));
    }
    try stdout.writeAll("\n   ");
    try s.write(stdout, .label, "Time:");
    try stdout.print(" {d} ms\n   ", .{elapsed_ms});
    try s.write(stdout, .label, "Response:");
    try stdout.print(" {d} B\n", .{response_len});
}

pub fn printCnameNotFollowed(
    stdout: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    target: []const u8,
) !void {
    const s = Style.init(opts.color_enabled);
    try stdout.writeAll("   ");
    try s.write(stdout, .info, "Note:");
    try stdout.writeAll(" CNAME target ");
    try dns_text.writeName(stdout, allocator, opts, target);
    try stdout.writeAll(" was not followed\n");
}

pub fn printCnameFollowed(
    stdout: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    target: []const u8,
) !void {
    const s = Style.init(opts.color_enabled);
    try stdout.writeAll("   ");
    try s.write(stdout, .info, "Note:");
    try stdout.writeAll(" Following CNAME target ");
    try dns_text.writeName(stdout, allocator, opts, target);
    try stdout.writeByte('\n');
}

pub fn printNote(stdout: *std.Io.Writer, color_enabled: bool, text: []const u8) !void {
    const s = Style.init(color_enabled);
    try stdout.writeAll("   ");
    try s.write(stdout, .info, "Note:");
    try stdout.print(" {s}\n", .{text});
}

pub fn printWarning(stdout: *std.Io.Writer, color_enabled: bool, text: []const u8) !void {
    const s = Style.init(color_enabled);
    try stdout.writeAll("   ");
    try s.write(stdout, .warn, "Warning:");
    try stdout.print(" {s}\n", .{text});
}

pub fn printComplete(stdout: *std.Io.Writer, color_enabled: bool, query_count: u32, detail: []const u8) !void {
    const s = Style.init(color_enabled);
    try s.write(stdout, .ok, "Trace complete:");
    try stdout.print(" {d} queries, {s}\n", .{ query_count, detail });
}

pub fn printStopped(stdout: *std.Io.Writer, color_enabled: bool, leading_newline: bool, detail: []const u8) !void {
    const s = Style.init(color_enabled);
    if (leading_newline) try stdout.writeByte('\n');
    try s.write(stdout, .err, "Trace stopped:");
    try stdout.print(" {s}\n", .{detail});
}

pub fn printStoppedStatus(stdout: *std.Io.Writer, color_enabled: bool, rcode_name: []const u8, query_count: u32) !void {
    const s = Style.init(color_enabled);
    try s.write(stdout, .err, "Trace stopped:");
    try stdout.print(" status {s} ({d} queries)\n", .{ rcode_name, query_count });
}

pub fn printResult(stdout: *std.Io.Writer, color_enabled: bool, full_rcode: u16, state: []const u8, referral_owner: ?[]const u8) !void {
    const s = Style.init(color_enabled);
    var rcode_buf: [16]u8 = undefined;
    try stdout.writeAll("   ");
    try s.write(stdout, .label, "Result:");
    try stdout.writeByte(' ');
    try s.write(stdout, style_mod.rcodeRole(full_rcode), dns_text.rcodeName(full_rcode, &rcode_buf));
    try stdout.writeAll(", ");
    const state_role: style_mod.Role = if (std.mem.startsWith(u8, state, "authoritative"))
        .ok
    else if (std.mem.eql(u8, state, "referral"))
        .info
    else if (std.mem.startsWith(u8, state, "non-authoritative"))
        .warn
    else
        .err;
    try s.write(stdout, state_role, state);
    if (referral_owner) |owner| {
        try stdout.writeAll(" to ");
        try s.begin(stdout, .primary);
        try printZoneName(stdout, owner);
        try s.end(stdout, .primary);
    }
    try stdout.writeByte('\n');
}

pub fn printDelegation(stdout: *std.Io.Writer, color_enabled: bool, ns_count: usize, address_count: usize, selected: ?Server) !void {
    const s = Style.init(color_enabled);
    try stdout.writeAll("   ");
    try s.write(stdout, .label, "Delegation:");
    try stdout.print(" {d} NS, {d} addresses\n", .{ ns_count, address_count });
    if (selected) |server| {
        try stdout.writeAll("   ");
        try s.write(stdout, .label, "Next:");
        try stdout.writeByte(' ');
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

fn printCustomRoots(stdout: *std.Io.Writer, s: Style, servers: []const Server) !void {
    if (servers.len == 0) return;
    try stdout.writeByte('\n');
    try s.write(stdout, .heading, "Custom roots");
    try stdout.writeByte('\n');
    for (servers) |server| {
        try dns_text.writeHostPort(stdout, server.host, server.port);
        try stdout.writeByte('\n');
    }
}

fn printRootHints(stdout: *std.Io.Writer, s: Style, servers: []const Server) !void {
    if (servers.len == 0) return;
    try stdout.writeByte('\n');
    try s.write(stdout, .heading, "Root hints");
    try stdout.writeByte('\n');
    try s.write(stdout, .table_header, "NAME                 IPv4             IPv6");
    try stdout.writeByte('\n');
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

pub const HopKind = enum {
    referral,
    authoritative_answer,
    authoritative_nodata,
    authoritative_nxdomain,
    non_authoritative_cname_referral,
    non_authoritative_answer,
    @"error",

    pub fn label(self: HopKind) []const u8 {
        return switch (self) {
            .referral => "referral",
            .authoritative_answer => "authoritative_answer",
            .authoritative_nodata => "authoritative_nodata",
            .authoritative_nxdomain => "authoritative_nxdomain",
            .non_authoritative_cname_referral => "non_authoritative_cname_referral",
            .non_authoritative_answer => "non_authoritative_answer",
            .@"error" => "error",
        };
    }
};

pub const Outcome = enum {
    authoritative_answer,
    authoritative_nodata,
    authoritative_nxdomain,
    error_rcode,
    non_authoritative_cname_referral,
    non_authoritative_answer,
    cname_loop,
    no_delegation_progress,
    no_usable_glue,
    max_queries_reached,
    timeout,
    network_error,

    pub fn label(self: Outcome) []const u8 {
        return switch (self) {
            .authoritative_answer => "authoritative_answer",
            .authoritative_nodata => "authoritative_nodata",
            .authoritative_nxdomain => "authoritative_nxdomain",
            .error_rcode => "error_rcode",
            .non_authoritative_cname_referral => "non_authoritative_cname_referral",
            .non_authoritative_answer => "non_authoritative_answer",
            .cname_loop => "cname_loop",
            .no_delegation_progress => "no_delegation_progress",
            .no_usable_glue => "no_usable_glue",
            .max_queries_reached => "max_queries_reached",
            .timeout => "timeout",
            .network_error => "network_error",
        };
    }
};

pub const DelegationInfo = struct {
    zone: ?[]const u8,
    ns_names: []const []const u8,
    addresses: []const Server,
    next: ?Server,
    resolved_via_system: bool,
};

pub const HopRecord = struct {
    step: u32,
    zone: []const u8,
    server_name: []const u8,
    server_host: []const u8,
    server_port: u16,
    protocol: Protocol,
    elapsed_ms: u64,
    retries: u16,
    packet: []const u8,
    header: dns.Header,
    full_rcode: u16,
    kind: HopKind,
    cname_not_followed: ?[]const u8 = null,
    cname_followed: ?[]const u8 = null,
    delegation: ?DelegationInfo = null,
};

pub const JsonRecorder = struct {
    allocator: std.mem.Allocator,
    bootstrap: std.Io.Writer.Allocating,
    hops: std.Io.Writer.Allocating,
    hop_count: u32 = 0,

    pub fn init(allocator: std.mem.Allocator) JsonRecorder {
        return .{
            .allocator = allocator,
            .bootstrap = .init(allocator),
            .hops = .init(allocator),
        };
    }

    pub fn deinit(self: *JsonRecorder) void {
        self.bootstrap.deinit();
        self.hops.deinit();
    }

    pub fn recordBootstrap(self: *JsonRecorder, opts: *const Options, servers: []const Server) !void {
        const w = &self.bootstrap.writer;
        const is_custom = opts.trace_roots.items.len != 0;
        const mode = if (is_custom) "custom_roots" else "root_hints";
        const server_count = if (is_custom) servers.len else countUniqueServerNames(servers);
        writeBootstrapJson(w, mode, server_count, servers, is_custom or opts.verbose) catch |err| switch (err) {
            error.WriteFailed => return error.OutOfMemory,
        };
    }

    pub fn appendHop(self: *JsonRecorder, opts: *const Options, display_opts: *const Options, hop: HopRecord) !void {
        const w = &self.hops.writer;
        if (self.hop_count != 0) {
            w.writeByte(',') catch return error.OutOfMemory;
        }
        writeHopJson(w, self.allocator, opts, display_opts, hop) catch |err| switch (err) {
            error.WriteFailed => return error.OutOfMemory,
            else => |e| return e,
        };
        self.hop_count += 1;
    }

    pub fn finish(
        self: *JsonRecorder,
        stdout: *std.Io.Writer,
        opts: *const Options,
        complete: bool,
        outcome: Outcome,
        reason: ?[]const u8,
        err: ?anyerror,
        query_count: u32,
        elapsed_ms: u64,
    ) !void {
        var doc: std.Io.Writer.Allocating = .init(self.allocator);
        defer doc.deinit();
        writeTraceDocument(&doc.writer, opts, self.bootstrap.written(), self.hops.written(), self.hop_count, complete, outcome, reason, err, query_count, elapsed_ms) catch |write_err| switch (write_err) {
            error.WriteFailed => return error.OutOfMemory,
        };
        try stdout.writeAll(doc.written());
    }
};

fn writeBootstrapJson(
    w: *std.Io.Writer,
    mode: []const u8,
    server_count: usize,
    servers: []const Server,
    include_servers: bool,
) !void {
    try w.print("{{\"mode\":\"{s}\",\"server_count\":{d},\"address_count\":{d}", .{
        mode,
        server_count,
        servers.len,
    });
    if (include_servers) {
        try w.writeAll(",\"servers\":[");
        for (servers, 0..) |server, i| {
            if (i != 0) try w.writeByte(',');
            try writeServerRefJson(w, server);
        }
        try w.writeByte(']');
    }
    try w.writeByte('}');
}

fn writeHopJson(
    w: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    display_opts: *const Options,
    hop: HopRecord,
) !void {
    const response_edns = try dns.edns.parseEdnsFromPacket(hop.packet, allocator);
    defer if (response_edns) |edns| edns.deinitView(allocator);

    var rcode_buf: [16]u8 = undefined;
    try w.print("{{\"step\":{d},\"zone\":", .{hop.step});
    try writeZoneJsonString(w, hop.zone);
    try w.writeAll(",\"server\":{\"name\":");
    if (!std.mem.eql(u8, hop.server_name, hop.server_host)) {
        try dns_text.writeJsonString(w, hop.server_name);
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"address\":");
    try writeAddressJsonString(w, hop.server_host);
    try w.print(",\"port\":{d},\"protocol\":\"{s}\"}}", .{ hop.server_port, @tagName(hop.protocol) });

    try w.print(",\"timing\":{{\"query_ms\":{d},\"tcp_fallback\":{},\"retries\":{d}}}", .{
        hop.elapsed_ms,
        dns_text.isTcpFallback(opts, hop.protocol),
        hop.retries,
    });

    try w.print(",\"result\":{{\"kind\":\"{s}\",\"authoritative\":{}", .{
        hop.kind.label(),
        hop.header.aa == 1,
    });
    if (hop.cname_not_followed) |target| {
        try w.writeAll(",\"cname_not_followed\":");
        try dns_text.writeJsonName(w, allocator, display_opts, target);
    }
    if (hop.cname_followed) |target| {
        try w.writeAll(",\"cname_followed\":");
        try dns_text.writeJsonName(w, allocator, display_opts, target);
    }
    try w.writeByte('}');

    if (hop.delegation) |deleg| {
        try w.writeAll(",\"delegation\":{\"zone\":");
        if (deleg.zone) |z| {
            try writeZoneJsonString(w, z);
        } else {
            try w.writeAll("null");
        }
        try w.writeAll(",\"ns_names\":[");
        for (deleg.ns_names, 0..) |ns, i| {
            if (i != 0) try w.writeByte(',');
            try dns_text.writeJsonName(w, allocator, display_opts, ns);
        }
        try w.writeAll("],\"addresses\":[");
        for (deleg.addresses, 0..) |addr, i| {
            if (i != 0) try w.writeByte(',');
            try writeServerRefJson(w, addr);
        }
        try w.writeAll("],\"next\":");
        if (deleg.next) |next_srv| {
            try writeServerRefJson(w, next_srv);
        } else {
            try w.writeAll("null");
        }
        try w.print(",\"resolved_via_system\":{}}}", .{deleg.resolved_via_system});
    }

    try w.print(",\"response\":{{\"rcode\":\"{s}\",\"answer_count\":{d},\"size_bytes\":{d},\"flags\":{{\"aa\":{},\"tc\":{},\"rd\":{},\"ra\":{},\"ad\":{},\"cd\":{}}}", .{
        dns_text.rcodeName(hop.full_rcode, &rcode_buf),
        hop.header.ancount,
        hop.packet.len,
        hop.header.aa == 1,
        hop.header.tc == 1,
        hop.header.rd == 1,
        hop.header.ra == 1,
        hop.header.ad == 1,
        hop.header.cd == 1,
    });
    try json_output.printSections(w, allocator, display_opts, hop.packet, hop.header);
    if (response_edns) |edns| try json_output.printEdns(w, &edns);
    try w.writeAll("}}");
}

fn writeTraceDocument(
    w: *std.Io.Writer,
    opts: *const Options,
    bootstrap_json: []const u8,
    hops_json: []const u8,
    hop_count: u32,
    complete: bool,
    outcome: Outcome,
    reason: ?[]const u8,
    err: ?anyerror,
    query_count: u32,
    elapsed_ms: u64,
) !void {
    var qtype_buf: [16]u8 = undefined;
    var qclass_buf: [16]u8 = undefined;
    try w.writeAll("{\"query\":{\"name\":");
    try dns_text.writeJsonString(w, opts.name.?);
    try w.print(",\"type\":\"{s}\",\"class\":\"{s}\",\"flags\":{{\"rd\":false,\"cd\":{},\"ad\":{}}}}},\"protocol\":\"{s}\",\"edns\":{},\"do\":{}", .{
        dns_text.typeName(opts.qtype, &qtype_buf),
        dns_text.className(opts.qclass, &qclass_buf),
        opts.cd,
        opts.ad,
        @tagName(opts.protocol),
        opts.edns,
        opts.edns,
    });
    if (opts.proxy) |proxy| {
        try w.writeAll(",\"proxy\":{\"scheme\":\"socks5\",\"address\":");
        try dns_text.writeJsonString(w, proxy.host);
        try w.print(",\"port\":{d},\"auth\":{}}}", .{ proxy.port, proxy.username != null });
    }
    try w.writeAll(",\"bootstrap\":");
    if (bootstrap_json.len != 0) {
        try w.writeAll(bootstrap_json);
    } else {
        try w.writeAll("null");
    }
    try w.print(",\"complete\":{},\"outcome\":\"{s}\",\"reason\":", .{ complete, outcome.label() });
    if (reason) |r| {
        try dns_text.writeJsonString(w, r);
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"error\":");
    if (err) |e| {
        try w.writeAll("{\"code\":");
        try dns_text.writeJsonString(w, @errorName(e));
        try w.writeAll(",\"message\":");
        try dns_text.writeJsonString(w, dns_text.errorDescription(e));
        try w.writeByte('}');
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"hops\":[");
    try w.writeAll(hops_json);
    try w.print("],\"stats\":{{\"queries\":{d},\"hops\":{d},\"elapsed_ms\":{d}}}}}\n", .{
        query_count,
        hop_count,
        elapsed_ms,
    });
}

fn writeServerRefJson(w: *std.Io.Writer, server: Server) !void {
    try w.writeAll("{\"name\":");
    if (!std.mem.eql(u8, server.original, server.host)) {
        try dns_text.writeJsonString(w, server.original);
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"address\":");
    try writeAddressJsonString(w, server.host);
    try w.print(",\"port\":{d}}}", .{server.port});
}

fn writeZoneJsonString(w: *std.Io.Writer, name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "root")) {
        try w.writeAll("\".\"");
        return;
    }
    var buf: [256]u8 = undefined;
    if (std.mem.endsWith(u8, name, ".")) {
        try dns_text.writeJsonString(w, name);
    } else if (name.len + 1 <= buf.len) {
        @memcpy(buf[0..name.len], name);
        buf[name.len] = '.';
        try dns_text.writeJsonString(w, buf[0 .. name.len + 1]);
    } else {
        try dns_text.writeJsonString(w, name);
    }
}

fn writeAddressJsonString(w: *std.Io.Writer, host: []const u8) !void {
    const parsed = dns.ip_literal.parse(host) catch return dns_text.writeJsonString(w, host);
    var buf: [64]u8 = undefined;
    var tmp = std.Io.Writer.fixed(&buf);
    switch (parsed) {
        .ip4 => |ip| tmp.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch return dns_text.writeJsonString(w, host),
        .ip6 => |ip| dns.writeIpv6(&tmp, ip) catch return dns_text.writeJsonString(w, host),
    }
    try dns_text.writeJsonString(w, buf[0..tmp.end]);
}
