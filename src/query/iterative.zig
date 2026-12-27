// Shared iterative DNS resolution primitives, built-in root hints, referral parsing, and cached zone NS resolver.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const AddressFamily = @import("../options.zig").AddressFamily;
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Server = @import("../options.zig").Server;
const request = @import("request.zig");
const execute = @import("execute.zig");
const resolver_config = @import("resolver_config.zig");
const dns_text = @import("../output/dns_text.zig");
const diag_types = @import("../query_diagnostics.zig");

/// Built-in root server hints (both IPv4 and IPv6) keyed by hostname.
/// IPv6 addresses are listed first so that iterative queries preferentially use the
/// path that is less likely to be intercepted by transparent DNS proxies.
pub const root_hints = [_]struct { name: []const u8, ip: []const u8 }{
    .{ .name = "a.root-servers.net", .ip = "2001:503:ba3e::2:30" },
    .{ .name = "b.root-servers.net", .ip = "2801:1b8:10::b" },
    .{ .name = "c.root-servers.net", .ip = "2001:500:2::c" },
    .{ .name = "d.root-servers.net", .ip = "2001:500:2d::d" },
    .{ .name = "e.root-servers.net", .ip = "2001:500:a8::e" },
    .{ .name = "f.root-servers.net", .ip = "2001:500:2f::f" },
    .{ .name = "g.root-servers.net", .ip = "2001:500:12::d0d" },
    .{ .name = "h.root-servers.net", .ip = "2001:500:1::53" },
    .{ .name = "i.root-servers.net", .ip = "2001:7fe::53" },
    .{ .name = "j.root-servers.net", .ip = "2001:503:c27::2:30" },
    .{ .name = "k.root-servers.net", .ip = "2001:7fd::1" },
    .{ .name = "l.root-servers.net", .ip = "2001:500:9f::42" },
    .{ .name = "m.root-servers.net", .ip = "2001:dc3::35" },
    .{ .name = "a.root-servers.net", .ip = "198.41.0.4" },
    .{ .name = "b.root-servers.net", .ip = "170.247.170.2" },
    .{ .name = "c.root-servers.net", .ip = "192.33.4.12" },
    .{ .name = "d.root-servers.net", .ip = "199.7.91.13" },
    .{ .name = "e.root-servers.net", .ip = "192.203.230.10" },
    .{ .name = "f.root-servers.net", .ip = "192.5.5.241" },
    .{ .name = "g.root-servers.net", .ip = "192.112.36.4" },
    .{ .name = "h.root-servers.net", .ip = "198.97.190.53" },
    .{ .name = "i.root-servers.net", .ip = "192.36.148.17" },
    .{ .name = "j.root-servers.net", .ip = "192.58.128.30" },
    .{ .name = "k.root-servers.net", .ip = "193.0.14.129" },
    .{ .name = "l.root-servers.net", .ip = "199.7.83.42" },
    .{ .name = "m.root-servers.net", .ip = "202.12.27.33" },
};

pub const ReferralInfo = struct {
    owner: ?[]u8 = null,
    ns_names: std.ArrayList([]u8) = .empty,
    servers: std.ArrayList(Server) = .empty,

    pub fn deinit(self: *ReferralInfo, allocator: std.mem.Allocator) void {
        if (self.owner) |owner| allocator.free(owner);
        for (self.ns_names.items) |name| allocator.free(name);
        self.ns_names.deinit(allocator);
        freeServerList(allocator, &self.servers);
    }
};

pub fn shouldFailoverRcode(rcode: u16) bool {
    // Fail over across delegated servers on FORMERR, SERVFAIL, NOTIMP, or REFUSED.
    return rcode == 1 or rcode == 2 or rcode == 4 or rcode == 5;
}

/// Parses Authority NS records and matching in-bailiwick (RFC 9471) glue A/AAAA records.
pub fn parseReferral(
    allocator: std.mem.Allocator,
    packet: []const u8,
    family: AddressFamily,
    parent_zone: ?[]const u8,
) !ReferralInfo {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    try dns.skipRecords(packet, &pos, header.ancount);

    var info: ReferralInfo = .{};
    errdefer info.deinit(allocator);

    for (0..header.nscount) |_| {
        const rr = try dns.parseResourceRecord(packet, &pos, allocator);
        defer allocator.free(rr.name);
        if (rr.rtype != 2) continue;
        if (info.owner) |owner| {
            if (!std.ascii.eqlIgnoreCase(trimDot(rr.name), trimDot(owner))) continue;
        }
        const off = @intFromPtr(rr.rdata.ptr) - @intFromPtr(packet.ptr);
        var name_pos: usize = off;
        const ns_name = try dns.reconstructName(packet, &name_pos, allocator);
        errdefer allocator.free(ns_name);
        if (name_pos != off + rr.rdata.len) return error.InvalidDnsResponse;
        if (info.owner == null) info.owner = try allocator.dupe(u8, rr.name);
        try info.ns_names.append(allocator, ns_name);
    }

    // Sibling glue (RFC 9471) belongs to the responding parent zone; when unknown, scope to referral_owner.
    const bailiwick_zone = parent_zone orelse info.owner;
    if (bailiwick_zone) |zone| {
        for (0..header.arcount) |_| {
            const rr = try dns.parseResourceRecord(packet, &pos, allocator);
            defer allocator.free(rr.name);
            if (rr.rtype != 1 and rr.rtype != 28) continue;
            if (family == .ipv4 and rr.rtype != 1) continue;
            if (family == .ipv6 and rr.rtype != 28) continue;
            if (!containsName(info.ns_names.items, rr.name)) continue;
            if (!isSubdomainOf(rr.name, zone)) continue;
            const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse continue;
            errdefer allocator.free(ip);
            const name_copy = try allocator.dupe(u8, rr.name);
            errdefer allocator.free(name_copy);
            try info.servers.append(allocator, .{ .original = name_copy, .host = ip, .port = 53, .owned_host = true });
        }
    }

    return info;
}

/// An NS address must belong to the delegated name, never an unrelated Answer RR.
pub const NsAddresses = struct {
    packet: []const u8,
    pos: usize = 12,
    remaining: u16,
    name: []const u8,
    qtype: u16,

    pub fn init(packet: []const u8, name: []const u8, qtype: u16) !NsAddresses {
        const header = try dns.parseHeader(packet);
        var it: NsAddresses = .{ .packet = packet, .name = trimDot(name), .qtype = qtype, .remaining = 0 };
        if (header.tc != 0 or try dns_text.responseRcode(packet, header.rcode) != 0) return it;
        try dns.skipQuestions(packet, &it.pos, header.qdcount);
        it.remaining = header.ancount;
        return it;
    }

    pub fn next(self: *NsAddresses, allocator: std.mem.Allocator) !?[]u8 {
        while (self.remaining != 0) {
            self.remaining -= 1;
            const rr = try dns.parseRawResourceRecord(self.packet, &self.pos);
            if (rr.rtype != self.qtype or rr.class != 1) continue;
            var buf: [4 * 255]u8 = undefined;
            var pos: usize = 0;
            const owner = try dns.reconstructNameInto(rr.owner.slice(), &pos, &buf);
            if (!std.ascii.eqlIgnoreCase(trimDot(owner), self.name)) continue;
            if (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) |ip| return ip;
        }
        return null;
    }
};

pub fn extractAnswerIps(allocator: std.mem.Allocator, packet: []const u8, ns_name: []const u8, qtype: u16, out: *std.ArrayList([]u8)) !void {
    var it = try NsAddresses.init(packet, ns_name, qtype);
    while (try it.next(allocator)) |ip| {
        errdefer allocator.free(ip);
        if (!containsName(out.items, ip)) {
            try out.append(allocator, ip);
        } else {
            allocator.free(ip);
        }
    }
}

pub fn initialServers(allocator: std.mem.Allocator, opts: *const Options) !std.ArrayList(Server) {
    var out: std.ArrayList(Server) = .empty;
    errdefer freeServerList(allocator, &out);
    const family = resolver_config.effectiveAddressFamily(opts);
    if (opts.trace_roots.items.len != 0) {
        for (opts.trace_roots.items) |root| {
            if (family != .any) {
                if (dns.ip_literal.parse(root.host)) |parsed| {
                    const matches = switch (parsed) {
                        .ip4 => family == .ipv4,
                        .ip6 => family == .ipv6,
                    };
                    if (!matches) continue;
                } else |_| {}
            }
            const host_copy = try allocator.dupe(u8, root.host);
            errdefer allocator.free(host_copy);
            try out.append(allocator, .{
                .original = host_copy,
                .host = host_copy,
                .port = root.port,
                .port_explicit = root.port_explicit,
                .owned_host = true,
            });
        }
        return out;
    }
    const want_v6 = family != .ipv4;
    const want_v4 = family != .ipv6;
    const family_count = root_hints.len / 2;
    for (0..family_count) |index| {
        if (want_v6) try appendRootHint(allocator, &out, root_hints[index]);
        if (want_v4) try appendRootHint(allocator, &out, root_hints[index + family_count]);
    }
    return out;
}

fn appendRootHint(allocator: std.mem.Allocator, out: *std.ArrayList(Server), hint: @TypeOf(root_hints[0])) !void {
    const name_copy = try allocator.dupe(u8, hint.name);
    errdefer allocator.free(name_copy);
    const ip_copy = try allocator.dupe(u8, hint.ip);
    errdefer allocator.free(ip_copy);
    try out.append(allocator, .{ .original = name_copy, .host = ip_copy, .port = 53, .owned_host = true });
}

pub fn cloneServerList(allocator: std.mem.Allocator, list: []const Server) !std.ArrayList(Server) {
    var out: std.ArrayList(Server) = .empty;
    errdefer freeServerList(allocator, &out);
    for (list) |srv| {
        const host_copy = try allocator.dupe(u8, srv.host);
        errdefer allocator.free(host_copy);
        const orig_copy = if (std.mem.eql(u8, srv.original, srv.host))
            host_copy
        else
            try allocator.dupe(u8, srv.original);
        errdefer if (orig_copy.ptr != host_copy.ptr) allocator.free(orig_copy);
        try out.append(allocator, .{
            .original = orig_copy,
            .host = host_copy,
            .port = srv.port,
            .port_explicit = srv.port_explicit,
            .owned_host = true,
        });
    }
    return out;
}

pub fn freeServerList(allocator: std.mem.Allocator, servers: *std.ArrayList(Server)) void {
    for (servers.items) |server| {
        if (server.owned_host) {
            allocator.free(server.host);
            if (server.original.ptr != server.host.ptr) allocator.free(server.original);
        }
    }
    servers.deinit(allocator);
}

pub fn singleServerOptions(allocator: std.mem.Allocator, opts: *const Options, server: Server) !Options {
    var local = opts.*;
    local.servers = .empty;
    local.rd = false;
    local.dnssec_ok = opts.edns;
    const host = try allocator.dupe(u8, server.host);
    errdefer allocator.free(host);
    try local.servers.append(allocator, .{
        .original = host,
        .host = host,
        .port = server.port,
        .owned_host = true,
    });
    return local;
}

pub fn freeLocalServers(allocator: std.mem.Allocator, opts: *Options) void {
    for (opts.servers.items) |server| {
        if (server.owned_host) allocator.free(server.host);
    }
    opts.servers.deinit(allocator);
}

pub fn isSubdomainOf(name: []const u8, zone: []const u8) bool {
    const child = trimDot(name);
    const parent = trimDot(zone);
    if (parent.len == 0) return true;
    if (std.ascii.eqlIgnoreCase(child, parent)) return true;
    if (child.len <= parent.len or child[child.len - parent.len - 1] != '.') return false;
    return std.ascii.eqlIgnoreCase(child[child.len - parent.len ..], parent);
}

pub fn isStrictDescendant(child_zone: []const u8, parent_zone: []const u8) bool {
    const child = trimDot(child_zone);
    const parent = trimDot(parent_zone);
    if (std.ascii.eqlIgnoreCase(child, parent)) return false;
    return isSubdomainOf(child, parent);
}

pub fn trimDot(name: []const u8) []const u8 {
    return if (std.mem.endsWith(u8, name, ".")) name[0 .. name.len - 1] else name;
}

fn containsName(names: []const []const u8, needle: []const u8) bool {
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(trimDot(name), trimDot(needle))) return true;
    }
    return false;
}

// --- Cached Authoritative Iterative Resolver (used by `qiz verify --iterative`) ---

pub const max_referral_hops: usize = 16;
pub const max_ns_recursion_depth: usize = 3;
pub const max_cached_zones: usize = 64;

pub const QueryEvent = struct {
    qname: []const u8,
    qtype: u16,
    server_host: []const u8,
    server_port: u16,
    protocol: Protocol,
    rcode: ?u16,
    elapsed_ms: u64,
    retries: u16,
    tcp_fallback: bool,
    referral_zone: ?[]const u8 = null,
    error_name: ?[]const u8,
    response: ?[]const u8,
};

pub const QueryCallback = *const fn (ctx: *anyopaque, event: QueryEvent) std.mem.Allocator.Error!void;

pub const ResolveOutput = struct {
    response: []u8,
    server_host: []u8,
    server_port: u16,
    protocol: Protocol,
    resolved_ip: ?[]u8 = null,
    diagnostics: diag_types.QueryDiagnostics = .{},

    pub fn deinit(self: *ResolveOutput, allocator: std.mem.Allocator) void {
        allocator.free(self.response);
        allocator.free(self.server_host);
        if (self.resolved_ip) |ip| allocator.free(ip);
        self.diagnostics.deinit(allocator);
    }
};

const CachedZoneNs = struct {
    zone: []u8,
    servers: std.ArrayList(Server),

    fn deinit(self: *CachedZoneNs, allocator: std.mem.Allocator) void {
        allocator.free(self.zone);
        freeServerList(allocator, &self.servers);
    }
};

/// Iterative authoritative DNS resolver with per-session zone NS caching and
/// iterative glueless NS resolution, bounded by `execute.Budget`.
pub const IterativeResolver = struct {
    allocator: std.mem.Allocator,
    zones: std.ArrayList(CachedZoneNs) = .empty,

    pub fn init(allocator: std.mem.Allocator, opts: *const Options) !IterativeResolver {
        var self: IterativeResolver = .{ .allocator = allocator };
        errdefer self.deinit();
        var roots = try initialServers(allocator, opts);
        errdefer freeServerList(allocator, &roots);
        if (roots.items.len == 0) return error.MissingServer;
        const root_key = try allocator.dupe(u8, ".");
        errdefer allocator.free(root_key);
        try self.zones.append(allocator, .{ .zone = root_key, .servers = roots });
        return self;
    }

    pub fn deinit(self: *IterativeResolver) void {
        for (self.zones.items) |*z| z.deinit(self.allocator);
        self.zones.deinit(self.allocator);
    }

    pub fn resolve(
        self: *IterativeResolver,
        io: std.Io,
        opts: *const Options,
        budget: *execute.Budget,
        session_cookie: ?[]const u8,
        qname_fqdn: []const u8,
        qtype: u16,
        send_ecs: bool,
        cb_ctx: ?*anyopaque,
        cb: ?QueryCallback,
    ) !ResolveOutput {
        return self.resolveInner(io, opts, budget, session_cookie, qname_fqdn, qtype, send_ecs, cb_ctx, cb, 0);
    }

    fn resolveInner(
        self: *IterativeResolver,
        io: std.Io,
        opts: *const Options,
        budget: *execute.Budget,
        session_cookie: ?[]const u8,
        qname_fqdn: []const u8,
        qtype: u16,
        send_ecs: bool,
        cb_ctx: ?*anyopaque,
        cb: ?QueryCallback,
        depth: usize,
    ) anyerror!ResolveOutput {
        const start = self.findDeepestZone(qname_fqdn, qtype == 43);
        var current_zone = try self.allocator.dupe(u8, start.zone);
        defer self.allocator.free(current_zone);
        var servers = try cloneServerList(self.allocator, start.servers.items);
        defer freeServerList(self.allocator, &servers);

        var hop: usize = 0;
        while (hop < max_referral_hops) : (hop += 1) {
            var hop_res = try self.queryAuthoritativeSet(io, opts, budget, session_cookie, qname_fqdn, qtype, send_ecs, servers.items, cb_ctx, cb);
            errdefer hop_res.deinit(self.allocator);

            const hdr = dns.parseHeader(hop_res.output.response) catch |err| {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return err;
            };
            const full_rcode = dns_text.responseRcode(hop_res.output.response, hdr.rcode) catch |err| {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return err;
            };
            // Authoritative answer, non-NOERROR terminal response, or answer records present -> done.
            if (full_rcode != 0 or hdr.aa == 1 or hdr.ancount != 0) {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return hop_res.output;
            }

            var referral = parseReferral(self.allocator, hop_res.output.response, resolver_config.effectiveAddressFamily(opts), current_zone) catch |err| {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return err;
            };
            defer referral.deinit(self.allocator);

            const ref_owner = referral.owner orelse {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return hop_res.output;
            };

            // DS records belong to the parent zone; never follow a referral to qname itself for qtype == DS.
            if (qtype == 43 and std.ascii.eqlIgnoreCase(trimDot(ref_owner), trimDot(qname_fqdn))) {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return hop_res.output;
            }
            if (!isSubdomainOf(qname_fqdn, ref_owner) or !isStrictDescendant(ref_owner, current_zone)) {
                try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, null);
                return hop_res.output;
            }

            try emitHopEvent(cb_ctx, cb, qname_fqdn, qtype, &hop_res, ref_owner);

            var next_servers = referral.servers;
            referral.servers = .empty;
            errdefer freeServerList(self.allocator, &next_servers);

            if (next_servers.items.len == 0) {
                if (referral.ns_names.items.len == 0 or depth >= max_ns_recursion_depth) {
                    return error.NetworkFailed;
                }
                const resolved = try self.resolveNsIteratively(io, opts, budget, session_cookie, referral.ns_names.items, cb_ctx, cb, depth + 1);
                freeServerList(self.allocator, &next_servers);
                next_servers = resolved;
                if (next_servers.items.len == 0) return error.NetworkFailed;
            }

            try self.cacheZone(ref_owner, next_servers.items);

            hop_res.deinit(self.allocator);
            const next_zone = try self.allocator.dupe(u8, ref_owner);
            self.allocator.free(current_zone);
            current_zone = next_zone;
            freeServerList(self.allocator, &servers);
            servers = next_servers;
            next_servers = .empty;
        }
        return error.NetworkFailed;
    }

    const HopResult = struct {
        output: ResolveOutput,
        rcode: u16,
        elapsed_ms: u64,
        retries: u16,
        tcp_fallback: bool,

        fn deinit(self: *HopResult, allocator: std.mem.Allocator) void {
            self.output.deinit(allocator);
        }
    };

    fn emitHopEvent(
        cb_ctx: ?*anyopaque,
        cb: ?QueryCallback,
        qname_fqdn: []const u8,
        qtype: u16,
        hop_res: *const HopResult,
        referral_zone: ?[]const u8,
    ) std.mem.Allocator.Error!void {
        const f = cb orelse return;
        try f(cb_ctx.?, .{
            .qname = qname_fqdn,
            .qtype = qtype,
            .server_host = hop_res.output.server_host,
            .server_port = hop_res.output.server_port,
            .protocol = hop_res.output.protocol,
            .rcode = hop_res.rcode,
            .elapsed_ms = hop_res.elapsed_ms,
            .retries = hop_res.retries,
            .tcp_fallback = hop_res.tcp_fallback,
            .referral_zone = referral_zone,
            .error_name = null,
            .response = hop_res.output.response,
        });
    }

    fn queryAuthoritativeSet(
        self: *IterativeResolver,
        io: std.Io,
        opts: *const Options,
        budget: *execute.Budget,
        session_cookie: ?[]const u8,
        qname_fqdn: []const u8,
        qtype: u16,
        send_ecs: bool,
        servers: []const Server,
        cb_ctx: ?*anyopaque,
        cb: ?QueryCallback,
    ) !HopResult {
        var last_err: anyerror = error.NetworkFailed;
        for (servers, 0..) |server, idx| {
            var local = try singleServerOptions(self.allocator, opts, server);
            defer freeLocalServers(self.allocator, &local);
            local.name = qname_fqdn;
            local.owned_name = false;
            local.qtype = qtype;
            local.qclass = 1;
            local.edns = true;
            local.dnssec_ok = true;
            local.rd = false;
            local.cd = false;
            local.ad = false;
            local.ecs = if (send_ecs) opts.ecs else null;
            local.cookie = session_cookie;

            const packet = try request.build(self.allocator, &local);
            defer self.allocator.free(packet);

            const q_started = std.Io.Clock.Timestamp.now(io, .awake);
            var res = execute.queryServerWithBudget(io, self.allocator, &local, packet, 0, budget) catch |err| {
                const elapsed: u64 = @intCast(@max(0, q_started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
                if (cb) |f| {
                    try f(cb_ctx.?, .{
                        .qname = qname_fqdn,
                        .qtype = qtype,
                        .server_host = server.host,
                        .server_port = server.port,
                        .protocol = opts.protocol,
                        .rcode = null,
                        .elapsed_ms = elapsed,
                        .retries = 0,
                        .tcp_fallback = false,
                        .referral_zone = null,
                        .error_name = @errorName(err),
                        .response = null,
                    });
                }
                if (err == error.OutOfMemory or err == error.Canceled or err == error.QueryLimitExceeded or err == error.DeadlineExceeded) {
                    return err;
                }
                last_err = err;
                continue;
            };
            errdefer res.deinit(self.allocator);

            const elapsed: u64 = @intCast(@max(0, q_started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
            const hdr = try dns.parseHeader(res.response);
            const full_rcode = try dns_text.responseRcode(res.response, hdr.rcode);
            const tcp_fallback = (opts.protocol == .udp and res.protocol == .tcp);

            if (shouldFailoverRcode(full_rcode) and idx + 1 < servers.len) {
                if (cb) |f| {
                    try f(cb_ctx.?, .{
                        .qname = qname_fqdn,
                        .qtype = qtype,
                        .server_host = server.host,
                        .server_port = server.port,
                        .protocol = res.protocol,
                        .rcode = full_rcode,
                        .elapsed_ms = elapsed,
                        .retries = res.retries,
                        .tcp_fallback = tcp_fallback,
                        .referral_zone = null,
                        .error_name = null,
                        .response = res.response,
                    });
                }
                res.deinit(self.allocator);
                continue;
            }

            const host_copy = try self.allocator.dupe(u8, server.host);
            errdefer self.allocator.free(host_copy);
            const resp_bytes = res.response;
            const resolved_ip = res.resolved_ip;
            const diagnostics = res.diagnostics;
            return .{
                .output = .{
                    .response = resp_bytes,
                    .server_host = host_copy,
                    .server_port = server.port,
                    .protocol = res.protocol,
                    .resolved_ip = resolved_ip,
                    .diagnostics = diagnostics,
                },
                .rcode = full_rcode,
                .elapsed_ms = elapsed,
                .retries = res.retries,
                .tcp_fallback = tcp_fallback,
            };
        }
        return last_err;
    }

    fn resolveNsIteratively(
        self: *IterativeResolver,
        io: std.Io,
        opts: *const Options,
        budget: *execute.Budget,
        session_cookie: ?[]const u8,
        ns_names: []const []const u8,
        cb_ctx: ?*anyopaque,
        cb: ?QueryCallback,
        depth: usize,
    ) !std.ArrayList(Server) {
        var out: std.ArrayList(Server) = .empty;
        errdefer freeServerList(self.allocator, &out);

        const qtypes: []const u16 = switch (resolver_config.effectiveAddressFamily(opts)) {
            .any => &.{ 1, 28 },
            .ipv4 => &.{1},
            .ipv6 => &.{28},
        };

        var resolved_ns_count: usize = 0;
        for (ns_names) |ns_name| {
            const before_len = out.items.len;
            for (qtypes) |qt| {
                var resolved = self.resolveInner(io, opts, budget, session_cookie, ns_name, qt, false, cb_ctx, cb, depth) catch |err| {
                    if (err == error.OutOfMemory or err == error.Canceled or err == error.QueryLimitExceeded or err == error.DeadlineExceeded) {
                        return err;
                    }
                    continue;
                };
                defer resolved.deinit(self.allocator);

                var addresses = try NsAddresses.init(resolved.response, ns_name, qt);
                while (try addresses.next(self.allocator)) |ip| {
                    errdefer self.allocator.free(ip);
                    const name_copy = try self.allocator.dupe(u8, ns_name);
                    errdefer self.allocator.free(name_copy);
                    try out.append(self.allocator, .{ .original = name_copy, .host = ip, .port = 53, .owned_host = true });
                    if (out.items.len >= 4) return out;
                }
            }
            if (out.items.len > before_len) {
                resolved_ns_count += 1;
                if (resolved_ns_count >= 2) break;
            }
        }
        return out;
    }

    fn findDeepestZone(self: *const IterativeResolver, qname: []const u8, strict_ancestor: bool) *const CachedZoneNs {
        var best: *const CachedZoneNs = &self.zones.items[0];
        var best_len: usize = 0;
        for (self.zones.items) |*entry| {
            const ok = if (strict_ancestor)
                isStrictDescendant(qname, entry.zone)
            else
                isSubdomainOf(qname, entry.zone);
            if (!ok) continue;
            const zlen = trimDot(entry.zone).len;
            if (zlen > best_len) {
                best = entry;
                best_len = zlen;
            }
        }
        return best;
    }

    fn cacheZone(self: *IterativeResolver, zone: []const u8, servers: []const Server) !void {
        if (servers.len == 0) return;
        for (self.zones.items) |*entry| {
            if (std.ascii.eqlIgnoreCase(trimDot(entry.zone), trimDot(zone))) return;
        }
        if (self.zones.items.len >= max_cached_zones) return;
        const zone_copy = try self.allocator.dupe(u8, zone);
        errdefer self.allocator.free(zone_copy);
        var cloned = try cloneServerList(self.allocator, servers);
        errdefer freeServerList(self.allocator, &cloned);
        try self.zones.append(self.allocator, .{ .zone = zone_copy, .servers = cloned });
    }
};
