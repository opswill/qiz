// Iterative delegation discovery and authoritative nameserver health checker for qiz check.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const options_mod = @import("../options.zig");
const request = @import("request.zig");
const execute = @import("execute.zig");
const iterative = @import("iterative.zig");
const check_types = @import("../check_types.zig");

const Options = options_mod.Options;
const Server = options_mod.Server;
const AddressFamily = options_mod.AddressFamily;
const CheckStatus = check_types.CheckStatus;
const CheckItem = check_types.CheckItem;
const GlueRecord = check_types.GlueRecord;
const NsProbeResult = check_types.NsProbeResult;
const CheckResult = check_types.CheckResult;

pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !CheckResult {
    const raw_name = opts.name orelse return error.MissingName;
    if (!opts.idn_enabled and idn.hasNonAscii(raw_name)) return error.UnsupportedFeature;
    const ascii_zone = try idn.toAscii(allocator, raw_name);
    defer ascii_zone.deinit(allocator);

    const norm_zone = try normalizeZoneName(allocator, ascii_zone.text);
    errdefer allocator.free(norm_zone);

    var result: CheckResult = .{
        .zone = norm_zone,
        .address_family = opts.address_family,
        .check_tcp = opts.check_tcp,
        .check_edns = opts.check_edns,
    };
    errdefer result.deinit(allocator);

    var remaining_requests: u32 = opts.max_queries;
    const total_deadline_ms: i64 = @min(
        @as(i64, @intCast(opts.timeout_ms)) * @as(i64, @intCast(@max(@as(u32, 4), @min(opts.max_queries, 32)))),
        120_000,
    );
    var budget: execute.Budget = .{
        .io = io,
        .remaining_requests = &remaining_requests,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromMilliseconds(total_deadline_ms), .clock = .awake }),
    };

    var iter_resolver = try iterative.IterativeResolver.init(allocator, opts);
    defer iter_resolver.deinit();

    // Step 1: Discover parent delegation (parent NS + glue).
    discoverDelegation(io, allocator, opts, &budget, &iter_resolver, &result) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        try addCheck(allocator, &result, "delegation", .fail, "failed to discover parent delegation for '{s}': {s}", .{ result.zone, @errorName(err) });
        result.queries_sent = budget.requests_sent;
        finalizeStatus(&result);
        return result;
    };

    // Step 2: Resolve all parent NS hostnames to target IPs and fan out probes.
    if (result.parent_ns.items.len != 0) {
        try probeAllNameservers(io, allocator, opts, &budget, &iter_resolver, &result);
    }

    // Step 3: Evaluate core delegation and authoritative NS health checks.
    try evaluateChecks(allocator, &result);
    result.queries_sent = budget.requests_sent;
    return result;
}

fn discoverDelegation(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    budget: *execute.Budget,
    iter_resolver: *iterative.IterativeResolver,
    result: *CheckResult,
) !void {
    if (std.mem.eql(u8, result.zone, ".")) {
        // Root zone has no parent; populate built-in or custom root hints as target NS.
        var roots = try iterative.initialServers(allocator, opts);
        defer iterative.freeServerList(allocator, &roots);
        for (roots.items) |srv| {
            try appendUniqueName(allocator, &result.parent_ns, srv.original);
            try appendUniqueGlue(allocator, &result.parent_glue, srv.original, srv.host);
        }
        return;
    }

    var current_zone = try allocator.dupe(u8, ".");
    defer allocator.free(current_zone);
    var servers = if (opts.check_parents.items.len != 0)
        try iterative.cloneServerList(allocator, opts.check_parents.items)
    else
        try iterative.initialServers(allocator, opts);
    defer iterative.freeServerList(allocator, &servers);

    var hop: usize = 0;
    while (hop < iterative.max_referral_hops) : (hop += 1) {
        var queried_server: ?[]u8 = null;
        defer if (queried_server) |qs| allocator.free(qs);

        var resp_opt: ?[]u8 = null;
        defer if (resp_opt) |r| allocator.free(r);

        var last_err: anyerror = error.NetworkFailed;
        for (servers.items) |srv| {
            var local = try iterative.singleServerOptions(allocator, opts, srv);
            defer iterative.freeLocalServers(allocator, &local);
            local.protocol = .udp;
            local.edns = true;
            local.dnssec_ok = false;
            local.name = result.zone;
            local.qtype = 2; // NS
            local.qclass = 1;
            local.owned_name = false;

            const packet = try request.build(allocator, &local);
            defer allocator.free(packet);

            var exec_res = execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled or err == error.QueryLimitExceeded or err == error.DeadlineExceeded) return err;
                last_err = err;
                continue;
            };
            const hdr = dns.parseHeader(exec_res.response) catch |err| {
                exec_res.deinit(allocator);
                last_err = err;
                continue;
            };
            const full_rcode = fullRcodeFromPacket(exec_res.response, hdr.rcode);
            if (iterative.shouldFailoverRcode(full_rcode)) {
                exec_res.deinit(allocator);
                last_err = error.ServerRefused;
                continue;
            }
            resp_opt = exec_res.response;
            exec_res.response = &.{};
            exec_res.deinit(allocator);
            queried_server = try formatHostPort(allocator, srv.host, srv.port);
            break;
        }
        const resp = resp_opt orelse return last_err;
        const hdr = try dns.parseHeader(resp);
        const full_rcode = fullRcodeFromPacket(resp, hdr.rcode);

        if (full_rcode != 0) {
            return error.DelegationNotFound;
        }

        // Parse full referral glue (unfiltered by -4/-6) so glue presence checks remain accurate
        // when the user probes a single address family.
        var referral = try iterative.parseReferral(allocator, resp, .any, current_zone);
        defer referral.deinit(allocator);

        if (referral.ns_names.items.len != 0) {
            const ref_owner = try normalizeZoneName(allocator, referral.owner orelse ".");
            defer allocator.free(ref_owner);

            // Reached the parent delegating our target zone (or direct --parent response).
            if (std.mem.eql(u8, ref_owner, result.zone) or opts.check_parents.items.len != 0) {
                result.parent_zone = try allocator.dupe(u8, current_zone);
                if (queried_server) |qs| {
                    result.parent_server = try allocator.dupe(u8, qs);
                }
                for (referral.ns_names.items) |ns| {
                    const lower_ns = try normalizeZoneName(allocator, ns);
                    defer allocator.free(lower_ns);
                    try appendUniqueName(allocator, &result.parent_ns, lower_ns);
                }
                for (referral.servers.items) |glue| {
                    const lower_ns = try normalizeZoneName(allocator, glue.original);
                    defer allocator.free(lower_ns);
                    try appendUniqueGlue(allocator, &result.parent_glue, lower_ns, glue.host);
                }
                return;
            }

            // Intermediate referral: advance to next zone (filter hop servers by address family).
            if (!iterative.isStrictDescendant(ref_owner, current_zone)) {
                return error.DelegationLoop;
            }
            var next_servers: std.ArrayList(Server) = .empty;
            errdefer iterative.freeServerList(allocator, &next_servers);
            for (referral.servers.items) |srv| {
                const is_v6 = std.mem.findScalar(u8, srv.host, ':') != null;
                if (opts.address_family == .ipv4 and is_v6) continue;
                if (opts.address_family == .ipv6 and !is_v6) continue;
                const orig_copy = try allocator.dupe(u8, srv.original);
                errdefer allocator.free(orig_copy);
                const host_copy = try allocator.dupe(u8, srv.host);
                errdefer allocator.free(host_copy);
                try next_servers.append(allocator, .{ .original = orig_copy, .host = host_copy, .port = srv.port, .owned_host = true });
            }
            if (next_servers.items.len == 0) {
                try resolveNsNamesToServers(io, allocator, opts, budget, iter_resolver, referral.ns_names.items, &next_servers);
            }
            if (next_servers.items.len == 0) return error.NoReachableNameserver;

            allocator.free(current_zone);
            current_zone = try allocator.dupe(u8, ref_owner);
            iterative.freeServerList(allocator, &servers);
            servers = next_servers;
            continue;
        }

        // Authoritative answer on parent (e.g. parent hosts the zone directly without delegation cut).
        if (hdr.aa == 1 and hdr.ancount > 0) {
            result.parent_zone = try allocator.dupe(u8, current_zone);
            if (queried_server) |qs| result.parent_server = try allocator.dupe(u8, qs);
            var ans_ns: std.ArrayList([]u8) = .empty;
            defer {
                for (ans_ns.items) |n| allocator.free(n);
                ans_ns.deinit(allocator);
            }
            try extractAnswerNs(allocator, resp, result.zone, &ans_ns);
            for (ans_ns.items) |ns| {
                try appendUniqueName(allocator, &result.parent_ns, ns);
            }
            return;
        }

        return error.DelegationNotFound;
    }
    return error.MaxHopsExceeded;
}

fn resolveNsNamesToServers(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    budget: *execute.Budget,
    iter_resolver: *iterative.IterativeResolver,
    ns_names: []const []u8,
    out: *std.ArrayList(Server),
) !void {
    const families: []const u16 = switch (opts.address_family) {
        .ipv4 => &.{1},
        .ipv6 => &.{28},
        .any => &.{ 1, 28 },
    };
    for (ns_names) |ns| {
        for (families) |qtype| {
            var resolved = iter_resolver.resolve(io, opts, budget, null, ns, qtype, false, null, null) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled or err == error.QueryLimitExceeded or err == error.DeadlineExceeded) return err;
                continue;
            };
            defer resolved.deinit(allocator);
            var ips: std.ArrayList([]u8) = .empty;
            defer {
                for (ips.items) |ip| allocator.free(ip);
                ips.deinit(allocator);
            }
            try extractAnswerIps(allocator, resolved.response, qtype, &ips);
            for (ips.items) |ip| {
                const name_copy = try allocator.dupe(u8, ns);
                errdefer allocator.free(name_copy);
                const ip_copy = try allocator.dupe(u8, ip);
                errdefer allocator.free(ip_copy);
                try out.append(allocator, .{ .original = name_copy, .host = ip_copy, .port = 53, .owned_host = true });
            }
        }
    }
}

const ProbePlan = struct {
    ns_name: []const u8,
    ip: []u8,
    family: u8,
    from_glue: bool,
    in_bailiwick: bool,
    missing_err: ?[]const u8 = null,
};

const ProbePoolShared = struct {
    io: std.Io,
    opts: *const Options,
    zone: []const u8,
    plans: []const ProbePlan,
    results: []?NsProbeResult,
    next_index: std.atomic.Value(usize) = .init(0),
    remaining_requests: std.atomic.Value(u32),
    queries_sent: std.atomic.Value(u32) = .init(0),
    fatal_lock: std.Io.Mutex = .init,
    fatal: ?anyerror = null,
};

const max_probe_concurrency: usize = 16;

fn probeAllNameservers(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    budget: *execute.Budget,
    iter_resolver: *iterative.IterativeResolver,
    result: *CheckResult,
) !void {
    const families: []const u16 = switch (opts.address_family) {
        .ipv4 => &.{1},
        .ipv6 => &.{28},
        .any => &.{ 1, 28 },
    };

    var plans: std.ArrayList(ProbePlan) = .empty;
    defer {
        for (plans.items) |p| allocator.free(p.ip);
        plans.deinit(allocator);
    }

    for (result.parent_ns.items) |ns_name| {
        const in_bailiwick = iterative.isSubdomainOf(ns_name, result.zone);
        var has_any_glue = false;
        var target_ips: std.ArrayList(struct { ip: []u8, family: u8, from_glue: bool }) = .empty;
        defer {
            for (target_ips.items) |item| allocator.free(item.ip);
            target_ips.deinit(allocator);
        }

        // Collect parent glue IPs for this NS (filtered by requested address family).
        for (result.parent_glue.items) |glue| {
            if (!std.ascii.eqlIgnoreCase(glue.ns_name, ns_name)) continue;
            has_any_glue = true;
            if (opts.address_family == .ipv4 and glue.family != 4) continue;
            if (opts.address_family == .ipv6 and glue.family != 6) continue;
            try target_ips.append(allocator, .{
                .ip = try allocator.dupe(u8, glue.ip),
                .family = glue.family,
                .from_glue = true,
            });
        }

        // For out-of-bailiwick NS (or missing glue in the requested family), resolve A/AAAA via iterative resolver.
        if (!in_bailiwick or target_ips.items.len == 0) {
            for (families) |qtype| {
                var resolved = iter_resolver.resolve(io, opts, budget, null, ns_name, qtype, false, null, null) catch |err| {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                    if (err == error.QueryLimitExceeded or err == error.DeadlineExceeded) break;
                    continue;
                };
                defer resolved.deinit(allocator);
                var ips: std.ArrayList([]u8) = .empty;
                defer {
                    for (ips.items) |ip| allocator.free(ip);
                    ips.deinit(allocator);
                }
                try extractAnswerIps(allocator, resolved.response, qtype, &ips);
                for (ips.items) |ip| {
                    var dup = false;
                    for (target_ips.items) |existing| {
                        if (std.mem.eql(u8, existing.ip, ip)) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        try target_ips.append(allocator, .{
                            .ip = try allocator.dupe(u8, ip),
                            .family = if (qtype == 1) 4 else 6,
                            .from_glue = false,
                        });
                    }
                }
            }
        }

        if (target_ips.items.len == 0) {
            const err_label: []const u8 = if (opts.address_family != .any and has_any_glue)
                "NoAddressForFamily"
            else
                "NoAddress";
            try plans.append(allocator, .{
                .ns_name = ns_name,
                .ip = try allocator.dupe(u8, ""),
                .family = if (opts.address_family == .ipv6) 6 else 4,
                .from_glue = false,
                .in_bailiwick = in_bailiwick,
                .missing_err = err_label,
            });
            continue;
        }

        for (target_ips.items) |target| {
            try plans.append(allocator, .{
                .ns_name = ns_name,
                .ip = try allocator.dupe(u8, target.ip),
                .family = target.family,
                .from_glue = target.from_glue,
                .in_bailiwick = in_bailiwick,
            });
        }
    }

    if (plans.items.len == 0) return;

    const worker_allocator = std.heap.smp_allocator;
    const worker_results = try allocator.alloc(?NsProbeResult, plans.items.len);
    defer allocator.free(worker_results);
    @memset(worker_results, null);

    var shared: ProbePoolShared = .{
        .io = io,
        .opts = opts,
        .zone = result.zone,
        .plans = plans.items,
        .results = worker_results,
        .remaining_requests = .init(budget.remaining_requests.*),
    };

    const worker_count = @min(plans.items.len, max_probe_concurrency);
    const threads = try allocator.alloc(std.Thread, worker_count);
    defer allocator.free(threads);

    var spawned: usize = 0;
    errdefer {
        for (threads[0..spawned]) |thread| thread.join();
        for (worker_results) |*slot| {
            if (slot.*) |*p| p.deinit(worker_allocator);
        }
    }

    for (0..worker_count) |i| {
        threads[i] = try std.Thread.spawn(.{}, runProbeWorker, .{&shared});
        spawned += 1;
    }
    for (threads) |thread| thread.join();
    spawned = 0;

    defer {
        for (worker_results) |*slot| {
            if (slot.*) |*p| p.deinit(worker_allocator);
        }
    }

    budget.remaining_requests.* = shared.remaining_requests.load(.monotonic);
    budget.requests_sent += shared.queries_sent.load(.monotonic);

    if (shared.fatal) |err| return err;

    for (worker_results) |*slot| {
        if (slot.*) |*src| {
            var cloned = try cloneProbeResult(allocator, src);
            errdefer cloned.deinit(allocator);
            try result.probes.append(allocator, cloned);
        }
    }
}

fn runProbeWorker(shared: *ProbePoolShared) void {
    const allocator = std.heap.smp_allocator;
    while (true) {
        const idx = shared.next_index.fetchAdd(1, .monotonic);
        if (idx >= shared.plans.len) return;
        const plan = shared.plans[idx];

        if (plan.missing_err) |err_label| {
            const ns_copy = allocator.dupe(u8, plan.ns_name) catch |err| {
                recordWorkerFatal(shared, err);
                return;
            };
            const ip_copy = allocator.dupe(u8, "") catch |err| {
                allocator.free(ns_copy);
                recordWorkerFatal(shared, err);
                return;
            };
            shared.results[idx] = .{
                .ns_name = ns_copy,
                .ip = ip_copy,
                .family = plan.family,
                .err_name = err_label,
            };
            continue;
        }

        // Reserve up to 5 requests per target from the shared atomic budget so each endpoint
        // runs with an independent per-target deadline (one slow/blackholed NS cannot starve others).
        var local_rem = reserveBudget(&shared.remaining_requests, 5);
        const per_target_deadline_ms: i64 = @min(
            @as(i64, @intCast(shared.opts.timeout_ms)) * @as(i64, @intCast(@as(u32, shared.opts.retries) + 1)) * 4,
            120_000,
        );
        var local_budget: execute.Budget = .{
            .io = shared.io,
            .remaining_requests = &local_rem,
            .deadline = std.Io.Clock.Timestamp.now(shared.io, .awake).addDuration(.{ .raw = .fromMilliseconds(per_target_deadline_ms), .clock = .awake }),
        };

        const probe = probeSingleTarget(
            shared.io,
            allocator,
            shared.opts,
            &local_budget,
            shared.zone,
            plan.ns_name,
            plan.ip,
            plan.family,
            plan.from_glue,
            plan.in_bailiwick,
        ) catch |err| {
            _ = shared.queries_sent.fetchAdd(local_budget.requests_sent, .monotonic);
            if (local_rem > 0) _ = shared.remaining_requests.fetchAdd(local_rem, .monotonic);
            recordWorkerFatal(shared, err);
            return;
        };
        _ = shared.queries_sent.fetchAdd(local_budget.requests_sent, .monotonic);
        if (local_rem > 0) _ = shared.remaining_requests.fetchAdd(local_rem, .monotonic);
        shared.results[idx] = probe;
    }
}

fn reserveBudget(counter: *std.atomic.Value(u32), want: u32) u32 {
    while (true) {
        const cur = counter.load(.monotonic);
        if (cur == 0) return 0;
        const take = @min(cur, want);
        if (counter.cmpxchgWeak(cur, cur - take, .acq_rel, .monotonic) == null) return take;
    }
}

fn recordWorkerFatal(shared: *ProbePoolShared, err: anyerror) void {
    shared.fatal_lock.lockUncancelable(shared.io);
    defer shared.fatal_lock.unlock(shared.io);
    if (shared.fatal == null) shared.fatal = err;
}

fn cloneProbeResult(allocator: std.mem.Allocator, src: *const NsProbeResult) !NsProbeResult {
    var dst: NsProbeResult = .{
        .ns_name = try allocator.dupe(u8, src.ns_name),
        .ip = try allocator.dupe(u8, src.ip),
        .port = src.port,
        .family = src.family,
        .from_glue = src.from_glue,
        .reachable = src.reachable,
        .aa = src.aa,
        .rcode = src.rcode,
        .elapsed_ms = src.elapsed_ms,
        .err_name = src.err_name,
        .soa_serial = src.soa_serial,
        .tcp_ok = src.tcp_ok,
        .tcp_err = src.tcp_err,
        .edns_ok = src.edns_ok,
        .edns_rcode = src.edns_rcode,
    };
    errdefer dst.deinit(allocator);
    for (src.child_ns.items) |name| {
        try dst.child_ns.append(allocator, try allocator.dupe(u8, name));
    }
    for (src.authoritative_glue_ips.items) |ip| {
        try dst.authoritative_glue_ips.append(allocator, try allocator.dupe(u8, ip));
    }
    return dst;
}

fn probeSingleTarget(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    budget: *execute.Budget,
    zone: []const u8,
    ns_name: []const u8,
    ip: []const u8,
    family: u8,
    from_glue: bool,
    in_bailiwick: bool,
) !NsProbeResult {
    var probe: NsProbeResult = .{
        .ns_name = try allocator.dupe(u8, ns_name),
        .ip = try allocator.dupe(u8, ip),
        .port = 53,
        .family = family,
        .from_glue = from_glue,
    };
    errdefer probe.deinit(allocator);

    const target_srv: Server = .{ .original = ns_name, .host = ip, .port = 53 };

    // 1. UDP NS query (with EDNS if enabled).
    {
        var local = try iterative.singleServerOptions(allocator, opts, target_srv);
        defer iterative.freeLocalServers(allocator, &local);
        local.protocol = .udp;
        local.edns = opts.check_edns;
        local.dnssec_ok = false;
        local.name = zone;
        local.qtype = 2; // NS
        local.qclass = 1;
        local.owned_name = false;

        const packet = try request.build(allocator, &local);
        defer allocator.free(packet);

        const started = std.Io.Clock.Timestamp.now(io, .awake);
        var exec_res = execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget) catch |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            probe.elapsed_ms = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
            probe.err_name = @errorName(err);
            return probe;
        };
        defer exec_res.deinit(allocator);
        probe.elapsed_ms = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
        probe.reachable = true;

        const hdr = dns.parseHeader(exec_res.response) catch |err| {
            probe.err_name = @errorName(err);
            return probe;
        };
        probe.aa = hdr.aa != 0;
        probe.rcode = fullRcodeFromPacket(exec_res.response, hdr.rcode);
        if (opts.check_edns) {
            probe.edns_rcode = probe.rcode;
            probe.edns_ok = (probe.rcode != 1 and probe.rcode != 16); // not FORMERR/BADVERS
        }
        if (probe.rcode == 0) {
            try extractAnswerNs(allocator, exec_res.response, zone, &probe.child_ns);
        }
    }

    // 2. UDP SOA query for serial consistency.
    {
        var local = try iterative.singleServerOptions(allocator, opts, target_srv);
        defer iterative.freeLocalServers(allocator, &local);
        local.protocol = .udp;
        local.edns = opts.check_edns;
        local.dnssec_ok = false;
        local.name = zone;
        local.qtype = 6; // SOA
        local.qclass = 1;
        local.owned_name = false;

        const packet = try request.build(allocator, &local);
        defer allocator.free(packet);

        if (execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget)) |res_val| {
            var exec_res = res_val;
            defer exec_res.deinit(allocator);
            probe.soa_serial = extractSoaSerial(allocator, exec_res.response, zone) catch null;
        } else |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
        }
    }

    // 3. Optional TCP SOA connectivity probe.
    if (opts.check_tcp) {
        var local = try iterative.singleServerOptions(allocator, opts, target_srv);
        defer iterative.freeLocalServers(allocator, &local);
        local.protocol = .tcp;
        local.edns = opts.check_edns;
        local.dnssec_ok = false;
        local.name = zone;
        local.qtype = 6; // SOA
        local.qclass = 1;
        local.owned_name = false;

        const packet = try request.build(allocator, &local);
        defer allocator.free(packet);

        if (execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget)) |res_val| {
            var exec_res = res_val;
            defer exec_res.deinit(allocator);
            const hdr = dns.parseHeader(exec_res.response) catch null;
            if (hdr) |h| {
                const rc = fullRcodeFromPacket(exec_res.response, h.rcode);
                probe.tcp_ok = (rc == 0 and h.aa != 0);
                if (!probe.tcp_ok.?) probe.tcp_err = if (h.aa == 0) "NonAuthoritative" else "ErrorRcode";
            } else {
                probe.tcp_ok = false;
                probe.tcp_err = "InvalidDnsResponse";
            }
        } else |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            probe.tcp_ok = false;
            probe.tcp_err = @errorName(err);
        }
    }

    // 4. For in-bailiwick NS, query authoritative A/AAAA for glue consistency verification.
    if (in_bailiwick and probe.reachable and probe.aa and probe.rcode == 0) {
        const qtypes: []const u16 = switch (opts.address_family) {
            .ipv4 => &.{1},
            .ipv6 => &.{28},
            .any => &.{ 1, 28 },
        };
        for (qtypes) |qtype| {
            var local = try iterative.singleServerOptions(allocator, opts, target_srv);
            defer iterative.freeLocalServers(allocator, &local);
            local.protocol = .udp;
            local.edns = opts.check_edns;
            local.dnssec_ok = false;
            local.name = ns_name;
            local.qtype = qtype;
            local.qclass = 1;
            local.owned_name = false;

            const packet = try request.build(allocator, &local);
            defer allocator.free(packet);

            if (execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget)) |res_val| {
                var exec_res = res_val;
                defer exec_res.deinit(allocator);
                const hdr = dns.parseHeader(exec_res.response) catch continue;
                if (hdr.aa == 1 and fullRcodeFromPacket(exec_res.response, hdr.rcode) == 0) {
                    try extractAnswerIps(allocator, exec_res.response, qtype, &probe.authoritative_glue_ips);
                }
            } else |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
            }
        }
    }

    return probe;
}

/// Evaluates all core delegation and authoritative NS health checks from collected probe data.
pub fn evaluateChecks(allocator: std.mem.Allocator, result: *CheckResult) !void {
    // 1. Delegation discovery check.
    if (result.parent_ns.items.len == 0) {
        try addCheck(allocator, result, "delegation", .fail, "no delegated NS records found for '{s}'", .{result.zone});
        finalizeStatus(result);
        return;
    }
    try addCheck(allocator, result, "delegation", .pass, "found {d} delegated NS record(s) for '{s}'", .{ result.parent_ns.items.len, result.zone });

    // 2. Reachability & authoritative AA=1 checks.
    var unreachable_count: usize = 0;
    var family_missing_count: usize = 0;
    var reachable_ok_count: usize = 0;
    var lame_count: usize = 0;
    var bad_rcode_count: usize = 0;
    var unique_ips: std.ArrayList([]const u8) = .empty;
    defer unique_ips.deinit(allocator);

    for (result.probes.items) |probe| {
        if (probe.ip.len != 0 and !containsSlice(unique_ips.items, probe.ip)) {
            try unique_ips.append(allocator, probe.ip);
        }
        if (!probe.reachable) {
            if (probe.err_name) |ename| {
                if (std.mem.eql(u8, ename, "NoAddressForFamily")) {
                    family_missing_count += 1;
                    continue;
                }
            }
            unreachable_count += 1;
        } else if (probe.rcode != 0) {
            bad_rcode_count += 1;
        } else {
            reachable_ok_count += 1;
            if (!probe.aa) lame_count += 1;
        }
    }

    if (unreachable_count != 0 or bad_rcode_count != 0 or reachable_ok_count == 0) {
        try addCheck(allocator, result, "ns_reachability", .fail, "{d} unreachable and {d} error-rcode probe(s) out of {d}", .{ unreachable_count + if (reachable_ok_count == 0) family_missing_count else 0, bad_rcode_count, result.probes.items.len });
    } else if (family_missing_count != 0) {
        try addCheck(allocator, result, "ns_reachability", .warn, "all {d} available endpoint(s) responded with NOERROR ({d} NS lack an address in the requested IP family)", .{ reachable_ok_count, family_missing_count });
    } else {
        try addCheck(allocator, result, "ns_reachability", .pass, "all {d} NS endpoint(s) responded with NOERROR", .{result.probes.items.len});
    }

    if (lame_count != 0) {
        try addCheck(allocator, result, "ns_authority", .fail, "{d} NS endpoint(s) returned non-authoritative response (AA=0, lame delegation)", .{lame_count});
    } else if (reachable_ok_count != 0) {
        try addCheck(allocator, result, "ns_authority", .pass, "all responding NS endpoints returned AA=1", .{});
    }

    // 3. Redundancy check.
    if (result.parent_ns.items.len < 2 or unique_ips.items.len < 2) {
        try addCheck(allocator, result, "ns_redundancy", .warn, "insufficient redundancy ({d} NS name(s), {d} unique IP(s); recommend >= 2)", .{ result.parent_ns.items.len, unique_ips.items.len });
    } else {
        try addCheck(allocator, result, "ns_redundancy", .pass, "{d} NS names across {d} unique IP addresses", .{ result.parent_ns.items.len, unique_ips.items.len });
    }

    // 4. Parent vs Child NS consistency.
    var missing_in_child: usize = 0;
    var extra_in_child: usize = 0;
    var any_child_ns = false;
    for (result.probes.items) |probe| {
        if (!probe.reachable or !probe.aa or probe.rcode != 0) continue;
        any_child_ns = true;
        for (result.parent_ns.items) |pns| {
            if (!containsCaseInsensitive(probe.child_ns.items, pns)) {
                missing_in_child += 1;
            }
        }
        for (probe.child_ns.items) |cns| {
            if (!containsCaseInsensitive(result.parent_ns.items, cns)) {
                extra_in_child += 1;
            }
        }
    }
    if (!any_child_ns) {
        try addCheck(allocator, result, "ns_consistency", .fail, "could not retrieve authoritative child NS records", .{});
    } else if (missing_in_child != 0) {
        try addCheck(allocator, result, "ns_consistency", .fail, "parent delegated NS missing from child authoritative NS set ({d} mismatch(es))", .{missing_in_child});
    } else if (extra_in_child != 0) {
        try addCheck(allocator, result, "ns_consistency", .warn, "child authoritative NS set contains extra NS not delegated by parent ({d} extra)", .{extra_in_child});
    } else {
        try addCheck(allocator, result, "ns_consistency", .pass, "parent and child NS sets match", .{});
    }

    // 5. Glue consistency for in-bailiwick NS.
    var missing_glue: usize = 0;
    var glue_mismatch: usize = 0;
    var in_bailiwick_count: usize = 0;
    for (result.parent_ns.items) |pns| {
        if (!iterative.isSubdomainOf(pns, result.zone)) continue;
        in_bailiwick_count += 1;
        var has_glue = false;
        for (result.parent_glue.items) |g| {
            if (std.ascii.eqlIgnoreCase(g.ns_name, pns)) {
                has_glue = true;
                break;
            }
        }
        if (!has_glue) missing_glue += 1;
    }
    for (result.probes.items) |probe| {
        if (probe.authoritative_glue_ips.items.len == 0) continue;
        for (result.parent_glue.items) |g| {
            if (!std.ascii.eqlIgnoreCase(g.ns_name, probe.ns_name)) continue;
            if (result.address_family == .ipv4 and g.family != 4) continue;
            if (result.address_family == .ipv6 and g.family != 6) continue;
            if (!containsSlice(probe.authoritative_glue_ips.items, g.ip)) {
                glue_mismatch += 1;
            }
        }
    }
    if (in_bailiwick_count > 0) {
        if (missing_glue != 0 or glue_mismatch != 0) {
            try addCheck(allocator, result, "glue_consistency", .fail, "in-bailiwick glue error ({d} missing, {d} mismatching authoritative A/AAAA)", .{ missing_glue, glue_mismatch });
        } else {
            try addCheck(allocator, result, "glue_consistency", .pass, "parent glue matches child authoritative records for {d} in-bailiwick NS", .{in_bailiwick_count});
        }
    }

    // 6. SOA serial consistency.
    var expected_serial: ?u32 = null;
    var serial_mismatch = false;
    var missing_soa: usize = 0;
    for (result.probes.items) |probe| {
        if (!probe.reachable or !probe.aa or probe.rcode != 0) continue;
        if (probe.soa_serial) |serial| {
            if (expected_serial) |exp| {
                if (serial != exp) serial_mismatch = true;
            } else {
                expected_serial = serial;
            }
        } else {
            missing_soa += 1;
        }
    }
    if (expected_serial == null and missing_soa == 0) {
        try addCheck(allocator, result, "soa_consistency", .fail, "could not retrieve SOA from any authoritative NS endpoint", .{});
    } else if (missing_soa != 0) {
        try addCheck(allocator, result, "soa_consistency", .fail, "missing SOA response on {d} authoritative NS endpoint(s)", .{missing_soa});
    } else if (serial_mismatch) {
        try addCheck(allocator, result, "soa_consistency", .warn, "SOA serial numbers differ across authoritative NS endpoints", .{});
    } else {
        try addCheck(allocator, result, "soa_consistency", .pass, "all authoritative NS agree on SOA serial {d}", .{expected_serial.?});
    }

    // 7. TCP connectivity check.
    if (result.check_tcp) {
        var tcp_fail: usize = 0;
        var tcp_tested: usize = 0;
        for (result.probes.items) |probe| {
            if (probe.tcp_ok) |ok| {
                tcp_tested += 1;
                if (!ok) tcp_fail += 1;
            }
        }
        if (tcp_tested == 0) {
            try addCheck(allocator, result, "tcp_connectivity", .fail, "TCP SOA probe unavailable (no reachable NS endpoints)", .{});
        } else if (tcp_fail != 0) {
            try addCheck(allocator, result, "tcp_connectivity", .fail, "TCP SOA probe failed on {d}/{d} endpoint(s)", .{ tcp_fail, tcp_tested });
        } else {
            try addCheck(allocator, result, "tcp_connectivity", .pass, "TCP SOA succeeded with AA=1 on all {d} endpoint(s)", .{tcp_tested});
        }
    }

    // 8. EDNS support check.
    if (result.check_edns) {
        var edns_bad: usize = 0;
        var edns_tested: usize = 0;
        for (result.probes.items) |probe| {
            if (probe.edns_ok) |ok| {
                edns_tested += 1;
                if (!ok) edns_bad += 1;
            }
        }
        if (edns_bad != 0) {
            try addCheck(allocator, result, "edns_support", .warn, "EDNS0 query returned FORMERR/BADVERS on {d}/{d} endpoint(s)", .{ edns_bad, edns_tested });
        } else if (edns_tested != 0) {
            try addCheck(allocator, result, "edns_support", .pass, "EDNS0 accepted by all {d} responding endpoint(s)", .{edns_tested});
        }
    }

    finalizeStatus(result);
}

fn finalizeStatus(result: *CheckResult) void {
    var status: CheckStatus = .pass;
    for (result.checks.items) |item| {
        if (item.status == .fail) {
            status = .fail;
            break;
        }
        if (item.status == .warn) status = .warn;
    }
    result.status = status;
}

fn addCheck(
    allocator: std.mem.Allocator,
    result: *CheckResult,
    id: []const u8,
    status: CheckStatus,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    const msg = try std.fmt.allocPrint(allocator, fmt, args);
    errdefer allocator.free(msg);
    try result.checks.append(allocator, .{ .id = id, .status = status, .message = msg });
}

fn normalizeZoneName(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = iterative.trimDot(raw);
    if (trimmed.len == 0) return allocator.dupe(u8, ".");
    const out = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

fn fullRcodeFromPacket(packet: []const u8, base_rcode: u4) u16 {
    const ext = (dns.edns.extendedRcodeFromPacket(packet) catch null) orelse 0;
    return (@as(u16, ext) << 4) | base_rcode;
}

fn formatHostPort(allocator: std.mem.Allocator, host: []const u8, port: u16) ![]u8 {
    if (std.mem.findScalar(u8, host, ':') != null) {
        return std.fmt.allocPrint(allocator, "[{s}]:{d}", .{ host, port });
    }
    return std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
}

fn extractAnswerNs(allocator: std.mem.Allocator, packet: []const u8, zone: []const u8, out: *std.ArrayList([]u8)) !void {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    for (0..header.ancount) |_| {
        const rr = try dns.parseResourceRecord(packet, &pos, allocator);
        defer allocator.free(rr.name);
        if (rr.rtype != 2) continue;
        const rr_owner = iterative.trimDot(rr.name);
        const target = iterative.trimDot(zone);
        if (!std.ascii.eqlIgnoreCase(rr_owner, target)) continue;
        const off = @intFromPtr(rr.rdata.ptr) - @intFromPtr(packet.ptr);
        var name_pos: usize = off;
        const ns_name = try dns.reconstructName(packet, &name_pos, allocator);
        defer allocator.free(ns_name);
        if (name_pos != off + rr.rdata.len) continue;
        const lower = try normalizeZoneName(allocator, ns_name);
        defer allocator.free(lower);
        try appendUniqueName(allocator, out, lower);
    }
}

fn extractAnswerIps(allocator: std.mem.Allocator, packet: []const u8, expected_qtype: u16, out: *std.ArrayList([]u8)) !void {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    for (0..header.ancount) |_| {
        const rr = try dns.parseResourceRecord(packet, &pos, allocator);
        defer allocator.free(rr.name);
        if (rr.rtype != expected_qtype) continue;
        const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse continue;
        errdefer allocator.free(ip);
        if (!containsSlice(out.items, ip)) {
            try out.append(allocator, ip);
        } else {
            allocator.free(ip);
        }
    }
}

fn extractSoaSerial(allocator: std.mem.Allocator, packet: []const u8, zone: []const u8) !?u32 {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    for (0..header.ancount) |_| {
        const raw = try dns.parseRawResourceRecord(packet, &pos);
        if (raw.rtype != 6) continue;
        var owner_pos: usize = 0;
        const owner = try dns.reconstructName(raw.owner.slice(), &owner_pos, allocator);
        defer allocator.free(owner);
        if (!std.ascii.eqlIgnoreCase(iterative.trimDot(owner), iterative.trimDot(zone))) continue;
        var rpos = raw.rdata_offset;
        const end = raw.rdata_offset + raw.rdata.len;
        _ = try dns.decodeRawName(packet, &rpos, 0);
        _ = try dns.decodeRawName(packet, &rpos, 0);
        if (end < rpos or end - rpos < 20) return error.InvalidDnsResponse;
        return std.mem.readInt(u32, packet[rpos..][0..4], .big);
    }
    return null;
}

fn appendUniqueName(allocator: std.mem.Allocator, list: *std.ArrayList([]u8), name: []const u8) !void {
    if (containsCaseInsensitive(list.items, name)) return;
    try list.append(allocator, try allocator.dupe(u8, name));
}

fn appendUniqueGlue(allocator: std.mem.Allocator, list: *std.ArrayList(GlueRecord), ns_name: []const u8, ip: []const u8) !void {
    for (list.items) |g| {
        if (std.ascii.eqlIgnoreCase(g.ns_name, ns_name) and std.mem.eql(u8, g.ip, ip)) return;
    }
    const family: u8 = if (std.mem.findScalar(u8, ip, ':') != null) 6 else 4;
    const ns_copy = try allocator.dupe(u8, ns_name);
    errdefer allocator.free(ns_copy);
    const ip_copy = try allocator.dupe(u8, ip);
    errdefer allocator.free(ip_copy);
    try list.append(allocator, .{ .ns_name = ns_copy, .ip = ip_copy, .family = family });
}

fn containsCaseInsensitive(list: []const []u8, target: []const u8) bool {
    for (list) |item| {
        if (std.ascii.eqlIgnoreCase(item, target)) return true;
    }
    return false;
}

fn containsSlice(list: []const []const u8, target: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, target)) return true;
    }
    return false;
}
