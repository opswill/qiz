// Iterative delegation discovery and authoritative nameserver health checker for qiz check.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const options_mod = @import("../options.zig");
const request = @import("request.zig");
const execute = @import("execute.zig");
const iterative = @import("iterative.zig");
const check_types = @import("../check_types.zig");
const check_eval = @import("check_eval.zig");

const Options = options_mod.Options;
const Protocol = options_mod.Protocol;
const Server = options_mod.Server;
const AddressFamily = options_mod.AddressFamily;
const GlueRecord = check_types.GlueRecord;
const NsProbeResult = check_types.NsProbeResult;
const CheckResult = check_types.CheckResult;

pub const evaluateChecks = check_eval.evaluateChecks;

pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !CheckResult {
    const raw_name = opts.name orelse return error.MissingName;
    if (!opts.idn_enabled and idn.hasNonAscii(raw_name)) return error.UnsupportedFeature;
    const ascii_zone = try idn.toAscii(allocator, raw_name);
    defer ascii_zone.deinit(allocator);
    try validateZoneName(ascii_zone.text);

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

    discoverDelegation(io, allocator, opts, &budget, &iter_resolver, &result) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        try check_eval.addCheck(allocator, &result, "delegation", .fail, "failed to discover parent delegation for '{s}': {s}", .{ result.zone, @errorName(err) });
        result.queries_sent = budget.requests_sent;
        check_eval.finalizeStatus(&result);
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
            if (dns.ip_literal.parse(srv.host)) |_| {
                try appendUniqueGlue(allocator, &result.parent_glue, srv.original, srv.host, srv.port);
            } else |_| {}
        }
        return;
    }

    const direct_parent = opts.check_parents.items.len != 0;
    var current_zone = try allocator.dupe(u8, ".");
    defer allocator.free(current_zone);
    var servers = if (direct_parent)
        try filterServersByFamily(allocator, opts.check_parents.items, opts.address_family)
    else
        try iterative.initialServers(allocator, opts);
    defer iterative.freeServerList(allocator, &servers);
    if (servers.items.len == 0) return error.NoReachableNameserver;

    var hop: usize = 0;
    while (hop < iterative.max_referral_hops) : (hop += 1) {
        var queried_server: ?[]u8 = null;
        defer if (queried_server) |qs| allocator.free(qs);

        var resp_opt: ?[]u8 = null;
        defer if (resp_opt) |r| allocator.free(r);

        var last_err: anyerror = error.NetworkFailed;
        for (servers.items) |srv| {
            var exec_res = queryOnce(io, allocator, opts, srv, .udp, true, result.zone, 2, budget) catch |err| {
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
        // In --parent mode, pass null as parent_zone so RFC 9471 bailiwick scoping uses the
        // referral owner instead of "." (which would match every domain).
        var referral = try iterative.parseReferral(allocator, resp, .any, if (direct_parent) null else current_zone);
        defer referral.deinit(allocator);

        if (referral.ns_names.items.len != 0) {
            const ref_owner = try normalizeZoneName(allocator, referral.owner orelse ".");
            defer allocator.free(ref_owner);

            // Reached the parent delegating our target zone.
            if (std.mem.eql(u8, ref_owner, result.zone)) {
                if (!direct_parent) {
                    result.parent_zone = try allocator.dupe(u8, current_zone);
                }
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
                    try appendUniqueGlue(allocator, &result.parent_glue, lower_ns, glue.host, glue.port);
                }
                return;
            }

            if (direct_parent) {
                return error.DelegationNotFound;
            }

            // Intermediate referral: advance to next zone (filter hop servers by address family).
            if (!iterative.isSubdomainOf(result.zone, ref_owner) or !iterative.isStrictDescendant(ref_owner, current_zone)) {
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
            var ans_ns: std.ArrayList([]u8) = .empty;
            defer {
                for (ans_ns.items) |n| allocator.free(n);
                ans_ns.deinit(allocator);
            }
            try extractAnswerNs(allocator, resp, result.zone, &ans_ns);
            if (ans_ns.items.len == 0) return error.DelegationNotFound;
            if (!direct_parent) {
                result.parent_zone = try allocator.dupe(u8, current_zone);
            }
            if (queried_server) |qs| result.parent_server = try allocator.dupe(u8, qs);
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
    const families = qtypesForFamily(opts.address_family);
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
    port: u16 = 53,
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
    global_deadline: std.Io.Clock.Timestamp,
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
    const families = qtypesForFamily(opts.address_family);
    const is_root_zone = std.mem.eql(u8, result.zone, ".");

    var plans: std.ArrayList(ProbePlan) = .empty;
    defer {
        for (plans.items) |p| allocator.free(p.ip);
        plans.deinit(allocator);
    }

    var budget_stop_err: ?[]const u8 = null;

    for (result.parent_ns.items) |ns_name| {
        const in_bailiwick = !is_root_zone and iterative.isSubdomainOf(ns_name, result.zone);
        var has_any_glue = false;
        var target_ips: std.ArrayList(struct { ip: []u8, port: u16, family: u8, from_glue: bool }) = .empty;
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
                .port = glue.port,
                .family = glue.family,
                .from_glue = true,
            });
        }

        // For out-of-bailiwick NS (or in-bailiwick NS with no glue at all), resolve A/AAAA via
        // iterative resolver. Skip self-referential iterative lookup when an in-bailiwick NS
        // already has parent glue in another address family (e.g. IPv4-only glue under -6).
        const skip_family_only_glue = in_bailiwick and has_any_glue and target_ips.items.len == 0;
        if ((!in_bailiwick or target_ips.items.len == 0) and !skip_family_only_glue and budget_stop_err == null) {
            for (families) |qtype| {
                var resolved = iter_resolver.resolve(io, opts, budget, null, ns_name, qtype, false, null, null) catch |err| {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                    if (err == error.QueryLimitExceeded or err == error.DeadlineExceeded) {
                        budget_stop_err = @errorName(err);
                        break;
                    }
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
                            .port = 53,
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
            else if (budget_stop_err) |berr|
                berr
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
                .port = target.port,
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
        .global_deadline = budget.deadline,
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

        // Reserve enough requests for all logical probes on this target (accounting for retries,
        // optional EDNS fallback, and TCP fallback) while clamping deadline to the global budget.
        const max_logical: u32 = 2 +
            @as(u32, if (shared.opts.check_tcp) 1 else 0) +
            @as(u32, if (plan.in_bailiwick) @intCast(qtypesForFamily(shared.opts.address_family).len) else 0) +
            @as(u32, if (shared.opts.check_edns) 1 else 0);
        const per_attempt_budget = @as(u32, shared.opts.retries) + 1;
        const per_target_want = std.math.mul(u32, max_logical, per_attempt_budget) catch std.math.maxInt(u32);
        var local_rem = reserveBudget(&shared.remaining_requests, per_target_want +| 1);
        const per_target_deadline_ms: i64 = @min(
            @as(i64, @intCast(shared.opts.timeout_ms)) * @as(i64, @intCast(per_attempt_budget)) * @as(i64, @intCast(max_logical)),
            120_000,
        );
        const target_deadline = std.Io.Clock.Timestamp.now(shared.io, .awake).addDuration(.{ .raw = .fromMilliseconds(per_target_deadline_ms), .clock = .awake });
        const clamped_deadline = if (target_deadline.durationTo(shared.global_deadline).raw.toMilliseconds() < 0)
            shared.global_deadline
        else
            target_deadline;
        var local_budget: execute.Budget = .{
            .io = shared.io,
            .remaining_requests = &local_rem,
            .deadline = clamped_deadline,
        };

        const probe = probeSingleTarget(
            shared.io,
            allocator,
            shared.opts,
            &local_budget,
            shared.zone,
            plan.ns_name,
            plan.ip,
            plan.port,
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
        .glue_checked = src.glue_checked,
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
    port: u16,
    family: u8,
    from_glue: bool,
    in_bailiwick: bool,
) !NsProbeResult {
    var probe: NsProbeResult = .{
        .ns_name = try allocator.dupe(u8, ns_name),
        .ip = try allocator.dupe(u8, ip),
        .port = port,
        .family = family,
        .from_glue = from_glue,
    };
    errdefer probe.deinit(allocator);

    const target_srv: Server = .{ .original = ns_name, .host = ip, .port = port };
    var use_edns = opts.check_edns;

    // 1. UDP NS query (with EDNS if enabled; falls back to plain DNS if FORMERR/BADVERS
    // so EDNS incompatibility is reported as WARN without masking NS/SOA health).
    {
        const started = std.Io.Clock.Timestamp.now(io, .awake);
        var exec_res = queryOnce(io, allocator, opts, target_srv, .udp, use_edns, zone, 2, budget) catch |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            probe.elapsed_ms = elapsedMs(io, started);
            probe.err_name = @errorName(err);
            return probe;
        };
        defer exec_res.deinit(allocator);
        probe.elapsed_ms = elapsedMs(io, started);

        const hdr = dns.parseHeader(exec_res.response) catch |err| {
            probe.err_name = @errorName(err);
            return probe;
        };
        probe.reachable = true;
        probe.aa = hdr.aa != 0;
        probe.rcode = fullRcodeFromPacket(exec_res.response, hdr.rcode);

        if (opts.check_edns) {
            const has_opt = (dns.edns.extendedRcodeFromPacket(exec_res.response) catch null) != null;
            if (probe.rcode == 1 or probe.rcode == 16) {
                probe.edns_rcode = probe.rcode;
                probe.edns_ok = false;
                use_edns = false;
                if (queryOnce(io, allocator, opts, target_srv, .udp, false, zone, 2, budget)) |fb_val| {
                    var fb = fb_val;
                    defer fb.deinit(allocator);
                    if (dns.parseHeader(fb.response)) |fb_hdr| {
                        probe.aa = fb_hdr.aa != 0;
                        probe.rcode = fullRcodeFromPacket(fb.response, fb_hdr.rcode);
                        if (probe.rcode == 0) {
                            try extractAnswerNs(allocator, fb.response, zone, &probe.child_ns);
                        }
                    } else |_| {}
                } else |err| {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                }
            } else if (probe.rcode == 0) {
                probe.edns_rcode = probe.rcode;
                probe.edns_ok = has_opt;
                try extractAnswerNs(allocator, exec_res.response, zone, &probe.child_ns);
            } else if (has_opt) {
                probe.edns_rcode = probe.rcode;
                probe.edns_ok = true;
            }
        } else if (probe.rcode == 0) {
            try extractAnswerNs(allocator, exec_res.response, zone, &probe.child_ns);
        }
    }

    // 2. UDP SOA query for serial consistency (only on authoritative NOERROR endpoints).
    if (probe.reachable and probe.aa and probe.rcode == 0) {
        if (queryOnce(io, allocator, opts, target_srv, .udp, use_edns, zone, 6, budget)) |res_val| {
            var exec_res = res_val;
            defer exec_res.deinit(allocator);
            if (dns.parseHeader(exec_res.response)) |hdr| {
                if (hdr.aa == 1 and fullRcodeFromPacket(exec_res.response, hdr.rcode) == 0) {
                    probe.soa_serial = extractSoaSerial(allocator, exec_res.response, zone) catch null;
                }
            } else |_| {}
        } else |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
        }
    }

    // 3. Optional TCP SOA connectivity probe.
    if (opts.check_tcp) {
        if (queryOnce(io, allocator, opts, target_srv, .tcp, use_edns, zone, 6, budget)) |res_val| {
            var exec_res = res_val;
            defer exec_res.deinit(allocator);
            const hdr = dns.parseHeader(exec_res.response) catch null;
            if (hdr) |h| {
                const rc = fullRcodeFromPacket(exec_res.response, h.rcode);
                probe.tcp_ok = (rc == 0 and h.aa != 0);
                if (!probe.tcp_ok.?) probe.tcp_err = if (rc != 0) "ErrorRcode" else "NonAuthoritative";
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
        for (qtypesForFamily(opts.address_family)) |qtype| {
            if (queryOnce(io, allocator, opts, target_srv, .udp, use_edns, ns_name, qtype, budget)) |res_val| {
                var exec_res = res_val;
                defer exec_res.deinit(allocator);
                const hdr = dns.parseHeader(exec_res.response) catch continue;
                if (hdr.aa == 1) {
                    const rc = fullRcodeFromPacket(exec_res.response, hdr.rcode);
                    if (rc == 0 or rc == 3) {
                        probe.glue_checked = true;
                        if (rc == 0) {
                            try extractAnswerIps(allocator, exec_res.response, qtype, &probe.authoritative_glue_ips);
                        }
                    }
                }
            } else |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
            }
        }
    }

    return probe;
}

fn queryOnce(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    protocol: Protocol,
    edns: bool,
    name: []const u8,
    qtype: u16,
    budget: *execute.Budget,
) !execute.Result {
    var local = try iterative.singleServerOptions(allocator, opts, server);
    defer iterative.freeLocalServers(allocator, &local);
    local.protocol = protocol;
    local.edns = edns;
    local.dnssec_ok = false;
    local.name = name;
    local.qtype = qtype;
    local.qclass = 1;
    local.owned_name = false;

    const packet = try request.build(allocator, &local);
    defer allocator.free(packet);
    return execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget);
}

fn qtypesForFamily(family: AddressFamily) []const u16 {
    return switch (family) {
        .ipv4 => &.{1},
        .ipv6 => &.{28},
        .any => &.{ 1, 28 },
    };
}

fn elapsedMs(io: std.Io, started: std.Io.Clock.Timestamp) u64 {
    return @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
}

fn validateZoneName(raw: []const u8) !void {
    if (raw.len == 0) return error.InvalidDnsName;
    if (std.mem.eql(u8, raw, ".")) return;
    const rest = if (std.mem.endsWith(u8, raw, ".")) raw[0 .. raw.len - 1] else raw;
    if (rest.len == 0 or std.mem.endsWith(u8, rest, ".")) return error.InvalidDnsName;
    var total: usize = 1;
    var it = std.mem.splitScalar(u8, rest, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidDnsName;
        total += 1 + label.len;
        if (total > 255) return error.InvalidDnsName;
    }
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

fn filterServersByFamily(allocator: std.mem.Allocator, list: []const Server, family: AddressFamily) !std.ArrayList(Server) {
    var out: std.ArrayList(Server) = .empty;
    errdefer iterative.freeServerList(allocator, &out);
    for (list) |srv| {
        if (family != .any) {
            if (dns.ip_literal.parse(srv.host)) |parsed| {
                const matches = switch (parsed) {
                    .ip4 => family == .ipv4,
                    .ip6 => family == .ipv6,
                };
                if (!matches) continue;
            } else |_| {}
        }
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

fn appendUniqueGlue(allocator: std.mem.Allocator, list: *std.ArrayList(GlueRecord), ns_name: []const u8, ip: []const u8, port: u16) !void {
    for (list.items) |g| {
        if (std.ascii.eqlIgnoreCase(g.ns_name, ns_name) and std.mem.eql(u8, g.ip, ip) and g.port == port) return;
    }
    const family: u8 = if (std.mem.findScalar(u8, ip, ':') != null) 6 else 4;
    const ns_copy = try allocator.dupe(u8, ns_name);
    errdefer allocator.free(ns_copy);
    const ip_copy = try allocator.dupe(u8, ip);
    errdefer allocator.free(ip_copy);
    try list.append(allocator, .{ .ns_name = ns_copy, .ip = ip_copy, .port = port, .family = family });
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
