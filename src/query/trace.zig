// Iterative resolver trace execution and delegation referral handling.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const AddressFamily = @import("../options.zig").AddressFamily;
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Server = @import("../options.zig").Server;
const request = @import("request.zig");
const execute = @import("execute.zig");
const iterative = @import("iterative.zig");
const resolver_config = @import("resolver_config.zig");
const dns_text = @import("../output/dns_text.zig");
const response_output = @import("../output/response.zig");
const trace_output = @import("../output/trace.zig");
const compat_resolver = @import("../platform/compat/resolver.zig");
const random = @import("../platform/compat/random.zig");
const diag_types = @import("../query_diagnostics.zig");

const AnswerSummary = struct {
    has_qtype: bool = false,
    last_cname_target: ?[]u8 = null,

    fn deinit(self: *AnswerSummary, allocator: std.mem.Allocator) void {
        if (self.last_cname_target) |target| allocator.free(target);
    }
};

const HopResponse = struct {
    response: []u8,
    query_packet: []u8,
    elapsed_ms: u64,
    host: []u8,
    name: []u8,
    port: u16,
    protocol: Protocol,
    retries: u16,
    diagnostics: diag_types.QueryDiagnostics,

    fn deinit(self: *HopResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.response);
        allocator.free(self.query_packet);
        allocator.free(self.host);
        allocator.free(self.name);
        self.diagnostics.deinit(allocator);
    }
};

/// Returns true when the trace reaches an authoritative NOERROR or NXDOMAIN response.
pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, stdout: *std.Io.Writer) !bool {
    const json_mode = opts.output == .json;
    const effective_family = resolver_config.effectiveAddressFamily(opts);
    const trace_started = std.Io.Clock.Timestamp.now(io, .awake);
    const raw_name = opts.name orelse return error.MissingName;
    if (!opts.idn_enabled and idn.hasNonAscii(raw_name)) return error.UnsupportedFeature;
    const target_ascii = if (opts.idn_enabled)
        try idn.toAscii(allocator, raw_name)
    else
        idn.Name{ .text = raw_name, .owned = false };
    defer target_ascii.deinit(allocator);

    // Prepare session-scoped 8-byte client cookie if `--cookie` was requested without an explicit value.
    var cookie_hex_buf: [16]u8 = undefined;
    var session_cookie: ?[]const u8 = opts.cookie;
    if (opts.cookie) |cval| {
        if (cval.len == 0) {
            var raw_cookie: [8]u8 = undefined;
            random.fill(&raw_cookie);
            const hex_chars = "0123456789abcdef";
            for (raw_cookie, 0..) |b, i| {
                cookie_hex_buf[i * 2] = hex_chars[b >> 4];
                cookie_hex_buf[i * 2 + 1] = hex_chars[b & 0x0f];
            }
            session_cookie = &cookie_hex_buf;
        }
    }

    // Pre-validate initial request construction (DNS name syntax, --padding vs --bufsize)
    // before emitting any stdout header so argument errors exit cleanly with code 2.
    {
        var probe_opts = opts.*;
        probe_opts.servers = .empty;
        probe_opts.name = target_ascii.text;
        probe_opts.owned_name = false;
        probe_opts.rd = false;
        probe_opts.dnssec_ok = opts.edns;
        probe_opts.cookie = session_cookie;
        const probe_pkt = try request.build(allocator, &probe_opts);
        allocator.free(probe_pkt);
    }

    var servers = try iterative.initialServers(allocator, opts);
    defer iterative.freeServerList(allocator, &servers);

    var json_rec = trace_output.JsonRecorder.init(allocator);
    defer json_rec.deinit();
    if (json_mode) {
        try json_rec.recordBootstrap(opts, servers.items);
    } else {
        try trace_output.printStart(stdout, opts, servers.items);
    }

    var remaining_requests: u32 = opts.max_queries;
    // Per-request timeouts are enforced by `opts.timeout_ms`; keep the budget deadline wide
    // so `QueryLimitExceeded` is never shadowed by a tight aggregate deadline.
    var budget: execute.Budget = .{
        .io = io,
        .remaining_requests = &remaining_requests,
        .deadline = trace_started.addDuration(.{ .raw = .fromMilliseconds(86_400_000), .clock = .awake }),
    };

    var step: u32 = 0;
    var current_zone = try allocator.dupe(u8, ".");
    defer allocator.free(current_zone);
    var current_name = try allocator.dupe(u8, target_ascii.text);
    defer allocator.free(current_name);
    var visited_cnames: std.ArrayList([]u8) = .empty;
    defer {
        for (visited_cnames.items) |item| allocator.free(item);
        visited_cnames.deinit(allocator);
    }
    try visited_cnames.append(allocator, try allocator.dupe(u8, dns_text.trimTrailingDot(current_name)));

    while (servers.items.len != 0) : (step += 1) {
        var hop: ?HopResponse = null;
        var last_err: anyerror = error.NetworkFailed;

        var budget_exhausted = false;
        for (servers.items, 0..) |server, server_index| {
            if (remaining_requests == 0) {
                budget_exhausted = true;
                break;
            }
            var local = try iterative.singleServerOptions(allocator, opts, server);
            defer iterative.freeLocalServers(allocator, &local);
            local.name = current_name;
            local.owned_name = false;
            local.cookie = session_cookie;

            const packet = request.build(allocator, &local) catch |err| {
                if (err == error.OutOfMemory) return err;
                last_err = err;
                break;
            };
            errdefer allocator.free(packet);
            const started = std.Io.Clock.Timestamp.now(io, .awake);
            var result = execute.queryServerWithBudget(io, allocator, &local, packet, 0, &budget) catch |err| {
                allocator.free(packet);
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                if (err == error.QueryLimitExceeded) {
                    budget_exhausted = true;
                    break;
                }
                if (err == error.DeadlineExceeded) {
                    last_err = error.Timeout;
                    break;
                }
                last_err = err;
                continue;
            };
            errdefer result.deinit(allocator);

            const candidate_header = dns.parseHeader(result.response) catch |err| {
                result.deinit(allocator);
                allocator.free(packet);
                last_err = err;
                continue;
            };
            const candidate_rcode = dns_text.responseRcode(result.response, candidate_header.rcode) catch |err| {
                result.deinit(allocator);
                allocator.free(packet);
                last_err = err;
                continue;
            };
            if (iterative.shouldFailoverRcode(candidate_rcode) and server_index + 1 < servers.items.len) {
                result.deinit(allocator);
                allocator.free(packet);
                continue;
            }

            const is_ip_literal = if (dns.ip_literal.parse(server.host)) |_| true else |_| false;
            const host_copy = if (!is_ip_literal and result.resolved_ip != null) blk: {
                const ip = result.resolved_ip.?;
                result.resolved_ip = null;
                break :blk ip;
            } else try allocator.dupe(u8, server.host);
            errdefer allocator.free(host_copy);
            const name_copy = try allocator.dupe(u8, server.original);
            if (result.resolved_ip) |ip| allocator.free(ip);
            hop = .{
                .response = result.response,
                .query_packet = packet,
                .elapsed_ms = elapsedMs(io, started),
                .host = host_copy,
                .name = name_copy,
                .port = server.port,
                .protocol = result.protocol,
                .retries = result.retries,
                .diagnostics = result.diagnostics,
            };
            break;
        }
        var active_hop = hop orelse {
            if (json_mode) {
                if (budget_exhausted) {
                    try json_rec.finish(stdout, opts, false, .max_queries_reached, "max queries reached", null, budget.requests_sent, elapsedMs(io, trace_started));
                } else if (last_err == error.Timeout) {
                    try json_rec.finish(stdout, opts, false, .timeout, "timeout", last_err, budget.requests_sent, elapsedMs(io, trace_started));
                } else {
                    try json_rec.finish(stdout, opts, false, .network_error, @errorName(last_err), last_err, budget.requests_sent, elapsedMs(io, trace_started));
                }
            } else if (budget_exhausted) {
                try trace_output.printStopped(stdout, opts.color_enabled, true, "max queries reached");
            } else if (last_err == error.Timeout) {
                try trace_output.printStopped(stdout, opts.color_enabled, true, "timeout");
            } else {
                try trace_output.printStopped(stdout, opts.color_enabled, true, @errorName(last_err));
            }
            return false;
        };
        defer active_hop.deinit(allocator);

        var display = try iterative.singleServerOptions(allocator, opts, .{ .original = active_hop.host, .host = active_hop.host, .port = active_hop.port });
        defer iterative.freeLocalServers(allocator, &display);
        display.name = current_name;
        display.owned_name = false;

        const header = try dns.parseHeader(active_hop.response);
        const full_rcode = try dns_text.responseRcode(active_hop.response, header.rcode);
        if (full_rcode != 0) {
            var rcode_buf: [16]u8 = undefined;
            const rcode_name = dns_text.rcodeName(full_rcode, &rcode_buf);
            const authoritative_nxdomain = full_rcode == 3 and header.aa == 1;
            if (json_mode) {
                var reason_buf: [64]u8 = undefined;
                const reason: ?[]const u8 = if (authoritative_nxdomain) null else std.fmt.bufPrint(&reason_buf, "status {s}", .{rcode_name}) catch rcode_name;
                return finishJsonWithHop(
                    io,
                    stdout,
                    &json_rec,
                    opts,
                    &display,
                    makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, if (authoritative_nxdomain) .authoritative_nxdomain else .@"error", null, null),
                    authoritative_nxdomain,
                    if (authoritative_nxdomain) .authoritative_nxdomain else .error_rcode,
                    reason,
                    budget.requests_sent,
                    trace_started,
                );
            }
            try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, if (authoritative_nxdomain) "authoritative (AA)" else "stopped", null);
            try printHopBody(stdout, allocator, opts, &display, &active_hop, full_rcode == 3);
            if (authoritative_nxdomain) {
                try trace_output.printComplete(stdout, opts.color_enabled, budget.requests_sent, "authoritative NXDOMAIN");
                return true;
            }
            try trace_output.printStoppedStatus(stdout, opts.color_enabled, rcode_name, budget.requests_sent);
            return false;
        }
        if (header.aa == 1) {
            var answer_summary = if (header.ancount != 0)
                inspectAnswers(allocator, active_hop.response, opts.qtype) catch |err| {
                    if (err == error.OutOfMemory) return err;
                    return finishParseFailure(io, stdout, &json_rec, opts, err, budget.requests_sent, trace_started);
                }
            else
                AnswerSummary{};
            defer answer_summary.deinit(allocator);
            const cname_target = unfollowedCnameTarget(&answer_summary, opts.qtype);

            if (opts.trace_follow_cname and cname_target != null) {
                const target = cname_target.?;
                if (isCnameLoopOrLimit(visited_cnames.items, target)) {
                    if (json_mode) {
                        return finishJsonWithHop(
                            io,
                            stdout,
                            &json_rec,
                            opts,
                            &display,
                            makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .authoritative_answer, target, null),
                            false,
                            .cname_loop,
                            "CNAME loop or redirect limit reached",
                            budget.requests_sent,
                            trace_started,
                        );
                    }
                    try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "authoritative answer (AA)", null);
                    try printHopBody(stdout, allocator, opts, &display, &active_hop, false);
                    try trace_output.printStopped(stdout, opts.color_enabled, false, "CNAME loop or redirect limit reached");
                    return false;
                }
                if (json_mode) {
                    var followed_hop = makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .authoritative_answer, null, null);
                    followed_hop.cname_followed = target;
                    try json_rec.appendHop(opts, &display, followed_hop);
                } else {
                    try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "authoritative answer (AA)", null);
                    try trace_output.printCnameFollowed(stdout, allocator, &display, target);
                    try printHopBody(stdout, allocator, opts, &display, &active_hop, false);
                }
                try restartTraceForCname(allocator, opts, target, &servers, &current_zone, &current_name, &visited_cnames);
                continue;
            }

            if (json_mode) {
                const is_nodata = header.ancount == 0;
                return finishJsonWithHop(
                    io,
                    stdout,
                    &json_rec,
                    opts,
                    &display,
                    makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, if (is_nodata) .authoritative_nodata else .authoritative_answer, cname_target, null),
                    true,
                    if (is_nodata) .authoritative_nodata else .authoritative_answer,
                    null,
                    budget.requests_sent,
                    trace_started,
                );
            }

            const state = if (header.ancount == 0) "authoritative NODATA (AA)" else "authoritative answer (AA)";
            try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, state, null);
            if (cname_target) |target| {
                try trace_output.printCnameNotFollowed(stdout, allocator, &display, target);
            }
            try printHopBody(stdout, allocator, opts, &display, &active_hop, header.ancount == 0);
            try trace_output.printComplete(stdout, opts.color_enabled, budget.requests_sent, "authoritative response");
            return true;
        }

        var referral = iterative.parseReferral(allocator, active_hop.response, effective_family, current_zone) catch |err| {
            if (err == error.OutOfMemory) return err;
            return finishParseFailure(io, stdout, &json_rec, opts, err, budget.requests_sent, trace_started);
        };
        defer referral.deinit(allocator);

        if (header.ancount != 0) {
            var answer_summary = inspectAnswers(allocator, active_hop.response, opts.qtype) catch |err| {
                if (err == error.OutOfMemory) return err;
                return finishParseFailure(io, stdout, &json_rec, opts, err, budget.requests_sent, trace_started);
            };
            defer answer_summary.deinit(allocator);

            const cname_target = unfollowedCnameTarget(&answer_summary, opts.qtype);
            const is_cname_referral = cname_target != null and referral.ns_names.items.len != 0 and header.ra == 0;
            if (opts.trace_follow_cname and is_cname_referral) {
                const target = cname_target.?;
                const deleg: trace_output.DelegationInfo = .{
                    .zone = referral.owner,
                    .ns_names = referral.ns_names.items,
                    .addresses = referral.servers.items,
                    .next = null,
                    .resolved_via_system = false,
                };
                if (isCnameLoopOrLimit(visited_cnames.items, target)) {
                    if (json_mode) {
                        return finishJsonWithHop(
                            io,
                            stdout,
                            &json_rec,
                            opts,
                            &display,
                            makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .non_authoritative_cname_referral, target, deleg),
                            false,
                            .cname_loop,
                            "CNAME loop or redirect limit reached",
                            budget.requests_sent,
                            trace_started,
                        );
                    }
                    try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "non-authoritative CNAME referral", referral.owner);
                    try printHopBody(stdout, allocator, opts, &display, &active_hop, false);
                    try trace_output.printStopped(stdout, opts.color_enabled, false, "CNAME loop or redirect limit reached");
                    return false;
                }
                if (json_mode) {
                    var followed_hop = makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .non_authoritative_cname_referral, null, deleg);
                    followed_hop.cname_followed = target;
                    try json_rec.appendHop(opts, &display, followed_hop);
                } else {
                    try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "non-authoritative CNAME referral", referral.owner);
                    try trace_output.printCnameFollowed(stdout, allocator, &display, target);
                    try printHopBody(stdout, allocator, opts, &display, &active_hop, false);
                }
                try restartTraceForCname(allocator, opts, target, &servers, &current_zone, &current_name, &visited_cnames);
                continue;
            }
            if (json_mode) {
                const deleg: ?trace_output.DelegationInfo = if (is_cname_referral) .{
                    .zone = referral.owner,
                    .ns_names = referral.ns_names.items,
                    .addresses = referral.servers.items,
                    .next = null,
                    .resolved_via_system = false,
                } else null;
                return finishJsonWithHop(
                    io,
                    stdout,
                    &json_rec,
                    opts,
                    &display,
                    makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, if (is_cname_referral) .non_authoritative_cname_referral else .non_authoritative_answer, cname_target, deleg),
                    false,
                    if (is_cname_referral) .non_authoritative_cname_referral else .non_authoritative_answer,
                    if (is_cname_referral) "non-authoritative CNAME referral (target not followed)" else "non-authoritative answer; recursive resolver or DNS interception",
                    budget.requests_sent,
                    trace_started,
                );
            }

            if (is_cname_referral) {
                try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "non-authoritative CNAME referral", referral.owner);
                try trace_output.printCnameNotFollowed(stdout, allocator, &display, cname_target.?);
            } else {
                try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "non-authoritative answer", null);
                try trace_output.printWarning(stdout, opts.color_enabled, "non-authoritative response from delegated server");
                if (cname_target) |target| {
                    try trace_output.printCnameNotFollowed(stdout, allocator, &display, target);
                }
            }
            try printHopBody(stdout, allocator, opts, &display, &active_hop, false);
            if (is_cname_referral) {
                try trace_output.printStopped(stdout, opts.color_enabled, false, "non-authoritative CNAME referral (target not followed)");
            } else {
                try trace_output.printStopped(stdout, opts.color_enabled, false, "non-authoritative answer; recursive resolver or DNS interception");
            }
            return false;
        }

        // Non-authoritative empty response without any NS records is not a referral.
        if (referral.ns_names.items.len == 0) {
            if (json_mode) {
                return finishJsonWithHop(
                    io,
                    stdout,
                    &json_rec,
                    opts,
                    &display,
                    makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .non_authoritative_answer, null, null),
                    false,
                    .no_delegation,
                    "non-authoritative response contained no NS delegation",
                    budget.requests_sent,
                    trace_started,
                );
            }
            try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "non-authoritative response (no delegation)", null);
            try printHopBody(stdout, allocator, opts, &display, &active_hop, true);
            try trace_output.printStopped(stdout, opts.color_enabled, false, "non-authoritative response contained no NS delegation");
            return false;
        }

        // Validate delegation scope and forward progress to prevent infinite loops or off-path referrals.
        if (referral.owner) |owner| {
            // DS records live at the parent zone; never follow a referral to qname itself for qtype == DS.
            const ds_self_referral = opts.qtype == 43 and std.ascii.eqlIgnoreCase(iterative.trimDot(owner), iterative.trimDot(current_name));
            if (ds_self_referral or !iterative.isSubdomainOf(current_name, owner) or !iterative.isStrictDescendant(owner, current_zone)) {
                const stop_reason = if (ds_self_referral)
                    "DS query received referral to child zone instead of parent authoritative answer"
                else
                    "referral did not make delegation progress";
                if (json_mode) {
                    return finishJsonWithHop(
                        io,
                        stdout,
                        &json_rec,
                        opts,
                        &display,
                        makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .referral, null, .{
                            .zone = owner,
                            .ns_names = referral.ns_names.items,
                            .addresses = referral.servers.items,
                            .next = null,
                            .resolved_via_system = false,
                        }),
                        false,
                        .no_delegation_progress,
                        stop_reason,
                        budget.requests_sent,
                        trace_started,
                    );
                }
                try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "referral", owner);
                try trace_output.printDelegation(stdout, opts.color_enabled, referral.ns_names.items.len, referral.servers.items.len, null);
                if (opts.verbose) try printHopVerbose(stdout, allocator, &display, &active_hop);
                try trace_output.printStopped(stdout, opts.color_enabled, false, stop_reason);
                return false;
            }
        }

        var next: std.ArrayList(Server) = referral.servers;
        referral.servers = .empty;
        errdefer freeServerList(allocator, &next);

        var resolved_via_system = false;
        if (next.items.len == 0) {
            var resolved = if (opts.trace_roots.items.len != 0)
                try resolveNsViaCustomRoots(io, allocator, opts, &budget, session_cookie, referral.ns_names.items, effective_family)
            else
                try resolveNsNames(io, allocator, opts, referral.ns_names.items, effective_family, &budget);
            if (resolved.items.len == 0) {
                freeServerList(allocator, &resolved);
                if (json_mode) {
                    const maxed = remaining_requests == 0;
                    return finishJsonWithHop(
                        io,
                        stdout,
                        &json_rec,
                        opts,
                        &display,
                        makeHopRecord(step + 1, current_zone, current_name, &active_hop, header, full_rcode, .referral, null, .{
                            .zone = referral.owner,
                            .ns_names = referral.ns_names.items,
                            .addresses = &.{},
                            .next = null,
                            .resolved_via_system = false,
                        }),
                        false,
                        if (maxed) .max_queries_reached else .no_usable_glue,
                        if (maxed) "max queries reached" else "referral contained no usable glue addresses",
                        budget.requests_sent,
                        trace_started,
                    );
                }
                try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "referral", referral.owner);
                try trace_output.printDelegation(stdout, opts.color_enabled, referral.ns_names.items.len, 0, null);
                if (opts.verbose) try printHopVerbose(stdout, allocator, &display, &active_hop);
                if (remaining_requests == 0) {
                    try trace_output.printStopped(stdout, opts.color_enabled, false, "max queries reached");
                } else {
                    try trace_output.printStopped(stdout, opts.color_enabled, false, "referral contained no usable glue addresses");
                }
                return false;
            }
            next = resolved;
            resolved_via_system = opts.trace_roots.items.len == 0;
        }

        const selected = next.items[0];
        if (json_mode) {
            try json_rec.appendHop(opts, &display, makeHopRecord(
                step + 1,
                current_zone,
                current_name,
                &active_hop,
                header,
                full_rcode,
                .referral,
                null,
                .{
                    .zone = referral.owner,
                    .ns_names = referral.ns_names.items,
                    .addresses = next.items,
                    .next = selected,
                    .resolved_via_system = resolved_via_system,
                },
            ));
        } else {
            try printHopHeader(stdout, opts, step + 1, current_zone, &active_hop, full_rcode, "referral", referral.owner);
            try trace_output.printDelegation(stdout, opts.color_enabled, referral.ns_names.items.len, next.items.len, selected);
            if (resolved_via_system) try trace_output.printNote(stdout, opts.color_enabled, "NS addresses resolved through the system resolver (RD=1)");
            if (opts.verbose) try printHopVerbose(stdout, allocator, &display, &active_hop);
        }

        const new_zone = if (referral.owner) |owner|
            try allocator.dupe(u8, owner)
        else
            try allocator.dupe(u8, selected.original);
        allocator.free(current_zone);
        current_zone = new_zone;
        freeServerList(allocator, &servers);
        servers = next;
        next = .empty;
    }
    if (json_mode) {
        try json_rec.finish(stdout, opts, false, .no_usable_glue, "no servers available", null, budget.requests_sent, elapsedMs(io, trace_started));
    }
    return false;
}

fn finishParseFailure(
    io: std.Io,
    stdout: *std.Io.Writer,
    json_rec: *trace_output.JsonRecorder,
    opts: *const Options,
    err: anyerror,
    query_count: u32,
    trace_started: std.Io.Clock.Timestamp,
) !bool {
    if (opts.output == .json) {
        try json_rec.finish(stdout, opts, false, .network_error, @errorName(err), err, query_count, elapsedMs(io, trace_started));
    } else {
        try trace_output.printStopped(stdout, opts.color_enabled, true, @errorName(err));
    }
    return false;
}

fn finishJsonWithHop(
    io: std.Io,
    stdout: *std.Io.Writer,
    json_rec: *trace_output.JsonRecorder,
    opts: *const Options,
    display: *const Options,
    hop: trace_output.HopRecord,
    complete: bool,
    outcome: trace_output.Outcome,
    reason: ?[]const u8,
    query_count: u32,
    trace_started: std.Io.Clock.Timestamp,
) !bool {
    try json_rec.appendHop(opts, display, hop);
    try json_rec.finish(stdout, opts, complete, outcome, reason, null, query_count, elapsedMs(io, trace_started));
    return complete;
}

fn elapsedMs(io: std.Io, started: std.Io.Clock.Timestamp) u64 {
    return @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
}

fn makeHopRecord(
    step: u32,
    zone: []const u8,
    qname: []const u8,
    active_hop: *const HopResponse,
    header: dns.Header,
    full_rcode: u16,
    kind: trace_output.HopKind,
    cname_not_followed: ?[]const u8,
    delegation: ?trace_output.DelegationInfo,
) trace_output.HopRecord {
    return .{
        .step = step,
        .zone = zone,
        .qname = qname,
        .server_name = active_hop.name,
        .server_host = active_hop.host,
        .server_port = active_hop.port,
        .protocol = active_hop.protocol,
        .elapsed_ms = active_hop.elapsed_ms,
        .retries = active_hop.retries,
        .packet = active_hop.response,
        .header = header,
        .full_rcode = full_rcode,
        .kind = kind,
        .cname_not_followed = cname_not_followed,
        .delegation = delegation,
        .diagnostics = &active_hop.diagnostics,
    };
}

fn printHopHeader(
    stdout: *std.Io.Writer,
    opts: *const Options,
    step: u32,
    zone: []const u8,
    hop: *const HopResponse,
    full_rcode: u16,
    state: []const u8,
    referral_owner: ?[]const u8,
) !void {
    try trace_output.printHop(stdout, opts.color_enabled, opts.protocol, hop.protocol, step, zone, hop.host, hop.name, hop.port, hop.elapsed_ms, hop.response.len);
    try trace_output.printResult(stdout, opts.color_enabled, full_rcode, state, referral_owner);
}

fn printHopBody(
    stdout: *std.Io.Writer,
    allocator: std.mem.Allocator,
    opts: *const Options,
    display: *const Options,
    hop: *const HopResponse,
    show_authority_soa: bool,
) !void {
    if (opts.verbose) {
        try printHopVerbose(stdout, allocator, display, hop);
    } else {
        try response_output.printTraceRecords(stdout, allocator, display, hop.response, show_authority_soa);
    }
}

fn printHopVerbose(
    stdout: *std.Io.Writer,
    allocator: std.mem.Allocator,
    display: *const Options,
    hop: *const HopResponse,
) !void {
    try response_output.printTraceVerbose(
        stdout,
        allocator,
        display,
        hop.protocol,
        hop.query_packet,
        hop.response,
        hop.elapsed_ms,
        hop.retries,
        &hop.diagnostics,
    );
}

fn inspectAnswers(allocator: std.mem.Allocator, packet: []const u8, qtype: u16) !AnswerSummary {
    const header = try dns.parseHeader(packet);
    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);

    var summary: AnswerSummary = .{};
    errdefer summary.deinit(allocator);

    for (0..header.ancount) |_| {
        const rr = try dns.parseResourceRecord(packet, &pos, allocator);
        defer allocator.free(rr.name);
        if (rr.rtype == qtype) {
            summary.has_qtype = true;
        } else if (rr.rtype == 5) {
            const off = @intFromPtr(rr.rdata.ptr) - @intFromPtr(packet.ptr);
            var name_pos: usize = off;
            const target = try dns.reconstructName(packet, &name_pos, allocator);
            errdefer allocator.free(target);
            if (name_pos != off + rr.rdata.len) return error.InvalidDnsResponse;
            if (summary.last_cname_target) |prev| allocator.free(prev);
            summary.last_cname_target = target;
        }
    }
    return summary;
}

fn unfollowedCnameTarget(summary: *const AnswerSummary, qtype: u16) ?[]const u8 {
    if (qtype == 5 or qtype == 255 or summary.has_qtype) return null;
    return summary.last_cname_target;
}

/// Resolve NS hostnames iteratively via custom `--root` servers so private/split-horizon
/// traces do not leak NS lookups to the host's system resolver.
fn resolveNsViaCustomRoots(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    budget: *execute.Budget,
    session_cookie: ?[]const u8,
    ns_names: []const []const u8,
    family: AddressFamily,
) !std.ArrayList(Server) {
    var iter_resolver = iterative.IterativeResolver.init(allocator, opts) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .empty,
    };
    defer iter_resolver.deinit();

    var out: std.ArrayList(Server) = .empty;
    errdefer freeServerList(allocator, &out);

    const qtypes: []const u16 = switch (family) {
        .any => &.{ 1, 28 },
        .ipv4 => &.{1},
        .ipv6 => &.{28},
    };

    for (ns_names) |ns_name| {
        if (budget.remaining_requests.* == 0) break;
        var per_ns_added: usize = 0;
        for (qtypes) |qt| {
            if (budget.remaining_requests.* == 0 or per_ns_added >= 2) break;
            var resolved = iter_resolver.resolve(io, opts, budget, session_cookie, ns_name, qt, false, null, null) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                if (err == error.QueryLimitExceeded or err == error.DeadlineExceeded) return out;
                continue;
            };
            defer resolved.deinit(allocator);

            const hdr = dns.parseHeader(resolved.response) catch continue;
            var pos: usize = 12;
            dns.skipQuestions(resolved.response, &pos, hdr.qdcount) catch continue;
            for (0..hdr.ancount) |_| {
                const rr = dns.parseResourceRecord(resolved.response, &pos, allocator) catch break;
                defer allocator.free(rr.name);
                if (rr.rtype != qt) continue;
                if (!std.ascii.eqlIgnoreCase(iterative.trimDot(rr.name), iterative.trimDot(ns_name))) continue;
                const ip = (dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator) catch continue) orelse continue;
                errdefer allocator.free(ip);
                const name_copy = try allocator.dupe(u8, ns_name);
                errdefer allocator.free(name_copy);
                try out.append(allocator, .{ .original = name_copy, .host = ip, .port = 53, .owned_host = true });
                per_ns_added += 1;
                if (out.items.len >= 4) return out;
                if (per_ns_added >= 2) break;
            }
        }
    }
    return out;
}

/// Resolve NS hostnames to IP addresses using the system resolver when a referral lacks glue.
fn resolveNsNames(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    ns_names: []const []const u8,
    family: AddressFamily,
    budget: *execute.Budget,
) !std.ArrayList(Server) {
    var system_servers = compat_resolver.systemDnsServers(io, allocator, switch (family) {
        .any => .any,
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
    }) catch |err| switch (@as(anyerror, err)) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => return .empty,
    };
    defer compat_resolver.deinitServers(allocator, &system_servers);

    var out: std.ArrayList(Server) = .empty;
    errdefer freeServerList(allocator, &out);

    for (ns_names) |ns_name| {
        if (budget.remaining_requests.* == 0) break;
        var ips = try resolveSingleName(io, allocator, opts, system_servers.items, ns_name, family, budget);
        defer {
            for (ips.items) |ip| allocator.free(ip);
            ips.deinit(allocator);
        }
        var per_ns_added: usize = 0;
        for (ips.items) |ip| {
            const name_copy = try allocator.dupe(u8, ns_name);
            errdefer allocator.free(name_copy);
            const ip_copy = try allocator.dupe(u8, ip);
            errdefer allocator.free(ip_copy);
            try out.append(allocator, .{ .original = name_copy, .host = ip_copy, .port = 53, .owned_host = true });
            per_ns_added += 1;
            if (out.items.len >= 4) return out;
            if (per_ns_added >= 2) break;
        }
    }
    return out;
}

fn resolveSingleName(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    system_servers: []const []const u8,
    name: []const u8,
    family: AddressFamily,
    budget: *execute.Budget,
) !std.ArrayList([]u8) {
    var ips: std.ArrayList([]u8) = .empty;
    errdefer {
        for (ips.items) |ip| allocator.free(ip);
        ips.deinit(allocator);
    }

    const qtypes: []const u16 = switch (family) {
        .any => &.{ 1, 28 },
        .ipv4 => &.{1},
        .ipv6 => &.{28},
    };
    for (qtypes) |qtype| {
        for (system_servers) |server_host| {
            if (budget.remaining_requests.* == 0) return ips;
            const ok = resolveRecord(io, allocator, opts, server_host, name, qtype, &ips, budget) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                if (err == error.QueryLimitExceeded or err == error.DeadlineExceeded) return ips;
                continue;
            };
            if (ok) break;
        }
    }
    return ips;
}

fn isLoopbackLiteral(host: []const u8) bool {
    const parsed = dns.ip_literal.parse(host) catch return false;
    return switch (parsed) {
        .ip4 => |ip| ip[0] == 127,
        .ip6 => |ip| std.mem.eql(u8, &ip, &([15]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } ++ [1]u8{1})),
    };
}

/// Returns true when the server answered cleanly (NOERROR or NXDOMAIN) so callers do not fail over.
fn resolveRecord(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    server_host: []const u8,
    name: []const u8,
    qtype: u16,
    ips: *std.ArrayList([]u8),
    budget: *execute.Budget,
) !bool {
    var local = opts.*;
    local.servers = .empty;
    local.rd = true;
    local.cd = false;
    local.ad = false;
    local.name = name;
    local.qtype = qtype;
    local.qclass = 1;
    local.owned_name = false;
    local.edns = false;
    if (local.proxy == null) {
        if (local.bind_addr) |bind_addr| {
            if (isLoopbackLiteral(server_host) and !isLoopbackLiteral(bind_addr)) {
                local.bind_addr = null;
                local.bind_port = 0;
            }
        }
    }

    const host = try allocator.dupe(u8, server_host);
    errdefer allocator.free(host);
    try local.servers.append(allocator, .{ .original = host, .host = host, .port = 53, .owned_host = true });
    defer iterative.freeLocalServers(allocator, &local);

    const packet = try request.build(allocator, &local);
    defer allocator.free(packet);
    var result = try execute.queryServerWithBudget(io, allocator, &local, packet, 0, budget);
    defer result.deinit(allocator);

    const header = try dns.parseHeader(result.response);
    const full_rcode = try dns_text.responseRcode(result.response, header.rcode);
    if (full_rcode != 0 and full_rcode != 3) return false;
    if (header.ancount == 0) return true;

    var pos: usize = 12;
    try dns.skipQuestions(result.response, &pos, header.qdcount);
    for (0..header.ancount) |_| {
        const rr = try dns.parseResourceRecord(result.response, &pos, allocator);
        defer allocator.free(rr.name);
        if (rr.rtype != qtype) continue;
        const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse continue;
        errdefer allocator.free(ip);
        try ips.append(allocator, ip);
    }
    return true;
}

/// Extract NS hostnames from the authority section of a referral response.
pub fn extractNsNames(allocator: std.mem.Allocator, packet: []const u8) !std.ArrayList([]u8) {
    var info = try iterative.parseReferral(allocator, packet, .any, null);
    const ns_names = info.ns_names;
    info.ns_names = .empty;
    info.deinit(allocator);
    return ns_names;
}

/// Build the list of next-hop servers from a referral response by matching authority NS
/// names against in-bailiwick A/AAAA glue records in the additional section.
pub fn referralServers(allocator: std.mem.Allocator, packet: []const u8) !std.ArrayList(Server) {
    var info = try iterative.parseReferral(allocator, packet, .any, null);
    const servers = info.servers;
    info.servers = .empty;
    info.deinit(allocator);
    return servers;
}

const max_cname_redirects: usize = 16;

fn isCnameLoopOrLimit(visited: []const []u8, target: []const u8) bool {
    if (visited.len >= max_cname_redirects) return true;
    const norm = dns_text.trimTrailingDot(target);
    for (visited) |prev| {
        if (std.ascii.eqlIgnoreCase(prev, norm)) return true;
    }
    return false;
}

fn restartTraceForCname(
    allocator: std.mem.Allocator,
    opts: *const Options,
    target: []const u8,
    servers: *std.ArrayList(Server),
    current_zone: *[]u8,
    current_name: *[]u8,
    visited_cnames: *std.ArrayList([]u8),
) !void {
    const next_name = try allocator.dupe(u8, target);
    errdefer allocator.free(next_name);
    const next_zone = try allocator.dupe(u8, ".");
    errdefer allocator.free(next_zone);
    const visited_copy = try allocator.dupe(u8, dns_text.trimTrailingDot(target));
    errdefer allocator.free(visited_copy);
    var next_servers = try iterative.initialServers(allocator, opts);
    errdefer iterative.freeServerList(allocator, &next_servers);
    try visited_cnames.append(allocator, visited_copy);

    iterative.freeServerList(allocator, servers);
    servers.* = next_servers;
    allocator.free(current_zone.*);
    current_zone.* = next_zone;
    allocator.free(current_name.*);
    current_name.* = next_name;
}

pub const freeServerList = iterative.freeServerList;
pub const isSubdomainOf = iterative.isSubdomainOf;
