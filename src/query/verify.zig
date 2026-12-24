// DNSSEC verification executor supporting recursive-assisted and iterative authoritative modes.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const Options = @import("../options.zig").Options;
const request = @import("request.zig");
const execute = @import("execute.zig");
const iterative = @import("iterative.zig");
const resolver_config = @import("resolver_config.zig");
const random = @import("../platform/compat/random.zig");
const types = @import("../dnssec_types.zig");
const canonical = @import("../dnssec/canonical.zig");
const records = @import("../dnssec/records.zig");
const anchors = @import("../dnssec/anchors.zig");
const validator = @import("../dnssec/validator.zig");

pub const max_anchor_file_bytes: usize = 1024 * 1024;
pub const max_total_anchor_bytes: usize = 4 * 1024 * 1024;

pub const ConfigError = error{
    InvalidTrustAnchor,
    TrustAnchorFileReadFailed,
    TrustAnchorFileTooBig,
    TrustAnchorLimitExceeded,
    MissingTrustAnchors,
    InvalidVerifyTime,
};

/// Loads and validates all configured trust anchors (built-in IANA root, inline `--trust-anchor`,
/// and `--trust-anchor-file` files) with strict 1 MiB/file and 4 MiB cumulative size bounds.
pub fn loadAnchorStore(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !anchors.AnchorStore {
    var store: anchors.AnchorStore = .{};
    errdefer store.deinit(allocator);

    if (!opts.verify_no_default_anchors) {
        try store.addBuiltinRootAnchors(allocator);
    }

    var cumulative_bytes: usize = 0;

    for (opts.verify_trust_anchors.items) |raw_record| {
        if (raw_record.len > max_total_anchor_bytes - cumulative_bytes) {
            return error.TrustAnchorLimitExceeded;
        }
        cumulative_bytes += raw_record.len;
        const anchor = anchors.parseTextRecord(allocator, raw_record, .inline_arg) catch return error.InvalidTrustAnchor;
        try store.appendUnique(allocator, anchor);
    }

    for (opts.verify_trust_anchor_files.items) |path| {
        const content = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_anchor_file_bytes + 1)) catch |err| switch (err) {
            error.StreamTooLong => return error.TrustAnchorFileTooBig,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.TrustAnchorFileReadFailed,
        };
        defer allocator.free(content);
        if (content.len > max_anchor_file_bytes) return error.TrustAnchorFileTooBig;
        if (content.len > max_total_anchor_bytes - cumulative_bytes) return error.TrustAnchorLimitExceeded;
        cumulative_bytes += content.len;
        _ = anchors.parseFileBytes(allocator, content, &store) catch return error.InvalidTrustAnchor;
    }

    if (store.items.items.len == 0) return error.MissingTrustAnchors;
    return store;
}

/// Runs end-to-end recursive-assisted local DNSSEC validation and returns a populated `VerifyResult`.
/// Configuration/input errors (invalid anchor files, invalid `--verify-time`) return an error
/// so the CLI layer exits with code 2.
pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !types.VerifyResult {
    const raw_name = opts.name orelse return error.MissingName;
    if (!opts.idn_enabled and idn.hasNonAscii(raw_name)) return error.UnsupportedFeature;
    const ascii_target = try idn.toAscii(allocator, raw_name);
    defer ascii_target.deinit(allocator);

    const target_wire = canonical.WireName.fromText(ascii_target.text) catch return error.InvalidDnsName;

    var store = try loadAnchorStore(io, allocator, opts);
    defer store.deinit(allocator);

    const query_time = std.Io.Clock.Timestamp.now(io, .real).raw.toSeconds();
    const verification_time = if (opts.verify_time) |vt|
        try records.parseVerifyTime(vt, query_time)
    else
        query_time;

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

    // Pre-validate initial request packet size (e.g. --padding vs --bufsize) before probing system resolvers.
    if (opts.padding != null) {
        var check_opts = opts.*;
        check_opts.name = ascii_target.text;
        check_opts.owned_name = false;
        check_opts.edns = true;
        check_opts.dnssec_ok = true;
        check_opts.cd = !opts.verify_iterative;
        check_opts.rd = !opts.verify_iterative;
        check_opts.ad = false;
        check_opts.cookie = session_cookie;
        const probe_pkt = try request.build(allocator, &check_opts);
        allocator.free(probe_pkt);
    }

    // Fill default system resolvers only after all configuration/anchor/time checks pass.
    var local_opts = opts.*;
    var filled_default_servers = false;
    if (!opts.verify_iterative and opts.servers.items.len == 0) {
        local_opts.servers = .empty;
        filled_default_servers = true;
        errdefer iterative.freeLocalServers(allocator, &local_opts);
        try resolver_config.fillDefaultServer(io, allocator, &local_opts);
    }
    defer if (filled_default_servers) iterative.freeLocalServers(allocator, &local_opts);
    const effective_opts: *const Options = if (filled_default_servers) &local_opts else opts;

    var result: types.VerifyResult = .{
        .mode = if (effective_opts.verify_iterative) .iterative else .recursive,
        .query_type = effective_opts.qtype,
        .query_class = effective_opts.qclass,
        .protocol = effective_opts.protocol,
        .http_version = effective_opts.http_version,
        .http_version_known = (effective_opts.protocol != .doh) or effective_opts.http_version_set,
        .query_time = query_time,
        .verification_time = verification_time,
        .verify_time_overridden = effective_opts.verify_time != null,
    };
    errdefer result.deinit(allocator);

    result.query_name = try canonical.formatFqdnAlloc(allocator, target_wire.slice());

    var iter_resolver: ?iterative.IterativeResolver = if (effective_opts.verify_iterative)
        try iterative.IterativeResolver.init(allocator, effective_opts)
    else
        null;
    defer if (iter_resolver) |*ir| ir.deinit();

    if (effective_opts.verify_iterative) {
        const first_root = iter_resolver.?.zones.items[0].servers.items[0];
        result.server_host = try allocator.dupe(u8, first_root.host);
        result.server_port = first_root.port;
    } else if (effective_opts.servers.items.len != 0) {
        result.server_host = try allocator.dupe(u8, effective_opts.servers.items[0].host);
        result.server_port = effective_opts.servers.items[0].port;
    }

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    const max_budget_ms: u64 = @max(@as(u64, 120_000), @as(u64, effective_opts.timeout_ms));
    const total_budget_ms: u64 = @min(max_budget_ms, std.math.mul(u64, effective_opts.timeout_ms, 6) catch max_budget_ms);
    const deadline = started.addDuration(.{ .raw = .fromMilliseconds(@intCast(total_budget_ms)), .clock = .awake });
    var remaining_requests: u32 = effective_opts.max_queries;

    var fetch_ctx = FetchContext{
        .io = io,
        .opts = effective_opts,
        .session_cookie = session_cookie,
        .budget = .{
            .io = io,
            .remaining_requests = &remaining_requests,
            .deadline = deadline,
        },
        .result = &result,
        .iter_resolver = if (iter_resolver != null) &iter_resolver.? else null,
    };

    try validator.validate(
        allocator,
        ascii_target.text,
        opts.qtype,
        .{
            .anchor_store = &store,
            .verification_time = verification_time,
            .fetch_ctx = &fetch_ctx,
            .fetch_fn = FetchContext.fetch,
        },
        &result,
    );

    result.total_queries = fetch_ctx.budget.requests_sent;
    result.elapsed_ms = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
    return result;
}

const FetchContext = struct {
    io: std.Io,
    opts: *const Options,
    session_cookie: ?[]const u8,
    budget: execute.Budget,
    result: *types.VerifyResult,
    iter_resolver: ?*iterative.IterativeResolver = null,
    sticky_server_index: ?usize = null,
    captured_transport: bool = false,

    const IterLogCtx = struct {
        allocator: std.mem.Allocator,
        result: *types.VerifyResult,
        stage: types.QueryStage,
    };

    fn fetch(
        raw_ctx: *anyopaque,
        allocator: std.mem.Allocator,
        qname_fqdn: []const u8,
        qtype: u16,
        purpose: validator.FetchPurpose,
    ) std.mem.Allocator.Error!validator.FetchResult {
        const self: *FetchContext = @ptrCast(@alignCast(raw_ctx));
        if (self.iter_resolver) |iter| {
            return self.fetchIterative(allocator, iter, qname_fqdn, qtype, purpose);
        }

        var sub_opts = self.opts.*;
        sub_opts.name = qname_fqdn;
        sub_opts.owned_name = false;
        sub_opts.qtype = qtype;
        sub_opts.qclass = 1;
        sub_opts.edns = true;
        sub_opts.dnssec_ok = true;
        sub_opts.cd = true;
        sub_opts.rd = true;
        sub_opts.ad = false;
        // ECS isolation: only send ECS on target / CNAME / DNAME queries, never on DS/DNSKEY chain queries.
        sub_opts.ecs = if (purpose == .target) self.opts.ecs else null;
        sub_opts.cookie = self.session_cookie;

        const packet = request.build(allocator, &sub_opts) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (err == error.PaddingTooLarge) {
                    try self.result.setErrorDetail(allocator, "EDNS padding exceeds packet size limit (--bufsize)");
                }
                const srv = if (self.opts.servers.items.len != 0)
                    self.opts.servers.items[self.sticky_server_index orelse 0].host
                else
                    "unknown";
                try self.logFailure(allocator, queryStage(purpose), qname_fqdn, qtype, srv, 0, @errorName(err));
                return .{ .err = .network_error };
            },
        };
        defer allocator.free(packet);

        const q_started = std.Io.Clock.Timestamp.now(self.io, .awake);
        var exec_res = self.executeSticky(allocator, &sub_opts, packet, queryStage(purpose), qname_fqdn, qtype) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return .{ .err = mapExecError(err) };
        };
        errdefer exec_res.deinit(allocator);

        const q_elapsed: u64 = @intCast(@max(0, q_started.durationTo(std.Io.Clock.Timestamp.now(self.io, .awake)).raw.toMilliseconds()));
        if (self.sticky_server_index == null) {
            self.sticky_server_index = exec_res.server_index;
        }

        const srv = self.opts.servers.items[exec_res.server_index];
        if (!self.captured_transport) {
            self.captured_transport = true;
            if (self.result.server_host.len != 0) allocator.free(self.result.server_host);
            self.result.server_host = try allocator.dupe(u8, srv.host);
            self.result.server_port = srv.port;
            self.result.protocol = exec_res.protocol;
            self.result.http_version = exec_res.http_version;
            self.result.http_version_known = true;
            if (exec_res.resolved_ip) |ip| {
                if (self.result.resolved_ip) |old| allocator.free(old);
                self.result.resolved_ip = try allocator.dupe(u8, ip);
            }
            self.result.diagnostics.deinit(allocator);
            self.result.diagnostics = try exec_res.diagnostics.clone(allocator);
        }

        const rcode = extractFullRcode(exec_res.response);
        const ede = try extractEde(allocator, exec_res.response);
        errdefer if (ede) |e| {
            var owned = e;
            owned.deinit(allocator);
        };

        const qname_copy = try allocator.dupe(u8, qname_fqdn);
        errdefer allocator.free(qname_copy);
        const srv_copy = try allocator.dupe(u8, srv.host);
        errdefer allocator.free(srv_copy);

        try self.result.queries.append(allocator, .{
            .stage = queryStage(purpose),
            .qname = qname_copy,
            .qtype = qtype,
            .server = srv_copy,
            .protocol = exec_res.protocol,
            .http_version = exec_res.http_version,
            .rcode = rcode,
            .elapsed_ms = q_elapsed,
            .retries = exec_res.retries,
            .tcp_fallback = (self.opts.protocol == .udp and exec_res.protocol == .tcp),
            .ede = ede,
        });

        // Transfer ownership of response bytes cleanly and release diagnostics/resolved_ip.
        const resp_bytes = exec_res.response;
        if (exec_res.resolved_ip) |ip| allocator.free(ip);
        exec_res.diagnostics.deinit(allocator);
        return .{ .response = resp_bytes };
    }

    fn fetchIterative(
        self: *FetchContext,
        allocator: std.mem.Allocator,
        iter: *iterative.IterativeResolver,
        qname_fqdn: []const u8,
        qtype: u16,
        purpose: validator.FetchPurpose,
    ) std.mem.Allocator.Error!validator.FetchResult {
        var log_ctx = IterLogCtx{
            .allocator = allocator,
            .result = self.result,
            .stage = queryStage(purpose),
        };
        var out = iter.resolve(
            self.io,
            self.opts,
            &self.budget,
            self.session_cookie,
            qname_fqdn,
            qtype,
            purpose == .target,
            &log_ctx,
            logIterativeQuery,
        ) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (err == error.PaddingTooLarge) {
                try self.result.setErrorDetail(allocator, "EDNS padding exceeds packet size limit (--bufsize)");
                const srv = if (self.result.server_host.len != 0) self.result.server_host else "unknown";
                try self.logFailure(allocator, queryStage(purpose), qname_fqdn, qtype, srv, 0, @errorName(err));
            }
            return .{ .err = mapExecError(err) };
        };
        errdefer out.deinit(allocator);

        if (!self.captured_transport or purpose == .target) {
            self.captured_transport = true;
            if (self.result.server_host.len != 0) allocator.free(self.result.server_host);
            self.result.server_host = out.server_host;
            out.server_host = &.{};
            self.result.server_port = out.server_port;
            self.result.protocol = out.protocol;
            if (out.resolved_ip) |ip| {
                if (self.result.resolved_ip) |old| allocator.free(old);
                self.result.resolved_ip = ip;
                out.resolved_ip = null;
            }
            self.result.diagnostics.deinit(allocator);
            self.result.diagnostics = out.diagnostics;
            out.diagnostics = .{};
        }

        const resp_bytes = out.response;
        if (out.server_host.len != 0) allocator.free(out.server_host);
        if (out.resolved_ip) |ip| allocator.free(ip);
        out.diagnostics.deinit(allocator);
        return .{ .response = resp_bytes };
    }

    fn logIterativeQuery(raw_ctx: *anyopaque, event: iterative.QueryEvent) std.mem.Allocator.Error!void {
        const ctx: *IterLogCtx = @ptrCast(@alignCast(raw_ctx));
        const ede = if (event.response) |pkt| try extractEde(ctx.allocator, pkt) else null;
        errdefer if (ede) |e| {
            var owned = e;
            owned.deinit(ctx.allocator);
        };
        const qname_copy = try ctx.allocator.dupe(u8, event.qname);
        errdefer ctx.allocator.free(qname_copy);
        const srv_copy = try ctx.allocator.dupe(u8, event.server_host);
        errdefer ctx.allocator.free(srv_copy);
        const referral_copy: ?[]u8 = if (event.referral_zone) |z|
            try formatFqdnZone(ctx.allocator, z)
        else
            null;
        errdefer if (referral_copy) |z| ctx.allocator.free(z);

        try ctx.result.queries.append(ctx.allocator, .{
            .stage = ctx.stage,
            .qname = qname_copy,
            .qtype = event.qtype,
            .server = srv_copy,
            .protocol = event.protocol,
            .rcode = event.rcode,
            .elapsed_ms = event.elapsed_ms,
            .retries = event.retries,
            .tcp_fallback = event.tcp_fallback,
            .referral_zone = referral_copy,
            .error_name = event.error_name,
            .ede = ede,
        });
    }

    fn executeSticky(
        self: *FetchContext,
        allocator: std.mem.Allocator,
        sub_opts: *const Options,
        packet: []const u8,
        stage: types.QueryStage,
        qname: []const u8,
        qtype: u16,
    ) !execute.Result {
        if (sub_opts.servers.items.len == 0) return error.MissingServer;

        const start_idx = self.sticky_server_index orelse 0;
        const first_started = std.Io.Clock.Timestamp.now(self.io, .awake);
        const first_err = blk: {
            return execute.queryServerWithBudget(self.io, allocator, sub_opts, packet, start_idx, &self.budget) catch |err| {
                const elapsed: u64 = @intCast(@max(0, first_started.durationTo(std.Io.Clock.Timestamp.now(self.io, .awake)).raw.toMilliseconds()));
                if (err != error.OutOfMemory) {
                    try self.logFailure(allocator, stage, qname, qtype, sub_opts.servers.items[start_idx].host, elapsed, @errorName(err));
                }
                if (isNonFallbackError(err)) return err;
                break :blk err;
            };
        };

        var last_err: anyerror = first_err;
        if (sub_opts.servers.items.len > 1) {
            for (sub_opts.servers.items, 0..) |srv, other| {
                if (other == start_idx) continue;
                const attempt_started = std.Io.Clock.Timestamp.now(self.io, .awake);
                if (execute.queryServerWithBudget(self.io, allocator, sub_opts, packet, other, &self.budget)) |res| {
                    self.sticky_server_index = other;
                    return res;
                } else |other_err| {
                    const elapsed: u64 = @intCast(@max(0, attempt_started.durationTo(std.Io.Clock.Timestamp.now(self.io, .awake)).raw.toMilliseconds()));
                    if (other_err != error.OutOfMemory) {
                        try self.logFailure(allocator, stage, qname, qtype, srv.host, elapsed, @errorName(other_err));
                    }
                    if (isNonFallbackError(other_err)) return other_err;
                    last_err = other_err;
                }
            }
        }
        return last_err;
    }

    fn isNonFallbackError(err: anyerror) bool {
        return switch (err) {
            error.QueryLimitExceeded,
            error.DeadlineExceeded,
            error.OutOfMemory,
            error.Canceled,
            => true,
            else => false,
        };
    }

    fn logFailure(
        self: *FetchContext,
        allocator: std.mem.Allocator,
        stage: types.QueryStage,
        qname: []const u8,
        qtype: u16,
        server: []const u8,
        elapsed_ms: u64,
        err_name: []const u8,
    ) !void {
        const qname_copy = try allocator.dupe(u8, qname);
        errdefer allocator.free(qname_copy);
        const srv_copy = try allocator.dupe(u8, server);
        errdefer allocator.free(srv_copy);
        try self.result.queries.append(allocator, .{
            .stage = stage,
            .qname = qname_copy,
            .qtype = qtype,
            .server = srv_copy,
            .protocol = self.opts.protocol,
            .http_version = self.opts.http_version,
            .elapsed_ms = elapsed_ms,
            .error_name = err_name,
        });
    }
};

fn queryStage(purpose: validator.FetchPurpose) types.QueryStage {
    return switch (purpose) {
        .target => .target,
        .chain => .chain,
    };
}

fn formatFqdnZone(allocator: std.mem.Allocator, zone: []const u8) std.mem.Allocator.Error![]u8 {
    if (zone.len == 0) return allocator.dupe(u8, ".");
    if (zone[zone.len - 1] == '.') return allocator.dupe(u8, zone);
    const out = try allocator.alloc(u8, zone.len + 1);
    @memcpy(out[0..zone.len], zone);
    out[zone.len] = '.';
    return out;
}

fn extractFullRcode(packet: []const u8) ?u16 {
    const hdr = dns.parseHeader(packet) catch return null;
    const ext = (dns.edns.extendedRcodeFromPacket(packet) catch null) orelse 0;
    return (@as(u16, ext) << 4) | hdr.rcode;
}

fn extractEde(allocator: std.mem.Allocator, packet: []const u8) !?types.EdeInfo {
    const opt_data = (dns.edns.findOptionData(packet, .EXTENDED_DNS_ERROR) catch null) orelse return null;
    if (opt_data.len < 2) return null;
    const code = std.mem.readInt(u16, opt_data[0..2], .big);
    const text: ?[]u8 = if (opt_data.len > 2)
        try allocator.dupe(u8, opt_data[2..])
    else
        null;
    return .{ .code = code, .text = text };
}

fn mapExecError(err: anyerror) validator.FetchError {
    return switch (err) {
        error.Timeout => .timeout,
        error.QueryLimitExceeded => .query_limit_exceeded,
        error.DeadlineExceeded => .deadline_exceeded,
        error.InvalidDnsResponse, error.TruncatedDnsPacket, error.PacketTooShort => .upstream_error,
        else => .network_error,
    };
}
