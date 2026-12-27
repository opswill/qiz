// Single-query protocol dispatch, fallback, and response validation.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const EffectiveServerOptions = @import("../options.zig").EffectiveServerOptions;
const Protocol = @import("../options.zig").Protocol;
const HttpVersion = @import("../options.zig").HttpVersion;
const udp_compat = @import("../transport/udp.zig");
const tcp_compat = @import("../transport/tcp.zig");
const doh_compat = @import("../protocol/doh/h1.zig");
const doh2_compat = @import("../protocol/doh/h2.zig");
const doh_negotiate = @import("../protocol/doh/negotiate.zig");
const quic_client = @import("../protocol/quic/client.zig");
const dot_compat = @import("../protocol/dot.zig");
const idn = @import("../dns/idn.zig");
const Server = @import("../options.zig").Server;
const diag_types = @import("../query_diagnostics.zig");

pub const Result = struct {
    response: []u8,
    protocol: Protocol,
    server_index: usize,
    retries: u16 = 0,
    http_version: HttpVersion = .http1,
    resolved_ip: ?[]u8 = null,
    diagnostics: diag_types.QueryDiagnostics = .{},

    pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
        allocator.free(self.response);
        if (self.resolved_ip) |ip| allocator.free(ip);
        self.diagnostics.deinit(allocator);
        self.* = undefined;
    }
};

pub const FailureInfo = struct {
    server_index: usize = 0,
    attempts: u32 = 0,
    retries: u16 = 0,

    fn recordAttempt(self: *FailureInfo, server_index: usize) void {
        self.server_index = server_index;
        self.attempts += 1;
        if (self.attempts > 1) self.retries = @intCast(@min(self.attempts - 1, std.math.maxInt(u16)));
    }
};

pub const Budget = struct {
    io: std.Io,
    remaining_requests: *u32,
    deadline: std.Io.Clock.Timestamp,
    requests_sent: u32 = 0,
    stopped: ?error{ QueryLimitExceeded, DeadlineExceeded } = null,

    /// Pre-deducts one DNS request against `remaining_requests` and clamps `max_timeout_ms`
    /// against the remaining monotonic deadline before any network I/O is attempted.
    pub fn acquire(self: *Budget, max_timeout_ms: u32) error{ QueryLimitExceeded, DeadlineExceeded }!u32 {
        const now = std.Io.Clock.Timestamp.now(self.io, .awake);
        const rem_ms = now.durationTo(self.deadline).raw.toMilliseconds();
        if (rem_ms <= 0) {
            self.stopped = error.DeadlineExceeded;
            return error.DeadlineExceeded;
        }
        // Concurrent check workers share the remaining count, but keep local deadlines and totals.
        var left = @atomicLoad(u32, self.remaining_requests, .monotonic);
        while (left != 0) {
            left = @cmpxchgWeak(u32, self.remaining_requests, left, left - 1, .monotonic, .monotonic) orelse break;
        } else {
            self.stopped = error.QueryLimitExceeded;
            return error.QueryLimitExceeded;
        }
        self.requests_sent += 1;
        const clamped: i64 = @min(@as(i64, max_timeout_ms), rem_ms);
        return @intCast(@max(@as(i64, 1), clamped));
    }
};

pub fn query(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) !Result {
    return queryInternal(io, allocator, opts, packet, null, null);
}

pub fn queryWithFailure(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, failure: *FailureInfo) !Result {
    return queryInternal(io, allocator, opts, packet, null, failure);
}

pub fn queryWithBudget(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, budget: *Budget) !Result {
    return queryInternal(io, allocator, opts, packet, budget, null);
}

fn queryInternal(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    if (opts.servers.items.len == 0) return error.MissingServer;
    var last_err: anyerror = error.NetworkFailed;
    for (opts.servers.items, 0..) |_, i| {
        return queryServerInternal(io, allocator, opts, packet, i, budget, failure) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
    }
    return last_err;
}

pub fn queryServer(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize) !Result {
    return queryServerInternal(io, allocator, opts, packet, server_index, null, null);
}

pub fn queryServerWithFailure(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, failure: *FailureInfo) !Result {
    return queryServerInternal(io, allocator, opts, packet, server_index, null, failure);
}

pub fn queryServerWithBudget(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: *Budget) !Result {
    return queryServerInternal(io, allocator, opts, packet, server_index, budget, null);
}

fn queryServerInternal(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    _ = io;
    var eff_storage: ?EffectiveServerOptions = null;
    defer if (eff_storage) |*eff| eff.deinit(allocator);
    const active_opts: *const Options = if (server_index < opts.servers.items.len and opts.servers.items[server_index].hasOverrides()) blk: {
        eff_storage = try EffectiveServerOptions.init(allocator, opts, opts.servers.items[server_index]);
        break :blk &eff_storage.?.opts;
    } else opts;
    return switch (active_opts.protocol) {
        .udp => udp(allocator, active_opts, packet, server_index, budget, failure),
        .tcp => tcpResult(allocator, active_opts, packet, server_index, budget, failure),
        .dot => dotResult(allocator, active_opts, packet, server_index, budget, failure),
        .doh => dohResult(allocator, active_opts, packet, server_index, budget, failure),
        .doq => doqResult(allocator, active_opts, packet, server_index, budget, failure),
    };
}

fn serverAsciiHost(allocator: std.mem.Allocator, opts: *const Options, raw_host: []const u8) !idn.Name {
    if (!opts.idn_enabled and idn.hasNonAscii(raw_host)) return error.UnsupportedFeature;
    return idn.toAscii(allocator, raw_host);
}

fn acquireTimeout(opts: *const Options, budget: ?*Budget) !u32 {
    if (budget) |b| return b.acquire(opts.timeout_ms);
    return opts.timeout_ms;
}

fn udp(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    const server = opts.servers.items[server_index];
    const host = try serverAsciiHost(allocator, opts, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.Timeout;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        const timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        const qr = udp_compat.queryWithPeer(allocator, host.text, server.port, packet, timeout_ms, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, udpResponseLimit(opts)) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        validateResponseMatchesQuery(allocator, packet, qr.response) catch |err| {
            allocator.free(qr.response);
            if (qr.peer_ip) |ip| allocator.free(ip);
            return err;
        };
        if (opts.tcp_fallback and qr.response.len >= 4 and (qr.response[2] & 0x02) != 0) {
            allocator.free(qr.response);
            if (qr.peer_ip) |ip| allocator.free(ip);
            var result = try tcpResult(allocator, opts, packet, server_index, budget, failure);
            result.retries += attempt;
            return result;
        }
        return .{ .response = qr.response, .protocol = .udp, .server_index = server_index, .retries = attempt, .resolved_ip = qr.peer_ip };
    }
    return last_err;
}

fn tcpResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    const server = opts.servers.items[server_index];
    const host = try serverAsciiHost(allocator, opts, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        const timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        const qr = tcp_compat.queryWithPeer(allocator, host.text, server.port, packet, timeout_ms, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        var result = resultFromResponse(allocator, packet, qr.response, .tcp, server_index, attempt) catch |err| {
            if (qr.peer_ip) |ip| allocator.free(ip);
            return err;
        };
        result.resolved_ip = qr.peer_ip;
        result.diagnostics.timing = qr.timing;
        return result;
    }
    return last_err;
}

fn dohResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    const server = opts.servers.items[server_index];
    const host = try serverAsciiHost(allocator, opts, server.host);
    defer host.deinit(allocator);
    var ascii_server = server;
    ascii_server.host = host.text;

    if (opts.http_version == .http1 and !opts.http_version_set) {
        return dohNegotiate(allocator, opts, ascii_server, packet, server_index, budget, failure);
    }

    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        const resp, const peer_ip, var diagnostics = switch (opts.http_version) {
            .http3 => blk: {
                const q = quic_client.queryDoh3WithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                    if (!isRetryable(err)) return err;
                    last_err = err;
                    continue;
                };
                break :blk .{ q.response, q.peer_ip, q.diagnostics };
            },
            .http2 => blk: {
                const q = doh2_compat.queryWithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                    if (!isRetryable(err)) return err;
                    last_err = err;
                    continue;
                };
                break :blk .{ q.response, q.peer_ip, q.diagnostics };
            },
            .http1 => blk: {
                const q = doh_compat.queryWithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                    if (!isRetryable(err)) return err;
                    last_err = err;
                    continue;
                };
                break :blk .{ q.response, q.peer_ip, q.diagnostics };
            },
        };
        var result = resultFromResponse(allocator, packet, resp, .doh, server_index, attempt) catch |err| {
            if (peer_ip) |ip| allocator.free(ip);
            diagnostics.deinit(allocator);
            return err;
        };
        result.http_version = opts.http_version;
        result.resolved_ip = peer_ip;
        result.diagnostics = diagnostics;
        return result;
    }
    return last_err;
}

fn dohNegotiate(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        var negotiated = doh_negotiate.queryWithPeer(allocator, &attempt_opts, server, packet) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        var result = resultFromResponse(allocator, packet, negotiated.response, .doh, server_index, attempt) catch |err| {
            if (negotiated.peer_ip) |ip| allocator.free(ip);
            negotiated.diagnostics.deinit(allocator);
            return err;
        };
        result.http_version = negotiated.http_version;
        result.resolved_ip = negotiated.peer_ip;
        result.diagnostics = negotiated.diagnostics;
        return result;
    }
    return last_err;
}

fn dotResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    const server = opts.servers.items[server_index];
    const host = try serverAsciiHost(allocator, opts, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        var qr = dot_compat.queryWithPeer(allocator, &attempt_opts, host.text, server.port, packet) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        var result = resultFromResponse(allocator, packet, qr.response, .dot, server_index, attempt) catch |err| {
            if (qr.peer_ip) |ip| allocator.free(ip);
            qr.diagnostics.deinit(allocator);
            return err;
        };
        result.resolved_ip = qr.peer_ip;
        result.diagnostics = qr.diagnostics;
        return result;
    }
    return last_err;
}

fn doqResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget, failure: ?*FailureInfo) !Result {
    const server = opts.servers.items[server_index];
    const host = try serverAsciiHost(allocator, opts, server.host);
    defer host.deinit(allocator);
    var ascii_server = server;
    ascii_server.host = host.text;

    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
        if (failure) |f| f.recordAttempt(server_index);
        var qr = quic_client.queryDoqWithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        var result = resultFromResponse(allocator, packet, qr.response, .doq, server_index, attempt) catch |err| {
            if (qr.peer_ip) |ip| allocator.free(ip);
            qr.diagnostics.deinit(allocator);
            return err;
        };
        result.resolved_ip = qr.peer_ip;
        result.diagnostics = qr.diagnostics;
        return result;
    }
    return last_err;
}

fn isRetryable(err: anyerror) bool {
    return switch (err) {
        error.Canceled,
        error.OutOfMemory,
        error.QueryLimitExceeded,
        error.DeadlineExceeded,
        error.InvalidIdnName,
        error.InvalidDnsName,
        error.InvalidAddress,
        error.HostNameTooLong,
        error.MessageTooLarge,
        error.PayloadTooLarge,
        error.CertificateBundleLoadFailure,
        error.InvalidBindAddress,
        error.InvalidProxy,
        error.Socks5AuthFailed,
        error.UnsupportedFeature,
        => false,
        else => true,
    };
}

fn resultFromResponse(allocator: std.mem.Allocator, packet: []const u8, response: []u8, protocol: Protocol, server_index: usize, retries: u16) !Result {
    errdefer allocator.free(response);
    try validateResponseMatchesQuery(allocator, packet, response);
    return .{ .response = response, .protocol = protocol, .server_index = server_index, .retries = retries };
}

pub fn validateResponseMatchesQuery(allocator: std.mem.Allocator, packet: []const u8, response: []const u8) !void {
    _ = allocator;
    const validated = try validateAndParseSkippingCookies(packet, response);
    try validateCookieWithOptRdata(packet, validated.opt_rdata);
}

pub fn validateAndParseSkippingCookies(packet: []const u8, response: []const u8) !dns.response_validation.ValidatedResponse {
    if (response.len > std.math.maxInt(u16)) return error.PayloadTooLarge;
    try validateTransactionId(packet, response);
    return dns.response_validation.validateAndParse(response, packet) catch error.InvalidDnsResponse;
}

pub fn validateTransactionId(packet: []const u8, response: []const u8) !void {
    if (packet.len < 2 or response.len < 2) return error.TruncatedDnsPacket;
    if (!std.mem.eql(u8, packet[0..2], response[0..2])) return error.TransactionIdMismatch;
}

pub fn validateCookieResponse(packet: []const u8, response: []const u8) !void {
    const query_cookie = (dns.edns.findOptionData(packet, .COOKIE) catch return error.InvalidDnsResponse) orelse return;
    if (query_cookie.len < 8) return;

    const response_cookie = (dns.edns.findOptionData(response, .COOKIE) catch return error.InvalidDnsResponse) orelse return;
    if (response_cookie.len < 8 or response_cookie.len > 40) return error.CookieMismatch;
    if (!std.mem.eql(u8, query_cookie[0..8], response_cookie[0..8])) return error.CookieMismatch;
}

pub fn validateCookieWithOptRdata(packet: []const u8, response_opt_rdata: ?[]const u8) !void {
    const opt_rdata = response_opt_rdata orelse return;
    const query_cookie = (dns.edns.findOptionData(packet, .COOKIE) catch return error.InvalidDnsResponse) orelse return;
    if (query_cookie.len < 8) return;

    const response_cookie = (dns.edns.findOptionDataInRdata(opt_rdata, .COOKIE) catch return error.InvalidDnsResponse) orelse return;
    if (response_cookie.len < 8 or response_cookie.len > 40) return error.CookieMismatch;
    if (!std.mem.eql(u8, query_cookie[0..8], response_cookie[0..8])) return error.CookieMismatch;
}

fn udpResponseLimit(opts: *const Options) usize {
    return @max(@as(usize, 512), opts.udp_size);
}
