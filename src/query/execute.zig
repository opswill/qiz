// Single-query protocol dispatch, fallback, and response validation.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const HttpVersion = @import("../options.zig").HttpVersion;
const udp_compat = @import("../transport/udp.zig");
const tcp_compat = @import("../transport/tcp.zig");
const net = @import("../platform/compat/net.zig");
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

pub const Budget = struct {
    io: std.Io,
    remaining_requests: *u32,
    deadline: std.Io.Clock.Timestamp,
    requests_sent: u32 = 0,

    /// Pre-deducts one DNS request against `remaining_requests` and clamps `max_timeout_ms`
    /// against the remaining monotonic deadline before any network I/O is attempted.
    pub fn acquire(self: *Budget, max_timeout_ms: u32) error{ QueryLimitExceeded, DeadlineExceeded }!u32 {
        const now = std.Io.Clock.Timestamp.now(self.io, .awake);
        const rem_ms = now.durationTo(self.deadline).raw.toMilliseconds();
        if (rem_ms <= 0) return error.DeadlineExceeded;
        if (self.remaining_requests.* == 0) return error.QueryLimitExceeded;
        self.remaining_requests.* -= 1;
        self.requests_sent += 1;
        const clamped: i64 = @min(@as(i64, max_timeout_ms), rem_ms);
        return @intCast(@max(@as(i64, 1), clamped));
    }
};

pub fn query(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) !Result {
    return queryInternal(io, allocator, opts, packet, null);
}

pub fn queryWithBudget(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, budget: *Budget) !Result {
    return queryInternal(io, allocator, opts, packet, budget);
}

fn queryInternal(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, budget: ?*Budget) !Result {
    if (opts.servers.items.len == 0) return error.MissingServer;
    if (opts.server_strategy == .race and budget == null) return queryRace(io, allocator, opts, packet);
    var last_err: anyerror = error.NetworkFailed;
    for (opts.servers.items, 0..) |_, i| {
        return queryServerInternal(io, allocator, opts, packet, i, budget) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
    }
    return last_err;
}

fn queryRace(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) !Result {
    if (opts.servers.items.len == 0) return error.MissingServer;
    if (opts.servers.items.len == 1) return queryServer(io, allocator, opts, packet, 0);
    if (opts.protocol == .udp and opts.proxy == null) return queryRaceUdp(io, allocator, opts, packet);
    return queryRaceConcurrent(io, allocator, opts, packet);
}

fn queryRaceUdp(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) !Result {
    const servers = try asciiServers(allocator, opts.servers.items);
    defer freeAsciiServers(allocator, servers);

    var last_err: anyerror = error.Timeout;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        const race = udp_compat.queryRace(io, allocator, servers, packet, opts.timeout_ms, opts.address_family, opts.bind_addr, opts.bind_port, udpResponseLimit(opts), validateResponseMatchesQuery) catch |err| {
            if (!isRetryable(err)) return err;
            last_err = err;
            continue;
        };
        if (opts.tcp_fallback and race.response.len >= 4 and (race.response[2] & 0x02) != 0) {
            allocator.free(race.response);
            if (race.peer_ip) |ip| allocator.free(ip);
            var result = try tcpResult(allocator, opts, packet, race.server_index, null);
            result.retries += attempt;
            return result;
        }
        return .{ .response = race.response, .protocol = .udp, .server_index = race.server_index, .retries = attempt, .resolved_ip = race.peer_ip };
    }
    return last_err;
}

const RaceShared = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    condition: std.Io.Condition = .init,
    pending: usize,
    winner: ?usize = null,
    last_err: anyerror = error.NetworkFailed,
};

const RaceWorker = struct {
    shared: *RaceShared,
    opts: *const Options,
    packet: []const u8,
    server_index: usize,
    cancellation: net.Cancellation = .init,
    result: ?Result = null,
};

fn queryRaceConcurrent(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) !Result {
    const worker_allocator = std.heap.smp_allocator;
    const workers = try allocator.alloc(RaceWorker, opts.servers.items.len);
    defer allocator.free(workers);
    const threads = try allocator.alloc(std.Thread, workers.len);
    defer allocator.free(threads);

    var shared: RaceShared = .{ .io = io, .pending = workers.len };
    for (workers, 0..) |*worker, i| worker.* = .{
        .shared = &shared,
        .opts = opts,
        .packet = packet,
        .server_index = i,
    };

    var spawned: usize = 0;
    errdefer {
        for (workers[0..spawned]) |*worker| worker.cancellation.request();
        for (threads[0..spawned]) |thread| thread.join();
        for (workers[0..spawned]) |*worker| if (worker.result) |*result| result.deinit(worker_allocator);
    }
    for (workers, 0..) |*worker, i| {
        threads[i] = try std.Thread.spawn(.{}, runRaceWorker, .{worker});
        spawned += 1;
    }

    shared.mutex.lockUncancelable(io);
    while (shared.winner == null and shared.pending != 0) shared.condition.waitUncancelable(io, &shared.mutex);
    const winner = shared.winner;
    const last_err = shared.last_err;
    shared.mutex.unlock(io);

    if (winner) |winner_index| {
        for (workers, 0..) |*worker, i| if (i != winner_index) worker.cancellation.request();
    }
    for (threads) |thread| thread.join();
    spawned = 0;
    defer for (workers) |*worker| if (worker.result) |*result| result.deinit(worker_allocator);

    const winner_index = winner orelse return last_err;
    const worker_result = workers[winner_index].result.?;
    const response = try allocator.dupe(u8, worker_result.response);
    errdefer allocator.free(response);
    const resolved_ip = if (worker_result.resolved_ip) |ip| try allocator.dupe(u8, ip) else null;
    errdefer if (resolved_ip) |ip| allocator.free(ip);
    const diagnostics = try worker_result.diagnostics.clone(allocator);
    return .{
        .response = response,
        .protocol = worker_result.protocol,
        .server_index = worker_result.server_index,
        .retries = worker_result.retries,
        .http_version = worker_result.http_version,
        .resolved_ip = resolved_ip,
        .diagnostics = diagnostics,
    };
}

fn runRaceWorker(worker: *RaceWorker) void {
    const old_cancellation = net.swapCancellation(&worker.cancellation);
    defer _ = net.swapCancellation(old_cancellation);

    const result = queryServer(worker.shared.io, std.heap.smp_allocator, worker.opts, worker.packet, worker.server_index);
    worker.shared.mutex.lockUncancelable(worker.shared.io);
    defer worker.shared.mutex.unlock(worker.shared.io);
    if (result) |value| {
        worker.result = value;
        if (worker.shared.winner == null) worker.shared.winner = worker.server_index;
    } else |err| {
        worker.shared.last_err = err;
    }
    worker.shared.pending -= 1;
    worker.shared.condition.signal(worker.shared.io);
}

pub fn queryServer(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize) !Result {
    return queryServerInternal(io, allocator, opts, packet, server_index, null);
}

pub fn queryServerWithBudget(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: *Budget) !Result {
    return queryServerInternal(io, allocator, opts, packet, server_index, budget);
}

fn queryServerInternal(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    _ = io;
    return switch (opts.protocol) {
        .udp => udp(allocator, opts, packet, server_index, budget),
        .tcp => tcpResult(allocator, opts, packet, server_index, budget),
        .dot => dotResult(allocator, opts, packet, server_index, budget),
        .doh => dohResult(allocator, opts, packet, server_index, budget),
        .doq => doqResult(allocator, opts, packet, server_index, budget),
    };
}

fn acquireTimeout(opts: *const Options, budget: ?*Budget) !u32 {
    if (budget) |b| return b.acquire(opts.timeout_ms);
    return opts.timeout_ms;
}

fn udp(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    const server = opts.servers.items[server_index];
    const host = try idn.toAscii(allocator, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.Timeout;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        const timeout_ms = try acquireTimeout(opts, budget);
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
            var result = try tcpResult(allocator, opts, packet, server_index, budget);
            result.retries += attempt;
            return result;
        }
        return .{ .response = qr.response, .protocol = .udp, .server_index = server_index, .retries = attempt, .resolved_ip = qr.peer_ip };
    }
    return last_err;
}

fn tcpResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    const server = opts.servers.items[server_index];
    const host = try idn.toAscii(allocator, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        const timeout_ms = try acquireTimeout(opts, budget);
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

fn dohResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    const server = opts.servers.items[server_index];
    const host = try idn.toAscii(allocator, server.host);
    defer host.deinit(allocator);
    var ascii_server = server;
    ascii_server.host = host.text;

    if (opts.http_version == .http1 and !opts.http_version_set) {
        return dohNegotiate(allocator, opts, ascii_server, packet, server_index, budget);
    }

    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
        if (opts.http_version == .http3) {
            var qr = quic_client.queryDoh3WithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                if (!isRetryable(err)) return err;
                last_err = err;
                continue;
            };
            var result = resultFromResponse(allocator, packet, qr.response, .doh, server_index, attempt) catch |err| {
                if (qr.peer_ip) |ip| allocator.free(ip);
                qr.diagnostics.deinit(allocator);
                return err;
            };
            result.http_version = opts.http_version;
            result.resolved_ip = qr.peer_ip;
            result.diagnostics = qr.diagnostics;
            return result;
        }
        var qr, const peer_ip, var diagnostics = if (opts.http_version == .http2) blk: {
            const q = doh2_compat.queryWithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                if (!isRetryable(err)) return err;
                last_err = err;
                continue;
            };
            break :blk .{ q.response, q.peer_ip, q.diagnostics };
        } else blk: {
            const q = doh_compat.queryWithPeer(allocator, &attempt_opts, ascii_server, packet) catch |err| {
                if (!isRetryable(err)) return err;
                last_err = err;
                continue;
            };
            break :blk .{ q.response, q.peer_ip, q.diagnostics };
        };
        _ = &qr;
        var result = resultFromResponse(allocator, packet, qr, .doh, server_index, attempt) catch |err| {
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

fn dohNegotiate(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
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

fn dotResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    const server = opts.servers.items[server_index];
    const host = try idn.toAscii(allocator, server.host);
    defer host.deinit(allocator);
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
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

fn doqResult(allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, server_index: usize, budget: ?*Budget) !Result {
    const server = opts.servers.items[server_index];
    const host = try idn.toAscii(allocator, server.host);
    defer host.deinit(allocator);
    var ascii_server = server;
    ascii_server.host = host.text;

    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= opts.retries) : (attempt += 1) {
        var attempt_opts = opts.*;
        attempt_opts.timeout_ms = try acquireTimeout(opts, budget);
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
        => false,
        else => true,
    };
}

fn asciiServers(allocator: std.mem.Allocator, servers: []const Server) ![]Server {
    const out = try allocator.alloc(Server, servers.len);
    errdefer allocator.free(out);
    var initialized: usize = 0;
    errdefer for (out[0..initialized]) |server| {
        if (server.owned_host) allocator.free(server.host);
    };

    for (servers, 0..) |server, i| {
        const host = try idn.toAscii(allocator, server.host);
        out[i] = server;
        out[i].host = host.text;
        out[i].owned_host = host.owned;
        initialized += 1;
    }
    return out;
}

fn freeAsciiServers(allocator: std.mem.Allocator, servers: []Server) void {
    for (servers) |server| {
        if (server.owned_host) allocator.free(server.host);
    }
    allocator.free(servers);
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
