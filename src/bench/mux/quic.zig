// Multiplexed HTTP/2, DoH3, and DoQ benchmark worker pool.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const bench_result_recorder = @import("../result_recorder.zig");
const bench_schedule = @import("../schedule.zig");
const bench_progress = @import("../progress.zig");
const bench_job = @import("../job.zig");
const bench_stats = @import("../stats.zig");
const pool_policy = @import("../pool_policy.zig");
const bench_transport = @import("../transport_pool.zig");
const workload = @import("../workload.zig");
const start_gate = @import("../start_gate.zig");
const compat_signal = @import("../../platform/compat/signal.zig");
const compat_atomic = @import("../../platform/compat/atomic.zig");

const QueryLine = workload.QueryLine;
const BenchJob = bench_job.Job;
const BenchResult = bench_job.Result;
const BenchStats = bench_stats.Stats;
const BenchTransport = bench_transport.Transport;

const WorkerContext = struct {
    io: std.Io,
    transport: *BenchTransport,
    opts: *const Options,
    template_opts: Options,
    template_packet: []const u8,
    next_token: *compat_atomic.U64,
    start_gate: *start_gate.StartGate,
    total_tokens: ?u64,
    duration_ns: ?u64,
    chunk_size: usize,
    window_size: ?usize,
    worker_index: usize,
    stats: ?*BenchStats,
    server_stats: []BenchStats,
    jsonl: ?*std.Io.Writer,
    jsonl_mutex: ?*std.Io.Mutex,
    progress: ?*bench_progress.Progress,
    started: std.Io.Clock.Timestamp = undefined,
    err: ?anyerror = null,
};

pub fn eligible(opts: *const Options, transport: *const BenchTransport) bool {
    if (transport.slots.len == 0 or transport.connection_count <= 1) return false;
    const active_server_count = bench_schedule.activeServerCount(opts);
    if (pool_policy.quicMultiplexingEligible(opts, active_server_count)) return true;
    return active_server_count == 1 and pool_policy.h2MultiplexingEligible(opts);
}

pub fn run(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    stats: ?*BenchStats,
    server_stats: []BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
) !std.Io.Clock.Timestamp {
    const worker_count = @min(transport.connection_count, @as(usize, @intCast(opts.bench_concurrency)));
    const batch_size: usize = @intCast(@max(1, (@as(u64, opts.bench_concurrency) + worker_count - 1) / worker_count));
    const chunk_size = @min(batch_size * 4, @as(usize, 4096));
    const window_size: ?usize = if (chunk_size > batch_size) batch_size else null;
    const duration_ms = bench_schedule.durationMs(opts, stats == null);
    const total_tokens: ?u64 = if (duration_ms == null) bench_schedule.queryCount(opts, stats == null) else null;

    // Eligibility guarantees a single static template packet (DoH2/DoH3/DoQ fixed ID=0).
    var tmp_prng = std.Random.DefaultPrng.init(0);
    var tmp_rng = tmp_prng.random();
    var txid: u16 = 0;
    var template_job = try bench_job.build(io, allocator, transport, opts, queries, &tmp_rng, &txid, 0, 0, 0);
    defer template_job.deinit(allocator);

    const worker_stats = try allocator.alloc(BenchStats, if (stats != null) worker_count else 0);
    defer allocator.free(worker_stats);
    for (worker_stats) |*s| s.* = .{};

    const worker_server_stats = try allocator.alloc(BenchStats, if (server_stats.len != 0) worker_count else 0);
    defer allocator.free(worker_server_stats);
    for (worker_server_stats) |*s| s.* = .{};

    var next_token = compat_atomic.U64.init(0);
    var gate: start_gate.StartGate = .{};
    const contexts = try allocator.alloc(WorkerContext, worker_count);
    defer allocator.free(contexts);
    const threads = try allocator.alloc(std.Thread, worker_count);
    defer allocator.free(threads);

    var spawned: usize = 0;
    var empty_server_stats: [0]BenchStats = .{};
    var jsonl_mutex: std.Io.Mutex = .init;
    errdefer for (threads[0..spawned]) |thread| thread.join();
    errdefer gate.abort(io);
    for (0..worker_count) |worker_index| {
        contexts[worker_index] = .{
            .io = io,
            .transport = transport,
            .opts = opts,
            .template_opts = template_job.local,
            .template_packet = template_job.packet,
            .next_token = &next_token,
            .start_gate = &gate,
            .total_tokens = total_tokens,
            .duration_ns = if (duration_ms) |ms| ms * std.time.ns_per_ms else null,
            .chunk_size = chunk_size,
            .window_size = window_size,
            .worker_index = worker_index,
            .stats = if (stats != null) &worker_stats[worker_index] else null,
            .server_stats = if (server_stats.len == 0) empty_server_stats[0..] else worker_server_stats[worker_index .. worker_index + 1],
            .jsonl = jsonl,
            .jsonl_mutex = if (jsonl == null) null else &jsonl_mutex,
            .progress = progress,
        };
        threads[worker_index] = try std.Thread.spawn(.{}, worker, .{&contexts[worker_index]});
        spawned += 1;
    }
    const started = gate.startWhenReady(io, worker_count) catch |err| {
        for (threads[0..spawned]) |thread| thread.join();
        spawned = 0;
        for (contexts) |ctx| if (ctx.err) |ctx_err| return ctx_err;
        return err;
    };
    for (threads) |thread| thread.join();
    spawned = 0;
    for (contexts) |ctx| if (ctx.err) |err| return err;

    if (stats) |s| {
        for (worker_stats) |*worker_stat| bench_stats.merge(s, worker_stat);
        for (worker_server_stats) |*worker_server_stat| bench_stats.merge(&server_stats[0], worker_server_stat);
    }
    return started;
}

fn worker(ctx: *WorkerContext) void {
    const allocator = std.heap.smp_allocator;
    const packets = allocator.alloc([]const u8, ctx.chunk_size) catch |err| {
        ctx.err = err;
        ctx.start_gate.readyFailed(ctx.io);
        return;
    };
    defer allocator.free(packets);
    @memset(packets, ctx.template_packet);

    ctx.started = ctx.start_gate.readyAndWait(ctx.io) catch |err| {
        ctx.err = err;
        return;
    };

    while (true) {
        if (compat_signal.isInterrupted()) break;
        if (durationExpired(ctx)) break;
        const start = ctx.next_token.fetchAdd(@intCast(ctx.chunk_size), .monotonic);
        if (ctx.total_tokens) |total| if (start >= total) break;
        const active = if (ctx.total_tokens) |total|
            @min(ctx.chunk_size, @as(usize, @intCast(total - start)))
        else
            ctx.chunk_size;
        queryBatch(ctx, allocator, packets[0..active], start) catch |err| {
            ctx.err = err;
            return;
        };
    }
}

fn durationExpired(ctx: *const WorkerContext) bool {
    const duration_ns = ctx.duration_ns orelse return false;
    const elapsed = ctx.started.durationTo(std.Io.Clock.Timestamp.now(ctx.io, .awake)).raw.toNanoseconds();
    return elapsed >= duration_ns;
}

fn queryBatch(
    ctx: *WorkerContext,
    allocator: std.mem.Allocator,
    packets: []const []const u8,
    start_token: u64,
) !void {
    const q_start = std.Io.Clock.Timestamp.now(ctx.io, .awake);
    var stream_ns: ?[]u64 = null;
    defer if (stream_ns) |ns| allocator.free(ns);

    const server_stat: ?*BenchStats = if (ctx.server_stats.len == 0) null else &ctx.server_stats[0];
    var job: BenchJob = .{
        .local = ctx.template_opts,
        .packet = @constCast(ctx.template_packet),
        .owned_packet = false,
        .token = start_token,
        .server_index = 0,
        .worker_index = ctx.worker_index,
        .dedicated_connection = true,
    };

    const responses = ctx.transport.queryManyPackets(ctx.io, allocator, 0, ctx.worker_index, true, packets, ctx.window_size, &stream_ns) catch |err| {
        const ns: u128 = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(ctx.io, .awake)).raw.toNanoseconds()));
        for (0..packets.len) |offset| {
            job.token = start_token + offset;
            const result: BenchResult = .{ .err = err, .ns = ns };
            _ = try bench_result_recorder.recordQueryResult(ctx.io, &job, &result, ctx.stats, server_stat, ctx.jsonl, ctx.jsonl_mutex, ctx.progress);
        }
        return;
    };
    defer {
        for (responses) |response| allocator.free(response);
        allocator.free(responses);
    }

    const fallback_ns: u128 = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(ctx.io, .awake)).raw.toNanoseconds()));
    const mismatch_err = if (ctx.opts.protocol == .doh and ctx.opts.http_version == .http2) error.HttpProtocolError else error.QuicProtocolError;
    if (responses.len != packets.len) {
        for (0..packets.len) |offset| {
            job.token = start_token + offset;
            const result: BenchResult = .{ .err = mismatch_err, .ns = fallback_ns };
            _ = try bench_result_recorder.recordQueryResult(ctx.io, &job, &result, ctx.stats, server_stat, ctx.jsonl, ctx.jsonl_mutex, ctx.progress);
        }
        return;
    }

    for (responses, 0..) |response, i| {
        job.token = start_token + i;
        const ns: u128 = if (stream_ns != null and i < stream_ns.?.len) stream_ns.?[i] else fallback_ns;
        const result: BenchResult = .{
            .response = response,
            .protocol = ctx.template_opts.protocol,
            .server_index = 0,
            .ns = ns,
        };
        _ = try bench_result_recorder.recordQueryResult(ctx.io, &job, &result, ctx.stats, server_stat, ctx.jsonl, ctx.jsonl_mutex, ctx.progress);
    }
}
