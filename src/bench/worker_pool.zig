// Serial and multi-threaded worker benchmark loops.
const std = @import("std");
const Options = @import("../options.zig").Options;
const execute = @import("../query/execute.zig");
const random = @import("../platform/compat/random.zig");
const compat_signal = @import("../platform/compat/signal.zig");
const compat_atomic = @import("../platform/compat/atomic.zig");
const bench_job = @import("job.zig");
const bench_progress = @import("progress.zig");
const bench_result_recorder = @import("result_recorder.zig");
const bench_schedule = @import("schedule.zig");
const bench_stats = @import("stats.zig");
const bench_transport = @import("transport_pool.zig");
const start_gate = @import("start_gate.zig");
const workload = @import("workload.zig");

const QueryLine = workload.QueryLine;
const BenchJob = bench_job.Job;
const BenchResult = bench_job.Result;
const BenchStats = bench_stats.Stats;
const BenchTransport = bench_transport.Transport;

pub fn runSerial(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    rng: *std.Random,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
) !std.Io.Clock.Timestamp {
    const server_count = bench_schedule.activeServerCount(opts);
    if (server_count == 0) return std.Io.Clock.Timestamp.now(io, .awake);
    const packet_scratch_len = transport.packetScratchLen();
    var empty_packet_scratch: [0]u8 = .{};
    const packet_scratch = if (packet_scratch_len == 0) empty_packet_scratch[0..] else try allocator.alloc(u8, packet_scratch_len);
    defer if (packet_scratch_len != 0) allocator.free(packet_scratch);
    const packet_scratch_opt: ?[]u8 = if (packet_scratch_len == 0) null else packet_scratch;
    var txid_counter: u16 = random.u16Value();
    var i: u64 = 0;
    var token: u64 = 0;
    var first_job: ?BenchJob = null;
    defer if (first_job) |*job| job.deinit(allocator);
    if (bench_schedule.durationMs(opts, stats == null) != null or bench_schedule.queryCount(opts, stats == null) != 0) {
        first_job = try bench_job.buildWithScratch(io, allocator, transport, opts, queries, rng, &txid_counter, 0, 0, 0, packet_scratch_opt);
    }
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    queries_loop: while (true) : (i += 1) {
        if (compat_signal.isInterrupted()) break;
        if (bench_schedule.durationMs(opts, stats == null)) |duration_ms| {
            if (i > 0 and bench_schedule.elapsedMs(io, started) >= duration_ms) break;
        } else if (i >= bench_schedule.queryCount(opts, stats == null)) break;
        for (0..server_count) |server_index| {
            if (compat_signal.isInterrupted()) break :queries_loop;
            if (opts.bench_rate) |rate| {
                if (!try bench_schedule.waitForRate(io, started, token, rate, bench_schedule.durationMs(opts, stats == null))) break :queries_loop;
            }
            if (first_job) |*job| {
                var owned_first = job.*;
                first_job = null;
                defer owned_first.deinit(allocator);
                try runPreparedBenchQuery(io, allocator, transport, &owned_first, stats, jsonl, null, progress);
            } else {
                try runBenchQuery(io, allocator, transport, opts, queries, rng, &txid_counter, i, token, server_index, stats, jsonl, progress, packet_scratch_opt);
            }
            token += 1;
        }
    }
    return started;
}

const BenchWorkerContext = struct {
    io: std.Io,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    phase_seed: u64,
    start_gate: *start_gate.StartGate,
    started: std.Io.Clock.Timestamp = undefined,
    next_token: *compat_atomic.U64,
    total_tokens: ?u64,
    token_chunk_size: u64,
    worker_index: usize,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    jsonl_mutex: ?*std.Io.Mutex,
    progress: ?*bench_progress.Progress,
    err: ?anyerror = null,
};

pub fn runParallelWorkers(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    phase_seed: u64,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
) !std.Io.Clock.Timestamp {
    if (bench_schedule.activeServerCount(opts) == 0) return std.Io.Clock.Timestamp.now(io, .awake);
    const concurrency: usize = @intCast(opts.bench_concurrency);
    const total_tokens: ?u64 = if (bench_schedule.totalCount(opts, stats == null)) |t| t else null;
    var next_token = compat_atomic.U64.init(0);
    const token_chunk_size: u64 = if (opts.bench_rate == null and total_tokens != null)
        @max(@as(u64, 1), @min(@as(u64, 16), total_tokens.? / (@as(u64, concurrency) * 4 + 1)))
    else
        1;

    const worker_stats = try allocator.alloc(BenchStats, if (stats != null) concurrency else 0);
    defer allocator.free(worker_stats);
    for (worker_stats) |*s| s.* = .{};

    const contexts = try allocator.alloc(BenchWorkerContext, concurrency);
    defer allocator.free(contexts);
    const threads = try allocator.alloc(std.Thread, concurrency);
    defer allocator.free(threads);

    var gate: start_gate.StartGate = .{};
    var spawned: usize = 0;
    var jsonl_mutex: std.Io.Mutex = .init;
    errdefer for (threads[0..spawned]) |thread| thread.join();
    errdefer gate.abort(io);
    for (0..concurrency) |worker_index| {
        contexts[worker_index] = .{
            .io = io,
            .transport = transport,
            .opts = opts,
            .queries = queries,
            .phase_seed = phase_seed,
            .start_gate = &gate,
            .next_token = &next_token,
            .total_tokens = total_tokens,
            .token_chunk_size = token_chunk_size,
            .worker_index = worker_index,
            .stats = if (stats != null) &worker_stats[worker_index] else null,
            .jsonl = jsonl,
            .jsonl_mutex = if (jsonl == null) null else &jsonl_mutex,
            .progress = progress,
        };
        threads[worker_index] = try std.Thread.spawn(.{}, benchLoopWorker, .{&contexts[worker_index]});
        spawned += 1;
    }
    const started = gate.startWhenReady(io, concurrency) catch |err| {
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
    }
    return started;
}

fn benchLoopWorker(ctx: *BenchWorkerContext) void {
    var prng = std.Random.DefaultPrng.init(workload.mixSeed(ctx.phase_seed, @as(u64, @intCast(ctx.worker_index))));
    var rng = prng.random();
    var txid_counter: u16 = random.u16Value();
    const allocator = std.heap.smp_allocator;
    const server_count = bench_schedule.activeServerCount(ctx.opts);
    const packet_scratch_len = ctx.transport.packetScratchLen();
    var empty_packet_scratch: [0]u8 = .{};
    const packet_scratch = if (packet_scratch_len == 0) empty_packet_scratch[0..] else allocator.alloc(u8, packet_scratch_len) catch |err| {
        ctx.err = err;
        ctx.start_gate.readyFailed(ctx.io);
        return;
    };
    defer if (packet_scratch_len != 0) allocator.free(packet_scratch);
    const packet_scratch_opt: ?[]u8 = if (packet_scratch_len == 0) null else packet_scratch;
    var next_local_token: u64 = 0;
    var local_token_end: u64 = 0;
    var first_job: ?BenchJob = null;
    if (nextWorkerToken(ctx, &next_local_token, &local_token_end)) |token| {
        const server_index: usize = @intCast(token % server_count);
        const i: u64 = token / server_count;
        first_job = bench_job.buildWithScratch(ctx.io, allocator, ctx.transport, ctx.opts, ctx.queries, &rng, &txid_counter, i, token, server_index, packet_scratch_opt) catch |err| {
            ctx.err = err;
            ctx.start_gate.readyFailed(ctx.io);
            return;
        };
        if (first_job) |*job| job.worker_index = ctx.worker_index;
    }
    ctx.started = ctx.start_gate.readyAndWait(ctx.io) catch |err| {
        ctx.err = err;
        if (first_job) |*job| job.deinit(allocator);
        return;
    };
    if (first_job) |*job| {
        defer job.deinit(allocator);
        if (!compat_signal.isInterrupted() and (ctx.total_tokens != null or job.token == 0 or bench_schedule.elapsedMs(ctx.io, ctx.started) < bench_schedule.durationMs(ctx.opts, ctx.stats == null).?)) {
            if (ctx.opts.bench_rate) |rate| {
                const ready = bench_schedule.waitForRate(ctx.io, ctx.started, job.token, rate, bench_schedule.durationMs(ctx.opts, ctx.stats == null)) catch |err| {
                    ctx.err = err;
                    return;
                };
                if (!ready) return;
            }
            runPreparedBenchQuery(ctx.io, allocator, ctx.transport, job, ctx.stats, ctx.jsonl, ctx.jsonl_mutex, ctx.progress) catch |err| {
                ctx.err = err;
                return;
            };
        }
    }
    while (true) {
        if (compat_signal.isInterrupted()) break;
        const token = nextWorkerToken(ctx, &next_local_token, &local_token_end) orelse break;
        if (ctx.total_tokens == null and bench_schedule.elapsedMs(ctx.io, ctx.started) >= bench_schedule.durationMs(ctx.opts, ctx.stats == null).?) {
            break;
        }
        if (ctx.opts.bench_rate) |rate| {
            const ready = bench_schedule.waitForRate(ctx.io, ctx.started, token, rate, bench_schedule.durationMs(ctx.opts, ctx.stats == null)) catch |err| {
                ctx.err = err;
                return;
            };
            if (!ready) return;
        }

        const server_index: usize = @intCast(token % server_count);
        const i: u64 = token / server_count;
        var job = bench_job.buildWithScratch(ctx.io, allocator, ctx.transport, ctx.opts, ctx.queries, &rng, &txid_counter, i, token, server_index, packet_scratch_opt) catch |err| {
            ctx.err = err;
            return;
        };
        job.worker_index = ctx.worker_index;
        defer job.deinit(allocator);
        runPreparedBenchQuery(ctx.io, allocator, ctx.transport, &job, ctx.stats, ctx.jsonl, ctx.jsonl_mutex, ctx.progress) catch |err| {
            ctx.err = err;
            return;
        };
    }
}

fn nextWorkerToken(ctx: *BenchWorkerContext, next_local_token: *u64, local_token_end: *u64) ?u64 {
    if (ctx.token_chunk_size == 1) {
        const token = ctx.next_token.fetchAdd(1, .monotonic);
        if (ctx.total_tokens) |total| {
            if (token >= total) return null;
        }
        return token;
    }
    if (next_local_token.* >= local_token_end.*) {
        const start = ctx.next_token.fetchAdd(ctx.token_chunk_size, .monotonic);
        const total = ctx.total_tokens.?;
        if (start >= total) return null;
        next_local_token.* = start;
        local_token_end.* = @min(start + ctx.token_chunk_size, total);
    }
    const value = next_local_token.*;
    next_local_token.* += 1;
    return value;
}

fn runBenchQuery(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    rng: *std.Random,
    txid_counter: *u16,
    i: u64,
    token: u64,
    server_index: usize,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
    packet_scratch: ?[]u8,
) !void {
    var job = try bench_job.buildWithScratch(io, allocator, transport, opts, queries, rng, txid_counter, i, token, server_index, packet_scratch);
    defer job.deinit(allocator);
    try runPreparedBenchQuery(io, allocator, transport, &job, stats, jsonl, null, progress);
}

fn runPreparedBenchQuery(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    job: *const BenchJob,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    jsonl_mutex: ?*std.Io.Mutex,
    progress: ?*bench_progress.Progress,
) !void {
    var result: BenchResult = .{};
    try runBenchJobWithTransport(io, allocator, transport, job, &result);
    defer if (result.response) |response| allocator.free(response);
    const valid = try bench_result_recorder.recordQueryResult(io, job, &result, stats, jsonl, jsonl_mutex, progress);
    if (valid) {
        if (result.response) |response| try transport.updateCookie(io, job.server_index, response);
    }
}

fn runBenchJobWithTransport(io: std.Io, allocator: std.mem.Allocator, transport: *BenchTransport, job: *const BenchJob, out: *BenchResult) !void {
    if (transport.slots.len == 0) return runBenchJob(io, allocator, job, out);

    const q_start = std.Io.Clock.Timestamp.now(io, .awake);
    var last_err: anyerror = error.NetworkFailed;
    var attempt: u16 = 0;
    while (attempt <= job.local.retries) : (attempt += 1) {
        var protocol = job.local.protocol;
        const response = switch (job.local.protocol) {
            .udp => transport.queryUdp(io, allocator, job, &protocol),
            .tcp => transport.queryTcp(io, allocator, job),
            .dot => transport.queryDot(io, allocator, job),
            .doh => transport.queryDoh(io, allocator, job),
            .doq => transport.queryDoq(io, allocator, job),
        } catch |err| {
            last_err = err;
            continue;
        };
        out.* = .{
            .response = response,
            .protocol = protocol,
            .server_index = job.server_index,
            .retries = attempt,
            .ns = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds())),
        };
        return;
    }
    out.err = last_err;
    out.ns = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds()));
}

fn runBenchJob(io: std.Io, allocator: std.mem.Allocator, job: *const BenchJob, out: *BenchResult) !void {
    const q_start = std.Io.Clock.Timestamp.now(io, .awake);
    var result = execute.queryServer(io, allocator, &job.local, job.packet, job.server_index) catch |err| {
        out.err = err;
        out.ns = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds()));
        return;
    };
    defer if (result.resolved_ip) |ip| allocator.free(ip);
    defer result.diagnostics.deinit(allocator);
    out.* = .{
        .response = result.response,
        .protocol = result.protocol,
        .server_index = result.server_index,
        .retries = result.retries,
        .ns = @intCast(@max(0, q_start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds())),
    };
}
