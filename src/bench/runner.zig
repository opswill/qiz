// Benchmark command runner and transport-mode dispatch.
const std = @import("std");
const Options = @import("../options.zig").Options;
const compat_signal = @import("../platform/compat/signal.zig");
const compat_terminal = @import("../platform/compat/terminal.zig");
const bench_job = @import("job.zig");
const pool_policy = @import("pool_policy.zig");
const bench_progress = @import("progress.zig");
const quic_mux = @import("mux/quic.zig");
const tcp_mux = @import("mux/tcp.zig");
const bench_schedule = @import("schedule.zig");
const bench_stats = @import("stats.zig");
const bench_transport = @import("transport_pool.zig");
const udp_mux = @import("mux/udp_readiness.zig");
const udp_mux_iocp = @import("mux/udp_iocp.zig");
const worker_pool = @import("worker_pool.zig");
const workload = @import("workload.zig");
const Style = @import("../output/style.zig").Style;

const QueryLine = workload.QueryLine;
const BenchStats = bench_stats.Stats;
const BenchTransport = bench_transport.Transport;

pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, stdout: *std.Io.Writer) !void {
    return runWithProgress(io, allocator, opts, stdout, null);
}

pub fn runWithProgress(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, stdout: *std.Io.Writer, stderr: ?*std.Io.Writer) !void {
    _ = try bench_schedule.totalCount(opts, false);
    _ = try bench_schedule.totalCount(opts, true);
    var file_content: ?[]u8 = null;
    defer if (file_content) |content| allocator.free(content);

    var queries: std.ArrayList(QueryLine) = .empty;
    defer queries.deinit(allocator);
    if (opts.query_file) |path| {
        const content = if (std.mem.eql(u8, path, "-")) blk: {
            var buf: [4096]u8 = undefined;
            var reader = std.Io.File.stdin().reader(io, &buf);
            break :blk reader.interface.allocRemaining(allocator, .limited(1024 * 1024 + 1)) catch |err| switch (err) {
                error.StreamTooLong => return error.FileTooBig,
                error.ReadFailed => return reader.err orelse error.ReadFailed,
                else => return err,
            };
        } else std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024 + 1)) catch |err| switch (err) {
            error.StreamTooLong => return error.FileTooBig,
            else => return err,
        };
        file_content = content;
        try workload.parseQueryFile(allocator, content, &queries);
        if (queries.items.len == 0) return error.EmptyQueryFile;
        if (opts.bench_types.items.len != 0) {
            for (queries.items) |q| {
                if (q.has_type) return error.BenchFileTypeConflict;
            }
        }
    }
    var prng = std.Random.DefaultPrng.init(workload.seedValue(opts));
    var rng = prng.random();
    if (opts.bench_shuffle and queries.items.len > 1) workload.shuffleQueries(&rng, queries.items);

    var jsonl_file: ?std.Io.File = null;
    defer if (jsonl_file) |file| file.close(io);
    var jsonl_buffer: [8192]u8 = undefined;
    var jsonl_file_writer: ?std.Io.File.Writer = null;
    if (opts.bench_jsonl) |path| {
        jsonl_file = try std.Io.Dir.cwd().createFile(io, path, .{});
        jsonl_file_writer = jsonl_file.?.writer(io, &jsonl_buffer);
    }

    var sig_guard = compat_signal.InterruptGuard.install();
    defer sig_guard.deinit();

    const server_count = bench_schedule.activeServerCount(opts);
    var transport = try BenchTransport.init(allocator, opts, server_count);
    defer transport.deinit();
    try transport.preconnect(io, allocator);
    try transport.prepare(io, allocator);
    if (compat_signal.isInterrupted()) {
        if (stderr) |w| {
            const s = Style.init(opts.stderr_color_enabled);
            try s.write(w, .warn, "qiz:");
            try w.writeAll(" benchmark interrupted before measured phase\n");
        }
        return error.BenchInterrupted;
    }

    if (opts.bench_warmup_count != 0 or opts.bench_warmup_duration_ms != null) {
        try runWarmup(io, allocator, opts, queries.items, &rng, &transport);
        if (compat_signal.isInterrupted()) {
            if (stderr) |w| {
                const s = Style.init(opts.stderr_color_enabled);
                try s.write(w, .warn, "qiz:");
                try w.writeAll(" benchmark interrupted during warmup\n");
            }
            return error.BenchInterrupted;
        }
        try transport.resetForMeasuredRun(io, allocator);
        try transport.prepare(io, allocator);
    }

    var stats: BenchStats = .{};
    const server_stats = try allocator.alloc(BenchStats, if (server_count > 1) server_count else 0);
    defer allocator.free(server_stats);
    for (server_stats) |*server_stat| server_stat.* = .{};
    if (opts.bench_progress and stderr != null) compat_terminal.enableStderrAnsi(io);
    var progress: ?bench_progress.Progress = if (opts.bench_progress and stderr != null) bench_progress.Progress.initStyled(io, stderr.?, progressTotal(opts), bench_schedule.durationMs(opts, false), compat_terminal.stderrWidth(io), opts.stderr_color_enabled) else null;
    var progress_thread: ?std.Thread = if (progress) |*p| try std.Thread.spawn(.{}, bench_progress.Progress.monitor, .{p}) else null;
    defer if (progress) |*p| {
        p.stop();
        if (progress_thread) |thread| thread.join();
    };
    const progress_ptr: ?*bench_progress.Progress = if (progress) |*p| p else null;

    const started = if (opts.bench_concurrency == 1)
        try worker_pool.runSerial(io, allocator, &transport, opts, queries.items, &rng, &stats, server_stats, if (jsonl_file_writer) |*w| &w.interface else null, progress_ptr)
    else
        try runBenchLoopParallel(io, allocator, &transport, opts, queries.items, &rng, &stats, server_stats, if (jsonl_file_writer) |*w| &w.interface else null, progress_ptr);
    const finished = std.Io.Clock.Timestamp.now(io, .awake);

    const interrupted = compat_signal.isInterrupted();

    if (progress) |*p| {
        p.stop();
        if (progress_thread) |thread| thread.join();
        progress_thread = null;
        if (p.err) |err| return err;
        try p.finish(interrupted);
    }

    if (jsonl_file_writer) |*w| try w.interface.flush();

    const elapsed_ns: u128 = @intCast(@max(1, started.durationTo(finished).raw.toNanoseconds()));
    const fail_condition = (opts.fail_timeout and stats.timeout_failed > 0) or
        (opts.fail_network and stats.network_failed > 0) or
        (opts.fail_idmismatch and stats.id_mismatch_failed > 0) or
        (opts.fail_validation and stats.validation_failed > 0) or
        (opts.fail_rcode and stats.rcode_failed > 0) or
        (opts.fail_negative and stats.negative_failed > 0);

    if (opts.output == .json) {
        try stdout.writeAll("{\"bench\":{");
        if (interrupted) try stdout.writeAll("\"interrupted\":true,");
        try bench_stats.writeJson(stdout, &stats, elapsed_ns);
        try stdout.writeAll(",\"servers\":[");
        for (0..server_count) |server_index| {
            const server_stat = if (server_count == 1) &stats else &server_stats[server_index];
            if (server_index != 0) try stdout.writeByte(',');
            const server = opts.servers.items[server_index];
            try stdout.writeAll("{\"server\":{\"address\":");
            try bench_stats.writeJsonString(stdout, server.host);
            try stdout.print(",\"port\":{d},\"protocol\":\"{s}\"}},", .{ server.port, @tagName(opts.protocol) });
            try bench_stats.writeJson(stdout, server_stat, elapsed_ns);
            try stdout.writeByte('}');
        }
        try stdout.writeAll("]}}\n");
        if (fail_condition) return error.BenchFailCondition;
        if (interrupted) return error.BenchInterrupted;
        if (stats.success == 0) return error.BenchNoSuccessfulQueries;
        return;
    }

    try bench_stats.writeHumanWithStatus(stdout, opts, null, &stats, elapsed_ns, interrupted);
    if (server_count > 1) {
        for (server_stats, 0..) |*server_stat, server_index| {
            try stdout.writeByte('\n');
            try bench_stats.writeHumanWithStatus(stdout, opts, server_index, server_stat, elapsed_ns, interrupted);
        }
    }

    if (fail_condition) return error.BenchFailCondition;
    if (interrupted) return error.BenchInterrupted;
    if (stats.success == 0) return error.BenchNoSuccessfulQueries;
}

fn runWarmup(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, queries: []const QueryLine, rng: *std.Random, transport: *BenchTransport) !void {
    if (opts.bench_concurrency != 1) {
        _ = try runBenchLoopParallel(io, allocator, transport, opts, queries, rng, null, &.{}, null, null);
        return;
    }
    _ = try worker_pool.runSerial(io, allocator, transport, opts, queries, rng, null, &.{}, null, null);
}

fn runBenchLoopParallel(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    rng: *std.Random,
    stats: ?*BenchStats,
    server_stats: []BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
) !std.Io.Clock.Timestamp {
    if (quic_mux.eligible(opts, transport)) {
        return quic_mux.run(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress);
    }
    if (canUseProtocolMultiplex(opts, transport)) {
        return worker_pool.runProtocolMultiplex(io, allocator, transport, opts, queries, rng, stats, server_stats, jsonl, progress);
    }
    if (opts.protocol == .udp and pool_policy.udpReadinessMultiplexingEligible(opts)) {
        return runBenchLoopUdpMultiplexedWith(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress, false);
    }
    if (opts.protocol == .udp and pool_policy.udpIocpMultiplexingEligible(opts)) {
        return runBenchLoopUdpMultiplexedWith(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress, true);
    }
    if (tcp_mux.eligible(opts)) {
        return runBenchLoopTcpMultiplexed(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress);
    }
    return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress);
}

fn runBenchLoopTcpMultiplexed(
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
    const server_count = bench_schedule.activeServerCount(opts);
    const duration_ms = bench_schedule.durationMs(opts, stats == null);
    const count_per_server: ?u32 = if (duration_ms == null) bench_schedule.queryCount(opts, stats == null) else null;
    if (count_per_server) |count| if (count == 0) return std.Io.Clock.Timestamp.now(io, .awake);

    const refs = try transport.tcpSocketRefs(allocator);
    defer allocator.free(refs);
    if (refs.len != server_count * transport.connection_count) {
        return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress);
    }

    var tmp_prng = std.Random.DefaultPrng.init(0);
    var tmp_rng = tmp_prng.random();
    var txid: u16 = 0;
    var template_job = try bench_job.build(io, allocator, transport, opts, queries, &tmp_rng, &txid, 0, 0, 0);
    defer template_job.deinit(allocator);

    return tcp_mux.run(allocator, .{
        .io = io,
        .opts = opts,
        .refs = refs,
        .template = template_job.packet,
        .count_per_server = count_per_server,
        .duration_ms = duration_ms,
        .server_count = server_count,
        .stats = stats,
        .server_stats = server_stats,
        .jsonl = jsonl,
        .progress = progress,
        .jsonl_token_start = 0,
    });
}

fn runBenchLoopUdpMultiplexedWith(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *BenchTransport,
    opts: *const Options,
    queries: []const QueryLine,
    stats: ?*BenchStats,
    server_stats: []BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
    comptime use_iocp: bool,
) !std.Io.Clock.Timestamp {
    const server_count = bench_schedule.activeServerCount(opts);
    const duration_ms = bench_schedule.durationMs(opts, stats == null);
    const count_per_server: ?u32 = if (duration_ms == null) bench_schedule.queryCount(opts, stats == null) else null;
    if (count_per_server) |count| if (count == 0) return std.Io.Clock.Timestamp.now(io, .awake);

    var tmp_prng = std.Random.DefaultPrng.init(0);
    var tmp_rng = tmp_prng.random();
    var txid: u16 = 0;
    var template_job = try bench_job.build(io, allocator, transport, opts, queries, &tmp_rng, &txid, 0, 0, 0);
    defer template_job.deinit(allocator);

    try transport.preconnect(io, allocator);
    const refs = try transport.udpSocketRefs(allocator);
    defer allocator.free(refs);

    if (refs.len != server_count * transport.connection_count) {
        return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, stats, server_stats, jsonl, progress);
    }

    const config: udp_mux.Config = .{
        .io = io,
        .opts = opts,
        .refs = refs,
        .template = template_job.packet,
        .count_per_server = count_per_server,
        .duration_ms = duration_ms,
        .server_count = server_count,
        .stats = stats,
        .server_stats = server_stats,
        .jsonl = jsonl,
        .progress = progress,
        .jsonl_token_start = 0,
    };
    if (use_iocp) {
        return udp_mux_iocp.run(allocator, config);
    } else {
        return udp_mux.run(allocator, config);
    }
}

fn canUseProtocolMultiplex(opts: *const Options, transport: *const BenchTransport) bool {
    if (transport.slots.len == 0 or transport.connection_count != 1) return false;
    if (pool_policy.h2MultiplexingEligible(opts)) return true;
    return pool_policy.quicMultiplexingEligible(opts, bench_schedule.activeServerCount(opts)) and
        (opts.protocol == .doq or (opts.protocol == .doh and opts.http_version == .http3));
}

fn progressTotal(opts: *const Options) ?u64 {
    return if (bench_schedule.totalCount(opts, false) catch unreachable) |total| total else null;
}
