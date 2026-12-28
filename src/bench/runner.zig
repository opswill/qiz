// Benchmark command runner and transport-mode dispatch.
const std = @import("std");
const Options = @import("../options.zig").Options;
const EffectiveServerOptions = @import("../options.zig").EffectiveServerOptions;
const idn = @import("../dns/idn.zig");
const file_identity = @import("../platform/compat/file_identity.zig");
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
const doh_negotiate = @import("../protocol/doh/negotiate.zig");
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

pub fn runWithProgress(io: std.Io, allocator: std.mem.Allocator, base_opts: *const Options, stdout: *std.Io.Writer, stderr: ?*std.Io.Writer) !void {
    var eff_storage: ?EffectiveServerOptions = null;
    defer if (eff_storage) |*eff| eff.deinit(allocator);
    const effective = if (base_opts.servers.items.len == 1 and base_opts.servers.items[0].hasOverrides()) blk: {
        eff_storage = try EffectiveServerOptions.init(allocator, base_opts, base_opts.servers.items[0]);
        break :blk &eff_storage.?.opts;
    } else base_opts;
    var file: workload.QueryFile = .{};
    defer file.deinit(io, allocator);
    try file.load(io, allocator, effective);
    return runLoaded(io, allocator, effective, &file, stdout, stderr);
}

// Preserve previous results until the first measured records reach the file.
fn firstJsonlWrite(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    const file: *std.Io.File.Writer = @alignCast(@fieldParentPtr("interface", writer));
    file.file.setLength(file.io, 0) catch return error.WriteFailed;
    writer.vtable = std.Io.File.Writer.initInterface(writer.buffer).vtable;
    return std.Io.File.Writer.drain(writer, data, splat);
}

pub fn runLoaded(io: std.Io, allocator: std.mem.Allocator, effective: *const Options, file: *const workload.QueryFile, stdout: *std.Io.Writer, stderr: ?*std.Io.Writer) !void {
    var resolved_opts = effective.*;
    const opts: *const Options = &resolved_opts;
    const queries = file.queries;
    if (queries.items.len != 0) try workload.validateFile(allocator, opts, queries.items);
    const base_seed = workload.seedValue(opts);
    if (opts.bench_shuffle and queries.items.len > 1) {
        var shuffle_prng = std.Random.DefaultPrng.init(workload.mixSeed(base_seed, 0));
        var shuffle_rng = shuffle_prng.random();
        workload.shuffleQueries(&shuffle_rng, queries.items);
    }

    var jsonl_file: ?std.Io.File = null;
    defer if (jsonl_file) |output| output.close(io);
    var jsonl_buffer: [8192]u8 = undefined;
    var jsonl_file_writer: ?std.Io.File.Writer = null;
    if (opts.bench_jsonl) |path| {
        const ca = if (opts.tls_ca_file) |ca_path| std.Io.Dir.cwd().openFile(io, ca_path, .{}) catch |err| switch (err) {
            error.FileNotFound => if (opts.insecure) null else return err,
            else => return err,
        } else null;
        defer if (ca) |input| input.close(io);
        const output = try std.Io.Dir.cwd().createFile(io, path, file_identity.output_options);
        jsonl_file = output;
        jsonl_file_writer = output.writer(io, &jsonl_buffer);
        const stat = try output.stat(io);
        if (stat.kind == .file) {
            if (file.input) |input| {
                if (try file_identity.sameFile(io, input, output, stat)) return error.JsonlInputConflict;
            }
            if (ca) |input| {
                if (try file_identity.sameFile(io, input, output, stat)) return error.JsonlCaConflict;
            }
            jsonl_file_writer.?.interface.vtable = &.{ .drain = firstJsonlWrite };
        }
    }

    var sig_guard = compat_signal.InterruptGuard.install();
    defer sig_guard.deinit();

    const server_count = bench_schedule.activeServerCount(&resolved_opts);
    if (resolved_opts.protocol == .doh and !resolved_opts.http_version_set and server_count != 0) {
        const srv = resolved_opts.servers.items[0];
        const ascii_host = try idn.toAscii(allocator, srv.host);
        defer ascii_host.deinit(allocator);
        var probe_server = srv;
        probe_server.host = ascii_host.text;
        resolved_opts.http_version = try doh_negotiate.probeAlpn(allocator, &resolved_opts, probe_server);
    }
    if (opts.bench_connections) |requested_conns| {
        if (requested_conns > opts.bench_concurrency) {
            if (stderr) |w| {
                const effective_conns = pool_policy.connectionCount(opts, server_count);
                const s = Style.init(opts.stderr_color_enabled);
                if (effective_conns < requested_conns) {
                    try s.write(w, .warn, "qiz: warning:");
                    try w.print(" --connections ({d}) exceeds --concurrency ({d}); capped at {d}\n", .{
                        requested_conns,
                        opts.bench_concurrency,
                        effective_conns,
                    });
                } else {
                    try s.write(w, .warn, "qiz: note:");
                    try w.print(" --connections ({d}) exceeds --concurrency ({d}); extra connections are cycled across workers\n", .{
                        requested_conns,
                        opts.bench_concurrency,
                    });
                }
            }
        }
    }

    var transport = try BenchTransport.init(allocator, opts, server_count);
    defer transport.deinit();
    try transport.preconnect();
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
        try runWarmup(io, allocator, opts, queries.items, workload.mixSeed(base_seed, 1), &transport);
        if (compat_signal.isInterrupted()) {
            if (stderr) |w| {
                const s = Style.init(opts.stderr_color_enabled);
                try s.write(w, .warn, "qiz:");
                try w.writeAll(" benchmark interrupted during warmup\n");
            }
            return error.BenchInterrupted;
        }
        try transport.resetForMeasuredRun();
        try transport.prepare(io, allocator);
    }

    var stats: BenchStats = .{};
    if (opts.bench_progress and stderr != null) compat_terminal.enableStderrAnsi(io);
    var progress: ?bench_progress.Progress = if (opts.bench_progress and stderr != null) bench_progress.Progress.initStyled(io, stderr.?, progressTotal(opts), bench_schedule.durationMs(opts, false), compat_terminal.stderrWidth(io), opts.stderr_color_enabled) else null;
    var progress_thread: ?std.Thread = if (progress) |*p| try std.Thread.spawn(.{}, bench_progress.Progress.monitor, .{p}) else null;
    defer if (progress) |*p| {
        p.stop();
        if (progress_thread) |thread| thread.join();
    };
    const progress_ptr: ?*bench_progress.Progress = if (progress) |*p| p else null;

    const measured_seed = workload.mixSeed(base_seed, 2);
    const started = if (opts.bench_concurrency == 1) blk: {
        break :blk try worker_pool.runSerial(io, allocator, &transport, opts, queries.items, measured_seed, &stats, if (jsonl_file_writer) |*w| &w.interface else null, progress_ptr);
    } else try runBenchLoopParallel(io, allocator, &transport, opts, queries.items, measured_seed, &stats, if (jsonl_file_writer) |*w| &w.interface else null, progress_ptr);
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
        if (server_count != 0) {
            const server = opts.servers.items[0];
            try stdout.writeAll("\"server\":{\"address\":");
            try bench_stats.writeJsonString(stdout, server.host);
            try stdout.print(",\"port\":{d},\"protocol\":\"{s}\"", .{ server.port, @tagName(opts.protocol) });
            if (opts.protocol == .doh) {
                try stdout.print(",\"http_version\":\"{s}\"", .{bench_stats.jsonHttpVersion(opts.http_version)});
            }
            try stdout.writeAll("},");
        }
        try bench_stats.writeJson(stdout, &stats, elapsed_ns);
        if (opts.verbose) {
            try bench_stats.writeJsonDiagnostics(stdout, opts, &stats, server_count);
        }
        try stdout.writeAll("}}\n");
    } else {
        try bench_stats.writeHumanWithStatus(stdout, opts, &stats, elapsed_ns, interrupted);
    }

    if (interrupted) return error.BenchInterrupted;
    if (fail_condition) return error.BenchFailCondition;
    if (stats.success == 0) return error.BenchNoSuccessfulQueries;
}

fn runWarmup(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, queries: []const QueryLine, phase_seed: u64, transport: *BenchTransport) !void {
    if (opts.bench_concurrency != 1) {
        _ = try runBenchLoopParallel(io, allocator, transport, opts, queries, phase_seed, null, null, null);
        return;
    }
    _ = try worker_pool.runSerial(io, allocator, transport, opts, queries, phase_seed, null, null, null);
}

fn runBenchLoopParallel(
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
    if (stats) |s| s.execution = .multiplexed;
    if (quic_mux.eligible(opts, transport)) {
        return quic_mux.run(io, allocator, transport, opts, queries, stats, jsonl, progress);
    }
    if (opts.protocol == .udp and pool_policy.udpReadinessMultiplexingEligible(opts)) {
        return runBenchLoopUdpMultiplexedWith(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress, false);
    }
    if (opts.protocol == .udp and pool_policy.udpIocpMultiplexingEligible(opts)) {
        return runBenchLoopUdpMultiplexedWith(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress, true);
    }
    if (tcp_mux.eligible(opts)) {
        return runBenchLoopTcpMultiplexed(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress);
    }
    return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress);
}

fn runBenchLoopTcpMultiplexed(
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
    const server_count = bench_schedule.activeServerCount(opts);
    const duration_ms = bench_schedule.durationMs(opts, stats == null);
    const count_per_server: ?u32 = if (duration_ms == null) bench_schedule.queryCount(opts, stats == null) else null;
    if (count_per_server) |count| if (count == 0) return std.Io.Clock.Timestamp.now(io, .awake);

    const refs = try transport.tcpSocketRefs(allocator);
    defer allocator.free(refs);
    if (refs.len != server_count * transport.connection_count) {
        return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress);
    }

    var txid: u16 = 0;
    var template_job = try bench_job.build(io, allocator, transport, opts, queries, 0, &txid, 0, 0, 0);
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
    phase_seed: u64,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress,
    comptime use_iocp: bool,
) !std.Io.Clock.Timestamp {
    const server_count = bench_schedule.activeServerCount(opts);
    const duration_ms = bench_schedule.durationMs(opts, stats == null);
    const count_per_server: ?u32 = if (duration_ms == null) bench_schedule.queryCount(opts, stats == null) else null;
    if (count_per_server) |count| if (count == 0) return std.Io.Clock.Timestamp.now(io, .awake);

    const refs = try transport.udpSocketRefs(allocator);
    defer allocator.free(refs);
    if (refs.len != server_count * transport.connection_count) {
        return worker_pool.runParallelWorkers(io, allocator, transport, opts, queries, phase_seed, stats, jsonl, progress);
    }

    var txid: u16 = 0;
    var template_job = try bench_job.build(io, allocator, transport, opts, queries, 0, &txid, 0, 0, 0);
    defer template_job.deinit(allocator);

    const config: udp_mux.Config = .{
        .io = io,
        .opts = opts,
        .refs = refs,
        .template = template_job.packet,
        .count_per_server = count_per_server,
        .duration_ms = duration_ms,
        .server_count = server_count,
        .stats = stats,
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

fn progressTotal(opts: *const Options) ?u64 {
    return if (bench_schedule.totalCount(opts, false)) |total| total else null;
}
