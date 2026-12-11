// Benchmark timing, budget, rate-pacing, and scheduling helpers.
const std = @import("std");
const Options = @import("../options.zig").Options;
const compat_signal = @import("../platform/compat/signal.zig");

pub fn queryCount(opts: *const Options, warmup: bool) u32 {
    return if (warmup) opts.bench_warmup_count else opts.bench_count;
}

pub fn durationMs(opts: *const Options, warmup: bool) ?u64 {
    return if (warmup) opts.bench_warmup_duration_ms else opts.bench_duration_ms;
}

pub fn activeServerCount(opts: *const Options) usize {
    return opts.servers.items.len;
}

pub fn totalCount(opts: *const Options, warmup: bool) !?u32 {
    if (durationMs(opts, warmup) != null) return null;
    return std.math.mul(u32, queryCount(opts, warmup), @intCast(activeServerCount(opts))) catch error.InvalidCount;
}

pub fn elapsedMs(io: std.Io, started: std.Io.Clock.Timestamp) u64 {
    return @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
}

pub fn elapsedNs(io: std.Io, started: std.Io.Clock.Timestamp) u128 {
    return @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds()));
}

pub fn waitForRate(io: std.Io, started: std.Io.Clock.Timestamp, token: u64, rate: u32, duration_ms: ?u64) !bool {
    const target_ns = @as(u128, token) * std.time.ns_per_s / rate;
    const end_ns = if (duration_ms) |ms| @as(u128, ms) * std.time.ns_per_ms else std.math.maxInt(u128);
    const wake_ns = @min(target_ns, end_ns);
    while (true) {
        if (compat_signal.isInterrupted()) return false;
        const now_ns = elapsedNs(io, started);
        if (now_ns >= wake_ns) break;
        const remaining = wake_ns - now_ns;
        const slice_ns: i96 = @intCast(@min(remaining, @as(u128, 50 * std.time.ns_per_ms)));
        try std.Io.sleep(io, .fromNanoseconds(slice_ns), .awake);
    }
    if (compat_signal.isInterrupted()) return false;
    return duration_ms == null or elapsedNs(io, started) < end_ns;
}
