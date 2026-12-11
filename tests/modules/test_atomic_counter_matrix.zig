// Matrix tests for the portable 64-bit atomic counter used by bench progress and token dispatch.
const std = @import("std");
const qiz = @import("qiz");

const atomic = qiz.platform.atomic;

fn expectCounterSemantics(comptime Counter: type) !void {
    var counter = Counter.init(5);
    try std.testing.expectEqual(@as(u64, 5), counter.fetchAdd(3, .monotonic));
    try std.testing.expectEqual(@as(u64, 8), counter.load(.monotonic));

    // Values past 32 bits must survive on every target.
    counter.store(std.math.maxInt(u32), .release);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u32)), counter.fetchAdd(1, .acq_rel));
    try std.testing.expectEqual(@as(u64, 1 << 32), counter.load(.acquire));

    counter.store(std.math.maxInt(u64), .monotonic);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), counter.fetchAdd(1, .monotonic));
    try std.testing.expectEqual(@as(u64, 0), counter.load(.monotonic));
}

test "atomic counter selected for the target keeps 64-bit semantics" {
    try expectCounterSemantics(atomic.U64);
    try std.testing.expectEqual(@bitSizeOf(usize) >= 64, atomic.native_u64);
}

test "atomic counter locked fallback matches native semantics" {
    try expectCounterSemantics(atomic.LockedU64);
    if (atomic.native_u64) try expectCounterSemantics(atomic.NativeU64);
}

fn hammer(counter: *atomic.LockedU64, iterations: usize) void {
    for (0..iterations) |_| _ = counter.fetchAdd(1, .monotonic);
}

test "atomic counter locked fallback is exact under contention" {
    const thread_count = 4;
    const iterations = 50_000;
    var counter = atomic.LockedU64.init(0);
    var threads: [thread_count]std.Thread = undefined;
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, hammer, .{ &counter, iterations });
    for (threads) |thread| thread.join();
    try std.testing.expectEqual(@as(u64, thread_count * iterations), counter.load(.monotonic));
}
