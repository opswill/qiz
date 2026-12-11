// Fixed-memory benchmark latency statistics tests.
const std = @import("std");
const LatencyDistribution = @import("qiz").LatencyDistribution;

test "benchmark latency statistics stay bounded and approximate percentiles" {
    var distribution: LatencyDistribution = .{};
    for ([_]u64{ 1, 2, 3, 4, 100 }) |ms| {
        distribution.add(ms * std.time.ns_per_ms);
    }

    try std.testing.expect(@sizeOf(LatencyDistribution) < 16 * 1024);
    try std.testing.expect(distribution.percentile(50) >= 3 * std.time.ns_per_ms);
    try std.testing.expect(distribution.percentile(50) < 4 * std.time.ns_per_ms);
    try std.testing.expect(distribution.percentile(99) >= 100 * std.time.ns_per_ms);
    try std.testing.expect(distribution.percentile(99) < 107 * std.time.ns_per_ms);
}

fn referenceIndex(ns: u64) usize {
    if (ns == 0) return 0;
    const exponent: usize = 63 - @clz(ns);
    const base = @as(u64, 1) << @intCast(exponent);
    return exponent * 16 + @as(usize, @intCast((@as(u128, ns - base) * 16) / base));
}

test "latency buckets match the wide arithmetic reference at every boundary" {
    var distribution: LatencyDistribution = .{};
    var expected: [1024]u64 = @splat(0);
    for (0..64) |exponent| {
        const base = @as(u128, 1) << @intCast(exponent);
        for (0..17) |sub| {
            const boundary = @min(base + (sub * base + 15) / 16, std.math.maxInt(u64));
            const ns: u64 = @intCast(boundary);
            for ([_]u64{ ns -| 1, ns, ns +| 1 }) |sample| {
                distribution.add(sample);
                expected[referenceIndex(sample)] += 1;
            }
        }
    }
    var prng = std.Random.DefaultPrng.init(0);
    for (0..10000) |_| {
        const sample = prng.random().int(u64);
        distribution.add(sample);
        expected[referenceIndex(sample)] += 1;
    }
    try std.testing.expectEqualSlices(u64, &expected, &distribution.counts);
    try std.testing.expectEqual(@as(u64, 64 * 17 * 3 + 10000), distribution.total);
}

test "latency distribution preserves zero and maximum samples when merging" {
    var low: LatencyDistribution = .{};
    low.add(0);
    try std.testing.expectEqual(@as(u64, 1), low.percentile(100));
    var high: LatencyDistribution = .{};
    high.add(std.math.maxInt(u64));
    low.merge(&high);
    try std.testing.expectEqual(@as(u64, 2), low.total);
    try std.testing.expectEqual(@as(u64, 1), low.percentile(50));
    try std.testing.expectEqual(std.math.maxInt(u64), low.percentile(99));
}
