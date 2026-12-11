// Fixed-memory latency distribution used by benchmark statistics.
const std = @import("std");

pub const LatencyDistribution = struct {
    const sub_bucket_bits = 4;
    const sub_buckets = 1 << sub_bucket_bits;
    const bucket_count = 64 * sub_buckets;

    counts: [bucket_count]u64 = @splat(0),
    total: u64 = 0,

    pub fn add(self: *LatencyDistribution, ns: u64) void {
        self.counts[index(ns)] += 1;
        self.total += 1;
    }

    pub fn merge(self: *LatencyDistribution, other: *const LatencyDistribution) void {
        for (&self.counts, other.counts) |*dst, src| dst.* += src;
        self.total += other.total;
    }

    pub fn percentile(self: *const LatencyDistribution, pct: u8) u64 {
        std.debug.assert(pct >= 1 and pct <= 100);
        if (self.total == 0) return 0;
        const target: u64 = @intCast((@as(u128, self.total) * pct + 99) / 100);
        var seen: u64 = 0;
        for (self.counts, 0..) |count, i| {
            seen += count;
            if (seen >= target) return upperBound(i);
        }
        return std.math.maxInt(u64);
    }

    fn index(ns: u64) usize {
        if (ns == 0) return 0;
        const exponent: usize = 63 - @clz(ns);
        const base = @as(u64, 1) << @intCast(exponent);
        const fraction = ns - base;
        // base is a power of two; extract the next four bits without wide division.
        const sub: usize = @intCast(if (exponent >= sub_bucket_bits)
            fraction >> @intCast(exponent - sub_bucket_bits)
        else
            fraction << @intCast(sub_bucket_bits - exponent));
        return exponent * sub_buckets + sub;
    }

    fn upperBound(i: usize) u64 {
        const exponent = i / sub_buckets;
        const sub = i % sub_buckets;
        const base = @as(u128, 1) << @intCast(exponent);
        const upper = base + ((@as(u128, sub + 1) * base + sub_buckets - 1) / sub_buckets) - 1;
        return @intCast(@min(upper, std.math.maxInt(u64)));
    }
};
