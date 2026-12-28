// Benchmark query workload template and randomization helpers.
const std = @import("std");
const Options = @import("../options.zig").Options;
const random = @import("../platform/compat/random.zig");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const request = @import("../query/request.zig");

pub const QueryLine = request.QueryLine;
pub const QueryFile = request.QueryFile;

pub fn randomLabelName(allocator: std.mem.Allocator, rng: *std.Random, base: []const u8, len: u8) ![]u8 {
    if (len == 0 or len > 63) return error.InvalidRandomLabelLength;
    const is_root = std.mem.eql(u8, base, ".");
    const total_len = @as(usize, len) + 1 + (if (is_root) @as(usize, 0) else base.len);
    const out = try allocator.alloc(u8, total_len);
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (out[0..len]) |*b| b.* = alphabet[rng.intRangeLessThan(usize, 0, alphabet.len)];
    out[len] = '.';
    if (!is_root) @memcpy(out[@as(usize, len) + 1 ..], base);
    return out;
}

// Types and classes have fixed wire widths, so only the longest name needs a full packet.
pub fn validateFile(allocator: std.mem.Allocator, opts: *const Options, queries: []const QueryLine) !void {
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    var longest: usize = 0;
    var probe = opts.*;
    for (queries) |line| {
        const ascii = try idn.toAscii(allocator, line.name);
        defer ascii.deinit(allocator);
        wire.clearRetainingCapacity();
        try dns.name.appendWire(&wire, allocator, ascii.text);
        if (wire.items.len > longest) {
            longest = wire.items.len;
            probe.name = line.name;
        }
    }
    var prng = std.Random.DefaultPrng.init(0);
    var rng = prng.random();
    const generated = if (opts.bench_random_label_len != 0)
        try randomLabelName(allocator, &rng, probe.name.?, opts.bench_random_label_len)
    else
        null;
    defer if (generated) |name| allocator.free(name);
    if (generated) |name| probe.name = name;
    allocator.free(try request.build(allocator, &probe));
}

pub fn pickQuery(opts: *const Options, queries: []const QueryLine, phase_seed: u64, i: u64) QueryLine {
    if (opts.bench_file_mode == .random) {
        // Separate row selection from the random label stream for the same request.
        var prng = std.Random.DefaultPrng.init(mixSeed(~phase_seed, i));
        return queries[prng.random().uintLessThan(usize, queries.len)];
    }
    const type_count = @max(@as(usize, 1), opts.bench_types.items.len);
    return queries[@intCast((i / type_count) % queries.len)];
}

pub fn pickType(opts: *const Options, fallback: u16, i: u64) u16 {
    if (opts.bench_types.items.len == 0) return fallback;
    return opts.bench_types.items[@intCast(i % opts.bench_types.items.len)];
}

pub fn seedValue(opts: *const Options) u64 {
    if (opts.bench_seed) |seed| return seed;
    var bytes: [8]u8 = undefined;
    random.fill(&bytes);
    return std.mem.readInt(u64, &bytes, .big);
}

/// SplitMix64 separates shuffle, warmup and measurement streams independently of scheduling.
pub fn mixSeed(seed: u64, stream: u64) u64 {
    var z = seed +% (stream +% 1) *% 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

pub fn shuffleQueries(rng: *std.Random, items: []QueryLine) void {
    var i = items.len;
    while (i > 1) {
        i -= 1;
        const j = rng.intRangeLessThan(usize, 0, i + 1);
        std.mem.swap(QueryLine, &items[i], &items[j]);
    }
}
