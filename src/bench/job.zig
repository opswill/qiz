// Benchmark query job construction, result types, and DNS COOKIE helpers.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const random = @import("../platform/compat/random.zig");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const bench_transport = @import("transport_pool.zig");
const workload = @import("workload.zig");

pub const CookieHexBuf = struct {
    buf: [80]u8 = undefined,
    len: u8 = 0,

    pub fn slice(self: *const CookieHexBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Job = struct {
    local: Options,
    packet: []u8,
    owned_packet: bool = true,
    owned_name: ?[]u8 = null,
    owned_cookie: ?[]u8 = null,
    token: u64,
    server_index: usize,
    worker_index: ?usize = null,

    pub fn deinit(self: *Job, allocator: std.mem.Allocator) void {
        if (self.owned_name) |name| allocator.free(name);
        if (self.owned_cookie) |cookie| allocator.free(cookie);
        if (self.owned_packet) allocator.free(self.packet);
    }
};

pub const Result = struct {
    err: ?anyerror = null,
    response: ?[]u8 = null,
    protocol: Protocol = .udp,
    server_index: usize = 0,
    retries: u16 = 0,
    ns: u128 = 0,
};

pub fn randomCookieHexInto(out: *CookieHexBuf) void {
    var bytes: [8]u8 = undefined;
    random.fill(&bytes);
    encodeHexInto(&bytes, out);
}

/// Extracts a valid RFC 7873 client+server COOKIE (16..=40 bytes) into a fixed hex buffer.
pub fn responseCookieHexInto(response: []const u8, out: *CookieHexBuf) bool {
    const data = (dns.edns.findOptionData(response, .COOKIE) catch return false) orelse return false;
    if (data.len < 16 or data.len > 40) return false;
    encodeHexInto(data, out);
    return true;
}

fn encodeHexInto(bytes: []const u8, out: *CookieHexBuf) void {
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out.buf[i * 2] = alphabet[b >> 4];
        out.buf[i * 2 + 1] = alphabet[b & 0x0f];
    }
    out.len = @intCast(bytes.len * 2);
}

pub fn build(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *bench_transport.Transport,
    opts: *const Options,
    queries: []const workload.QueryLine,
    phase_seed: u64,
    txid_counter: *u16,
    i: u64,
    token: u64,
    server_index: usize,
) !Job {
    return buildWithScratch(io, allocator, transport, opts, queries, phase_seed, txid_counter, i, token, server_index, null);
}

pub fn buildWithScratch(
    io: std.Io,
    allocator: std.mem.Allocator,
    transport: *bench_transport.Transport,
    opts: *const Options,
    queries: []const workload.QueryLine,
    phase_seed: u64,
    txid_counter: *u16,
    i: u64,
    token: u64,
    server_index: usize,
    packet_scratch: ?[]u8,
) !Job {
    var local = opts.*;
    var generated_name: ?[]u8 = null;
    var cookie: ?[]u8 = null;
    errdefer if (generated_name) |name| allocator.free(name);
    errdefer if (cookie) |value| allocator.free(value);
    if (queries.len > 0) {
        const q = workload.pickQuery(opts, queries, phase_seed, i);
        local.name = q.name;
        local.qtype = workload.pickType(opts, q.qtype, i);
        local.qclass = q.qclass;
    } else if (opts.bench_types.items.len != 0) {
        local.qtype = workload.pickType(opts, local.qtype, i);
    }
    if (opts.bench_random_label_len != 0) {
        var prng = std.Random.DefaultPrng.init(workload.mixSeed(phase_seed, token));
        var rng = prng.random();
        generated_name = try workload.randomLabelName(allocator, &rng, local.name.?, opts.bench_random_label_len);
        local.name = generated_name.?;
    }
    if (try transport.cookieForJob(io, allocator, server_index)) |value| {
        cookie = value;
        local.cookie = value;
    }

    var owned_packet = true;
    const packet = if (packet_scratch) |scratch|
        transport.packetForJobScratch(&local, scratch, txid_counter, &owned_packet) orelse try transport.packetForJob(io, allocator, &local, txid_counter, &owned_packet)
    else
        try transport.packetForJob(io, allocator, &local, txid_counter, &owned_packet);
    return .{
        .local = local,
        .packet = packet,
        .owned_packet = owned_packet,
        .owned_name = generated_name,
        .owned_cookie = cookie,
        .token = token,
        .server_index = server_index,
    };
}
