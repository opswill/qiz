// Runtime random-byte helpers backed by platform and BoringSSL sources.
const std = @import("std");
const bssl = @import("../bindings/boringssl.zig");

/// Fast global atomic counter for DNS transaction IDs.
/// Avoids calling the crypto RNG for every query in bench mode.
var fast_id_counter: std.atomic.Value(u16) = std.atomic.Value(u16).init(0);

pub fn fastU16() u16 {
    return fast_id_counter.fetchAdd(1, .monotonic);
}

pub fn u16Value() u16 {
    var bytes_buf: [2]u8 = undefined;
    fill(&bytes_buf);
    return std.mem.readInt(u16, &bytes_buf, .big);
}

pub fn fill(buf: []u8) void {
    if (buf.len == 0) return;
    if (bssl.RAND_bytes(buf.ptr, buf.len) != 1) @panic("secure random source unavailable");
}
