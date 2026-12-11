// QUIC stream state, write scheduling, and response ownership for DoQ and DoH3.
const std = @import("std");
const diag_types = @import("../../query_diagnostics.zig");

pub const Stream = struct {
    id: i64 = -1,
    h3_path: ?[]u8 = null,
    request: []u8 = &.{},
    written: usize = 0,
    write_blocked: bool = false,
    result_index: usize = 0,
    collected: bool = false,
    response: std.ArrayList(u8) = .empty,
    closed: bool = false,
    // In HTTP/3 mode, slot reuse waits until ngtcp2 also fires stream_close so
    // pending retransmissions never reference overwritten request buffers.
    transport_closed: bool = false,
    submitted: bool = false,
    h3_status: u16 = 0,
    h3_headers: diag_types.HttpInfo = .{},
    stream_error: bool = false,
    /// Admission timestamp, including any wait for stream credit.
    start_ns: u64 = 0,
    /// Per-stream completion timestamp; set when the response is fully received.
    end_ns: u64 = 0,

    pub fn deinit(self: *Stream, allocator: std.mem.Allocator) void {
        allocator.free(self.request);
        if (self.h3_path) |path| allocator.free(path);
        self.response.deinit(allocator);
        self.h3_headers.deinit(allocator);
    }
};

pub fn nextWritable(streams: []Stream, cursor: *usize) ?*Stream {
    while (cursor.* < streams.len) : (cursor.* += 1) {
        const stream = &streams[cursor.*];
        if (stream.id == -1 or stream.closed or stream.write_blocked or stream.written >= stream.request.len) continue;
        return stream;
    }
    cursor.* = 0;
    return null;
}

pub fn resetForNext(allocator: std.mem.Allocator, stream: *Stream) void {
    stream.response.clearRetainingCapacity();
    stream.h3_headers.deinit(allocator);
    stream.id = -1;
    stream.written = 0;
    stream.write_blocked = false;
    stream.result_index = 0;
    stream.closed = false;
    stream.transport_closed = false;
    stream.submitted = false;
    stream.h3_status = 0;
    stream.stream_error = false;
    stream.start_ns = 0;
    stream.end_ns = 0;
    stream.collected = false;
}

pub fn collectDoqResponses(allocator: std.mem.Allocator, streams: []Stream) ![][]u8 {
    const out = try allocator.alloc([]u8, streams.len);
    errdefer allocator.free(out);
    var owned: usize = 0;
    errdefer for (out[0..owned]) |item| allocator.free(item);
    for (streams, 0..) |*stream, i| {
        out[i] = try collectDoqResponse(allocator, stream);
        owned += 1;
    }
    return out;
}

pub fn collectDoqResponse(allocator: std.mem.Allocator, stream: *Stream) ![]u8 {
    if (!stream.closed or stream.stream_error) return error.QuicProtocolError;
    if (stream.response.items.len < 2) return error.EmptyResponse;
    const dns_len = std.mem.readInt(u16, stream.response.items[0..2], .big);
    if (dns_len == 0 or stream.response.items.len != @as(usize, dns_len) + 2) return error.QuicProtocolError;
    return allocator.dupe(u8, stream.response.items[2..]);
}

pub fn collectH3Responses(allocator: std.mem.Allocator, streams: []Stream) ![][]u8 {
    const out = try allocator.alloc([]u8, streams.len);
    errdefer allocator.free(out);
    var owned: usize = 0;
    errdefer for (out[0..owned]) |item| allocator.free(item);
    for (streams, 0..) |*stream, i| {
        out[i] = try collectH3Response(allocator, stream);
        owned += 1;
    }
    return out;
}

pub fn collectH3Response(allocator: std.mem.Allocator, stream: *Stream) ![]u8 {
    if (!stream.closed or stream.stream_error) return error.QuicProtocolError;
    if (stream.h3_status != 200) return error.HttpStatus;
    if (stream.response.items.len == 0) return error.EmptyResponse;
    return allocator.dupe(u8, stream.response.items);
}
