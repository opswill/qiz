// Minimal offline nghttp2 DoH2 server fixture over BoringSSL memory-BIO TLS.
const std = @import("std");
const net = @import("test_net");
const tls = @import("tls_fixture.zig");

const c = tls.c;

pub const ExpectedHeader = struct {
    name: []const u8,
    value: []const u8,
};

const StreamState = struct {
    allocator: std.mem.Allocator,
    method_get: bool = false,
    matched_headers: u32 = 0,
    path: std.ArrayListUnmanaged(u8) = .empty,
    body: std.ArrayListUnmanaged(u8) = .empty,
    response: []u8 = &.{},
    sent: usize = 0,

    fn deinit(self: *StreamState) void {
        self.path.deinit(self.allocator);
        self.body.deinit(self.allocator);
        if (self.response.len != 0) self.allocator.free(self.response);
    }
};

const SessionState = struct {
    allocator: std.mem.Allocator,
    expected_headers: []const ExpectedHeader = &.{},
    streams: std.AutoHashMapUnmanaged(i32, *StreamState) = .empty,
    served: usize = 0,
    err: ?anyerror = null,

    fn deinit(self: *SessionState) void {
        var it = self.streams.valueIterator();
        while (it.next()) |stream_ptr| {
            stream_ptr.*.deinit();
            self.allocator.destroy(stream_ptr.*);
        }
        self.streams.deinit(self.allocator);
    }

    fn getOrCreateStream(self: *SessionState, stream_id: i32) !*StreamState {
        if (self.streams.get(stream_id)) |existing| return existing;
        const stream = try self.allocator.create(StreamState);
        errdefer self.allocator.destroy(stream);
        stream.* = .{ .allocator = self.allocator };
        try self.streams.put(self.allocator, stream_id, stream);
        return stream;
    }
};

/// Serves HTTP/2 DoH requests (POST and GET) on an accepted TLS connection until the peer closes.
pub fn serveConnection(allocator: std.mem.Allocator, conn: *tls.Connection, expected_headers: []const ExpectedHeader) !usize {
    var callbacks: ?*c.nghttp2_session_callbacks = null;
    if (c.nghttp2_session_callbacks_new(&callbacks) != 0) return error.Http2FixtureInitFailed;
    defer c.nghttp2_session_callbacks_del(callbacks);

    c.nghttp2_session_callbacks_set_on_header_callback(callbacks, onHeader);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, onDataChunk);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, onFrameRecv);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, onStreamClose);

    var state: SessionState = .{ .allocator = allocator, .expected_headers = expected_headers };
    defer state.deinit();

    var session: ?*c.nghttp2_session = null;
    if (c.nghttp2_session_server_new(&session, callbacks, &state) != 0 or session == null) return error.Http2FixtureInitFailed;
    defer c.nghttp2_session_del(session);

    const settings = [_]c.nghttp2_settings_entry{
        .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = 128 },
    };
    if (c.nghttp2_submit_settings(session, c.NGHTTP2_FLAG_NONE, &settings, settings.len) != 0) return error.Http2FixtureInitFailed;
    try flushSession(conn, session.?);

    var buf: [16384]u8 = undefined;
    while (c.nghttp2_session_want_read(session) != 0 or c.nghttp2_session_want_write(session) != 0) {
        flushSession(conn, session.?) catch |err| {
            if (state.served > 0 and (err == error.TlsIoFailed or net.isPeerGone(err))) break;
            return err;
        };
        if (c.nghttp2_session_want_read(session) == 0) break;
        const n = conn.readSome(&buf) catch |err| {
            if (err == error.TlsIoFailed or net.isPeerGone(err)) break;
            return err;
        };
        if (n == 0) break;
        const consumed = c.nghttp2_session_mem_recv(session, &buf, n);
        if (consumed < 0) return state.err orelse error.Http2FixtureProtocolError;
        if (state.err) |err| return err;
        flushSession(conn, session.?) catch |err| {
            if (state.served > 0 and (err == error.TlsIoFailed or net.isPeerGone(err))) break;
            return err;
        };
    }
    return state.served;
}

fn flushSession(conn: *tls.Connection, session: *c.nghttp2_session) !void {
    while (c.nghttp2_session_want_write(session) != 0) {
        var data: [*c]const u8 = null;
        const n = c.nghttp2_session_mem_send(session, &data);
        if (n < 0) return error.Http2FixtureProtocolError;
        if (n == 0) break;
        try conn.writeAll(data[0..@intCast(n)]);
    }
}

fn onHeader(
    _: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    name: [*c]const u8,
    namelen: usize,
    value: [*c]const u8,
    valuelen: usize,
    _: u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (frame == null or frame.*.hd.type != c.NGHTTP2_HEADERS) return 0;
    const state: *SessionState = @ptrCast(@alignCast(user_data.?));
    const stream = state.getOrCreateStream(frame.*.hd.stream_id) catch |err| {
        state.err = err;
        return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    };
    const key = name[0..namelen];
    const val = value[0..valuelen];
    if (std.mem.eql(u8, key, ":method")) {
        stream.method_get = std.mem.eql(u8, val, "GET");
    } else if (std.mem.eql(u8, key, ":path")) {
        stream.path.clearRetainingCapacity();
        stream.path.appendSlice(state.allocator, val) catch |err| {
            state.err = err;
            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        };
    } else {
        for (state.expected_headers, 0..) |expected, idx| {
            if (idx < 32 and std.mem.eql(u8, key, expected.name) and std.mem.eql(u8, val, expected.value)) {
                stream.matched_headers |= @as(u32, 1) << @intCast(idx);
            }
        }
    }
    return 0;
}

fn onDataChunk(
    _: ?*c.nghttp2_session,
    _: u8,
    stream_id: i32,
    data: [*c]const u8,
    len: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    const state: *SessionState = @ptrCast(@alignCast(user_data.?));
    const stream = state.getOrCreateStream(stream_id) catch |err| {
        state.err = err;
        return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    };
    stream.body.appendSlice(state.allocator, data[0..len]) catch |err| {
        state.err = err;
        return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    };
    return 0;
}

fn onFrameRecv(
    session: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (frame == null) return 0;
    const hd = frame.*.hd;
    if ((hd.type != c.NGHTTP2_HEADERS and hd.type != c.NGHTTP2_DATA) or (hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0) {
        return 0;
    }
    const state: *SessionState = @ptrCast(@alignCast(user_data.?));
    const stream = state.streams.get(hd.stream_id) orelse return 0;
    submitDnsResponse(session.?, state, hd.stream_id, stream) catch |err| {
        state.err = err;
        return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    };
    return 0;
}

fn onStreamClose(
    _: ?*c.nghttp2_session,
    stream_id: i32,
    _: u32,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    const state: *SessionState = @ptrCast(@alignCast(user_data.?));
    if (state.streams.fetchRemove(stream_id)) |kv| {
        kv.value.deinit();
        state.allocator.destroy(kv.value);
    }
    return 0;
}

fn submitDnsResponse(session: *c.nghttp2_session, state: *SessionState, stream_id: i32, stream: *StreamState) !void {
    const required_mask: u32 = if (state.expected_headers.len == 0) 0 else (@as(u32, 1) << @intCast(state.expected_headers.len)) - 1;
    if ((stream.matched_headers & required_mask) != required_mask) return error.MissingExpectedHeader;

    const query_wire: []u8 = if (stream.method_get) blk: {
        const marker = "dns=";
        const pos = std.mem.indexOf(u8, stream.path.items, marker) orelse return error.MissingDnsQueryParam;
        const encoded_raw = stream.path.items[pos + marker.len ..];
        const amp = std.mem.indexOfScalar(u8, encoded_raw, '&') orelse encoded_raw.len;
        const encoded = encoded_raw[0..amp];
        const decoded_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded);
        const decoded = try state.allocator.alloc(u8, decoded_len);
        errdefer state.allocator.free(decoded);
        try std.base64.url_safe_no_pad.Decoder.decode(decoded, encoded);
        break :blk decoded;
    } else try state.allocator.dupe(u8, stream.body.items);
    errdefer state.allocator.free(query_wire);

    if (query_wire.len < 12) return error.InvalidDnsLength;
    query_wire[2] |= 0x80; // Set QR=1 response bit.
    stream.response = query_wire;
    stream.sent = 0;
    state.served += 1;

    var len_buf: [20]u8 = undefined;
    const content_len = try std.fmt.bufPrint(&len_buf, "{d}", .{stream.response.len});
    var headers = [_]c.nghttp2_nv{
        nv(":status", "200"),
        nv("content-type", "application/dns-message"),
        nv("content-length", content_len),
    };
    var provider: c.nghttp2_data_provider = .{
        .source = .{ .ptr = stream },
        .read_callback = readResponseBody,
    };
    if (c.nghttp2_submit_response(session, stream_id, &headers, headers.len, &provider) != 0) {
        return error.Http2FixtureProtocolError;
    }
}

fn readResponseBody(
    _: ?*c.nghttp2_session,
    _: i32,
    buf: [*c]u8,
    len: usize,
    data_flags: [*c]u32,
    source: [*c]c.nghttp2_data_source,
    _: ?*anyopaque,
) callconv(.c) isize {
    const stream: *StreamState = @ptrCast(@alignCast(source.*.ptr.?));
    const remaining = stream.response.len - stream.sent;
    const n = @min(len, remaining);
    if (n != 0) {
        @memcpy(buf[0..n], stream.response[stream.sent..][0..n]);
        stream.sent += n;
    }
    if (stream.sent == stream.response.len) {
        data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
    }
    return @intCast(n);
}

fn nv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}
