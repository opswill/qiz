// HTTP/3 session setup, request submission, and nghttp3 callbacks over QUIC.
const std = @import("std");
const quic = @import("../../platform/bindings/quic.zig");
const quic_stream = @import("stream.zig");
const random = @import("../../platform/compat/random.zig");

const c = quic.raw;
const Stream = quic_stream.Stream;
const max_dns_message_len = std.math.maxInt(u16);

pub fn initSession(comptime Client: type, client: *Client) !void {
    const Callbacks = makeCallbacks(Client);
    var callbacks: c.nghttp3_callbacks = std.mem.zeroes(c.nghttp3_callbacks);
    callbacks.stream_close2 = Callbacks.streamClose;
    callbacks.recv_data = Callbacks.recvData;
    callbacks.deferred_consume = Callbacks.deferredConsume;
    callbacks.recv_header = Callbacks.recvHeader;
    callbacks.stop_sending = Callbacks.stopSending;
    callbacks.reset_stream = Callbacks.resetStream;
    callbacks.rand = randCb;

    var settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;

    var h3: ?*c.nghttp3_conn = null;
    if (c.nghttp3_conn_client_new(&h3, &callbacks, &settings, null, client) != 0 or h3 == null) return error.QuicProtocolError;
    errdefer c.nghttp3_conn_del(h3);

    var ctrl: i64 = 0;
    var qenc: i64 = 0;
    var qdec: i64 = 0;
    if (c.ngtcp2_conn_open_uni_stream(client.conn, &ctrl, null) != 0) return error.QuicProtocolError;
    if (c.nghttp3_conn_bind_control_stream(h3, ctrl) != 0) return error.QuicProtocolError;
    if (c.ngtcp2_conn_open_uni_stream(client.conn, &qenc, null) != 0) return error.QuicProtocolError;
    if (c.ngtcp2_conn_open_uni_stream(client.conn, &qdec, null) != 0) return error.QuicProtocolError;
    if (c.nghttp3_conn_bind_qpack_streams(h3, qenc, qdec) != 0) return error.QuicProtocolError;
    client.h3 = h3;
}

pub fn submitRequests(comptime Client: type, client: *Client) !void {
    const h3 = client.h3 orelse return;
    var has_pending = false;
    for (client.streams) |stream| {
        if (!stream.submitted and stream.id != -1) {
            has_pending = true;
            break;
        }
    }
    if (!has_pending) return;

    const Callbacks = makeCallbacks(Client);
    const custom = client.h3_headers;
    const base_len: usize = if (client.h3_get) 5 else 7;
    const total_len = base_len + custom.len;
    var stack_nva: [24]c.nghttp3_nv = undefined;
    const heap_nva: ?[]c.nghttp3_nv = if (total_len > stack_nva.len) try client.allocator.alloc(c.nghttp3_nv, total_len) else null;
    defer if (heap_nva) |buf| client.allocator.free(buf);
    const nva = if (heap_nva) |buf| buf else stack_nva[0..total_len];

    if (client.h3_get) {
        nva[0] = nv(":method", "GET");
        nva[1] = nv(":scheme", "https");
        nva[2] = nv(":authority", client.h3_authority.?);
        nva[4] = nv("accept", "application/dns-message");
        for (custom, 0..) |hdr, idx| nva[5 + idx] = nv(hdr.name, hdr.value);
    } else {
        nva[0] = nv(":method", "POST");
        nva[1] = nv(":scheme", "https");
        nva[2] = nv(":authority", client.h3_authority.?);
        nva[3] = nv(":path", client.h3_post_path.?);
        nva[4] = nv("content-type", "application/dns-message");
        nva[5] = nv("accept", "application/dns-message");
        for (custom, 0..) |hdr, idx| nva[7 + idx] = nv(hdr.name, hdr.value);
    }

    for (client.streams) |*stream| {
        if (stream.submitted or stream.id == -1) continue;
        if (client.h3_get) {
            nva[3] = nv(":path", stream.h3_path.?);
            if (c.nghttp3_conn_submit_request(h3, stream.id, nva.ptr, nva.len, null, stream) != 0) return error.QuicProtocolError;
        } else {
            var len_buf: [20]u8 = undefined;
            const len = try std.mem.print(&len_buf, "{d}", .{stream.request.len});
            var dr = c.nghttp3_data_reader{ .read_data = Callbacks.readData };
            nva[6] = nv("content-length", len);
            if (c.nghttp3_conn_submit_request(h3, stream.id, nva.ptr, nva.len, &dr, stream) != 0) return error.QuicProtocolError;
        }
        stream.submitted = true;
    }
}

pub fn nv(name: []const u8, value: []const u8) c.nghttp3_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP3_NV_FLAG_NONE,
    };
}

fn makeCallbacks(comptime Client: type) type {
    return struct {
        fn recvData(conn: ?*c.nghttp3_conn, stream_id: i64, data: [*c]const u8, datalen: usize, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const payload = payloadSlice(data, datalen) orelse return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const stream: *Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id) orelse return 0;
            _ = c.ngtcp2_conn_extend_max_stream_offset(client.conn, stream_id, datalen);
            _ = c.ngtcp2_conn_extend_max_offset(client.conn, datalen);
            if (payload.len > max_dns_message_len or stream.response.items.len > max_dns_message_len - payload.len) return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            stream.response.appendSlice(client.allocator, payload) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            return 0;
        }

        fn deferredConsume(conn: ?*c.nghttp3_conn, stream_id: i64, consumed: usize, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            _ = c.ngtcp2_conn_extend_max_stream_offset(client.conn, stream_id, consumed);
            _ = c.ngtcp2_conn_extend_max_offset(client.conn, consumed);
            return 0;
        }

        fn recvHeader(conn: ?*c.nghttp3_conn, stream_id: i64, token: i32, name: ?*c.nghttp3_rcbuf, value: ?*c.nghttp3_rcbuf, flags: u8, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = flags;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const stream: *Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id) orelse return 0;
            if (value == null) return 0;
            const v = c.nghttp3_rcbuf_get_buf(value);
            if (token == c.NGHTTP3_QPACK_TOKEN__STATUS) {
                if (v.len == 3) {
                    stream.h3_status = std.fmt.parseInt(u16, v.base[0..v.len], 10) catch 0;
                }
                return 0;
            }
            if (!client.capture_h3_headers or name == null) return 0;
            const n = c.nghttp3_rcbuf_get_buf(name);
            if (n.len == 0 or n.base == null or (v.len != 0 and v.base == null)) return 0;
            const name_slice = n.base[0..n.len];
            const value_slice = if (v.len == 0) "" else v.base[0..v.len];
            stream.h3_headers.recordHeader(client.allocator, name_slice, value_slice) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            return 0;
        }

        fn streamClose(conn: ?*c.nghttp3_conn, flags: u32, stream_id: i64, rx_app_error_code: u64, tx_app_error_code: u64, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const stream: *Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id) orelse return 0;
            const rx_err = (flags & c.NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET) != 0 and rx_app_error_code != c.NGHTTP3_H3_NO_ERROR;
            const tx_err = (flags & c.NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET) != 0 and tx_app_error_code != c.NGHTTP3_H3_NO_ERROR;
            stream.stream_error = rx_err or tx_err;
            client.markStreamClosed(stream);
            return 0;
        }

        fn stopSending(conn: ?*c.nghttp3_conn, stream_id: i64, app_error_code: u64, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const rv = c.ngtcp2_conn_shutdown_stream_read(client.conn, 0, stream_id, app_error_code);
            if (rv != 0 and rv != c.NGTCP2_ERR_STREAM_NOT_FOUND) return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            return 0;
        }

        fn resetStream(conn: ?*c.nghttp3_conn, stream_id: i64, app_error_code: u64, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const rv = c.ngtcp2_conn_shutdown_stream_write(client.conn, 0, stream_id, app_error_code);
            if (rv != 0 and rv != c.NGTCP2_ERR_STREAM_NOT_FOUND) return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            return 0;
        }

        fn readData(conn: ?*c.nghttp3_conn, stream_id: i64, vec: [*c]c.nghttp3_vec, veccnt: usize, pflags: [*c]u32, conn_user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) isize {
            _ = conn;
            const client: *Client = @ptrCast(@alignCast(conn_user_data.?));
            const stream: *Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id) orelse return c.NGHTTP3_ERR_CALLBACK_FAILURE;
            if (veccnt == 0) return 0;
            vec[0] = .{ .base = stream.request.ptr, .len = stream.request.len };
            pflags.* |= c.NGHTTP3_DATA_FLAG_EOF;
            return 1;
        }
    };
}

fn randCb(dest: [*c]u8, destlen: usize) callconv(.c) void {
    random.fill(dest[0..destlen]);
}

fn payloadSlice(data: [*c]const u8, datalen: usize) ?[]const u8 {
    if (datalen == 0) return &.{};
    if (data == null) return null;
    return data[0..datalen];
}
