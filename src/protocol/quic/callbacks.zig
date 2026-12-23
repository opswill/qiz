// ngtcp2 C callback handlers for shared DoQ and DoH3 QUIC connections.
const std = @import("std");
const quic = @import("../../platform/bindings/quic.zig");
const quic_h3 = @import("h3.zig");
const quic_stream = @import("stream.zig");
const quic_tls = @import("tls.zig");
const random = @import("../../platform/compat/random.zig");

const c = quic.raw;
const Stream = quic_stream.Stream;
const max_dns_message_len = std.math.maxInt(u16);
const max_doq_response_len = max_dns_message_len + 2;

pub fn make(comptime Client: type) type {
    return struct {
        pub fn initCallbacks() c.ngtcp2_callbacks {
            var callbacks: c.ngtcp2_callbacks = std.mem.zeroes(c.ngtcp2_callbacks);
            callbacks.client_initial = c.ngtcp2_crypto_client_initial_cb;
            callbacks.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
            callbacks.encrypt = c.ngtcp2_crypto_encrypt_cb;
            callbacks.decrypt = c.ngtcp2_crypto_decrypt_cb;
            callbacks.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
            callbacks.recv_stream_data = recvStreamData;
            callbacks.acked_stream_data_offset = ackedStreamDataOffset;
            callbacks.stream_close2 = streamClose;
            callbacks.stream_reset = streamReset;
            callbacks.stream_stop_sending = streamStopSending;
            callbacks.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
            callbacks.extend_max_local_streams_bidi = extendMaxLocalStreamsBidi;
            callbacks.rand = rand;
            callbacks.update_key = c.ngtcp2_crypto_update_key_cb;
            callbacks.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
            callbacks.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
            callbacks.version_negotiation = c.ngtcp2_crypto_version_negotiation_cb;
            callbacks.extend_max_stream_data = extendMaxStreamData;
            callbacks.get_new_connection_id2 = getNewConnectionId;
            callbacks.get_path_challenge_data2 = c.ngtcp2_crypto_get_path_challenge_data2_cb;
            callbacks.recv_rx_key = recvRxKey;
            return callbacks;
        }

        pub fn getConn(conn_ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
            const client: *Client = @ptrCast(@alignCast(conn_ref.*.user_data.?));
            return client.conn;
        }

        fn rand(dest: [*c]u8, destlen: usize, rand_ctx: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
            _ = rand_ctx;
            random.fill(dest[0..destlen]);
        }

        fn getNewConnectionId(conn: ?*c.ngtcp2_conn, cid: [*c]c.ngtcp2_cid, token: [*c]c.ngtcp2_stateless_reset_token, cidlen: usize, user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = user_data;
            random.fill(cid.*.data[0..cidlen]);
            cid.*.datalen = cidlen;
            random.fill(token.*.data[0..]);
            return 0;
        }

        fn recvStreamData(conn: ?*c.ngtcp2_conn, flags: u32, stream_id: i64, offset: u64, data: [*c]const u8, datalen: usize, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = offset;
            const payload = payloadSlice(data, datalen) orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (client.mode == .h3) {
                const h3 = client.h3 orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
                const consumed = c.nghttp3_conn_read_stream2(h3, stream_id, payload.ptr, payload.len, if ((flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) 1 else 0, Client.timestamp());
                if (consumed < 0) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                _ = c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, @intCast(consumed));
                _ = c.ngtcp2_conn_extend_max_offset(conn, @intCast(consumed));
                return 0;
            }
            const stream: *Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id) orelse return 0;
            if (payload.len > max_doq_response_len or stream.response.items.len > max_doq_response_len - payload.len) return c.NGTCP2_ERR_CALLBACK_FAILURE;
            stream.response.appendSlice(client.allocator, payload) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            _ = c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            _ = c.ngtcp2_conn_extend_max_offset(conn, datalen);
            return 0;
        }

        fn streamClose(conn: ?*c.ngtcp2_conn, flags: u32, stream_id: i64, rx_app_error_code: u64, tx_app_error_code: u64, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            const maybe_stream: ?*Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id);
            if (maybe_stream) |stream| stream.transport_closed = true;
            const rx_set = (flags & c.NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0;
            const tx_set = (flags & c.NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) != 0;
            if (client.mode == .h3) {
                if (client.h3) |h3| {
                    var h3_flags: u32 = c.NGHTTP3_STREAM_CLOSE_FLAG_NONE;
                    if (rx_set) h3_flags |= c.NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
                    if (tx_set) h3_flags |= c.NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
                    const rv = c.nghttp3_conn_close_stream2(
                        h3,
                        h3_flags,
                        stream_id,
                        if (rx_set) rx_app_error_code else 0,
                        if (tx_set) tx_app_error_code else 0,
                    );
                    if (rv != 0 and rv != c.NGHTTP3_ERR_STREAM_NOT_FOUND) {
                        if (c.nghttp3_err_is_fatal(rv) != 0) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                return 0;
            }
            const stream = maybe_stream orelse return 0;
            if ((rx_set and rx_app_error_code != 0) or (tx_set and tx_app_error_code != 0)) {
                stream.stream_error = true;
            }
            client.markStreamClosed(stream);
            return 0;
        }

        fn streamReset(conn: ?*c.ngtcp2_conn, stream_id: i64, final_size: u64, app_error_code: u64, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = final_size;
            _ = app_error_code;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (client.mode == .h3) {
                if (client.h3) |h3| {
                    const rv = c.nghttp3_conn_shutdown_stream_read(h3, stream_id);
                    if (rv != 0 and rv != c.NGHTTP3_ERR_STREAM_NOT_FOUND) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                }
                return 0;
            }
            const maybe_stream: ?*Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id);
            if (maybe_stream) |stream| stream.stream_error = true;
            return 0;
        }

        fn streamStopSending(conn: ?*c.ngtcp2_conn, stream_id: i64, app_error_code: u64, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = app_error_code;
            _ = stream_user_data;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (client.mode == .h3) {
                if (client.h3) |h3| {
                    c.nghttp3_conn_shutdown_stream_write(h3, stream_id);
                }
            }
            return 0;
        }

        fn extendMaxLocalStreamsBidi(conn: ?*c.ngtcp2_conn, max_streams: u64, user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = max_streams;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            client.openPendingStreams() catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            return 0;
        }

        fn ackedStreamDataOffset(conn: ?*c.ngtcp2_conn, stream_id: i64, offset: u64, datalen: u64, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = offset;
            _ = stream_user_data;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (client.mode == .h3 and client.h3 != null) {
                if (c.nghttp3_conn_add_ack_offset(client.h3, stream_id, datalen) != 0) return c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
            return 0;
        }

        fn extendMaxStreamData(conn: ?*c.ngtcp2_conn, stream_id: i64, max_data: u64, user_data: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            _ = max_data;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (client.mode == .h3 and client.h3 != null) {
                const rv = c.nghttp3_conn_unblock_stream(client.h3, stream_id);
                if (rv != 0 and rv != c.NGHTTP3_ERR_STREAM_NOT_FOUND) return c.NGTCP2_ERR_CALLBACK_FAILURE;
                return 0;
            }
            const stream: ?*Stream = if (stream_user_data) |ptr| @ptrCast(@alignCast(ptr)) else client.findStream(stream_id);
            if (stream) |s| {
                s.write_blocked = false;
                client.doq_write_cursor = 0;
            }
            return 0;
        }

        fn recvRxKey(conn: ?*c.ngtcp2_conn, level: c.ngtcp2_encryption_level, user_data: ?*anyopaque) callconv(.c) c_int {
            _ = conn;
            const client: *Client = @ptrCast(@alignCast(user_data.?));
            if (level != c.NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
            if (client.handshake_done_ns == 0) client.handshake_done_ns = Client.timestamp();
            if (client.ssl) |ssl| {
                quic_tls.requireSelectedAlpn(ssl, client.expected_alpn) catch {
                    client.alpn_mismatch = true;
                    return c.NGTCP2_ERR_CALLBACK_FAILURE;
                };
            }
            if (client.mode != .h3 or client.h3 != null) return 0;
            quic_h3.initSession(Client, client) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
            return 0;
        }
    };
}

fn payloadSlice(data: [*c]const u8, datalen: usize) ?[]const u8 {
    if (datalen == 0) return &.{};
    if (data == null) return null;
    return data[0..datalen];
}
