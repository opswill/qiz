// Cross-platform offline DoQ and DoH3 QUIC server fixture built on ngtcp2, nghttp3, and BoringSSL.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("test_net");
const tls = @import("tls_fixture.zig");

const c = tls.c;
const io = std.testing.io;

pub const Mode = enum {
    doq,
    h3,
};

pub const ExpectedHeader = struct {
    name: []const u8,
    value: []const u8,
};

const SockaddrIn = extern struct {
    bytes: [16]u8 align(4),

    fn ipv4Loopback(port: u16) SockaddrIn {
        var bytes: [16]u8 = @splat(0);
        const is_bsd_len = switch (builtin.target.os.tag) {
            .macos, .ios, .tvos, .watchos, .visionos, .freebsd, .netbsd, .openbsd, .dragonfly => true,
            else => false,
        };
        if (is_bsd_len) {
            bytes[0] = 16;
            bytes[1] = 2; // AF_INET
        } else {
            std.mem.writeInt(u16, bytes[0..2], 2, .little); // AF_INET
        }
        std.mem.writeInt(u16, bytes[2..4], port, .big);
        bytes[4] = 127;
        bytes[5] = 0;
        bytes[6] = 0;
        bytes[7] = 1;
        return .{ .bytes = bytes };
    }
};

const StreamData = struct {
    allocator: std.mem.Allocator,
    method_get: bool = false,
    matched_headers: u32 = 0,
    path: std.ArrayListUnmanaged(u8) = .empty,
    req: std.ArrayListUnmanaged(u8) = .empty,
    resp: []u8 = &.{},
    written: usize = 0,
    ready: bool = false,
    done: bool = false,

    fn deinit(self: *StreamData) void {
        self.path.deinit(self.allocator);
        self.req.deinit(self.allocator);
        if (self.resp.len != 0) self.allocator.free(self.resp);
    }
};

const PeerConn = struct {
    allocator: std.mem.Allocator,
    server: *Server,
    remote_addr: std.Io.net.IpAddress,
    remote_port: u16,
    local_sa: SockaddrIn,
    remote_sa: SockaddrIn,
    ssl: ?*c.SSL = null,
    conn: ?*c.ngtcp2_conn = null,
    h3: ?*c.nghttp3_conn = null,
    conn_ref: c.ngtcp2_crypto_conn_ref = undefined,
    streams: std.AutoHashMapUnmanaged(i64, *StreamData) = .empty,
    closed: bool = false,

    fn create(
        allocator: std.mem.Allocator,
        server: *Server,
        remote_addr: std.Io.net.IpAddress,
        version: u32,
        client_scid: c.ngtcp2_cid,
        odcid: c.ngtcp2_cid,
    ) !*PeerConn {
        const peer = try allocator.create(PeerConn);
        errdefer allocator.destroy(peer);
        peer.* = .{
            .allocator = allocator,
            .server = server,
            .remote_addr = remote_addr,
            .remote_port = remote_addr.getPort(),
            .local_sa = SockaddrIn.ipv4Loopback(server.port),
            .remote_sa = SockaddrIn.ipv4Loopback(remote_addr.getPort()),
        };
        errdefer peer.deinit();

        peer.conn_ref = .{ .get_conn = getConnCb, .user_data = peer };
        const ssl = c.SSL_new(server.fixture.ctx) orelse return error.TlsContextFailed;
        peer.ssl = ssl;
        c.SSL_set_accept_state(ssl);
        _ = c.SSL_set_app_data(ssl, &peer.conn_ref);

        var path: c.ngtcp2_path = .{
            .local = .{ .addr = @ptrCast(&peer.local_sa), .addrlen = @sizeOf(SockaddrIn) },
            .remote = .{ .addr = @ptrCast(&peer.remote_sa), .addrlen = @sizeOf(SockaddrIn) },
            .user_data = null,
        };

        var callbacks: c.ngtcp2_callbacks = std.mem.zeroes(c.ngtcp2_callbacks);
        callbacks.recv_client_initial = c.ngtcp2_crypto_recv_client_initial_cb;
        callbacks.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
        callbacks.encrypt = c.ngtcp2_crypto_encrypt_cb;
        callbacks.decrypt = c.ngtcp2_crypto_decrypt_cb;
        callbacks.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
        callbacks.recv_stream_data = recvStreamDataCb;
        callbacks.acked_stream_data_offset = ackedStreamDataOffsetCb;
        callbacks.stream_close = streamCloseCb;
        callbacks.stream_reset = streamResetCb;
        callbacks.stream_stop_sending = streamStopSendingCb;
        callbacks.rand = randCb;
        callbacks.get_new_connection_id2 = getNewConnectionIdCb;
        callbacks.update_key = c.ngtcp2_crypto_update_key_cb;
        callbacks.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        callbacks.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        callbacks.get_path_challenge_data2 = c.ngtcp2_crypto_get_path_challenge_data2_cb;
        callbacks.extend_max_stream_data = extendMaxStreamDataCb;
        callbacks.recv_rx_key = recvRxKeyCb;

        var scid: c.ngtcp2_cid = undefined;
        scid.datalen = 8;
        io.random(scid.data[0..scid.datalen]);

        var settings: c.ngtcp2_settings = undefined;
        c.ngtcp2_settings_default(&settings);
        settings.initial_ts = timestamp();
        settings.max_window = 16 * 1024 * 1024;

        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_transport_params_default(&params);
        params.original_dcid = odcid;
        params.original_dcid_present = 1;
        params.initial_max_streams_bidi = 128;
        params.initial_max_streams_uni = 3;
        params.initial_max_stream_data_bidi_local = 256 * 1024;
        params.initial_max_stream_data_bidi_remote = 256 * 1024;
        params.initial_max_stream_data_uni = 256 * 1024;
        params.initial_max_data = 4 * 1024 * 1024;
        params.max_idle_timeout = 10 * std.time.ns_per_s;
        params.max_udp_payload_size = 4096;

        var conn: ?*c.ngtcp2_conn = null;
        if (c.ngtcp2_conn_server_new(&conn, &client_scid, &scid, &path, version, &callbacks, &settings, &params, null, peer) != 0 or conn == null) {
            return error.QuicServerInitFailed;
        }
        peer.conn = conn;
        c.ngtcp2_conn_set_tls_native_handle(conn, ssl);
        return peer;
    }

    fn deinit(self: *PeerConn) void {
        if (self.h3) |h3| c.nghttp3_conn_del(h3);
        if (self.conn) |conn| c.ngtcp2_conn_del(conn);
        if (self.ssl) |ssl| c.SSL_free(ssl);
        var it = self.streams.valueIterator();
        while (it.next()) |s| {
            s.*.deinit();
            self.allocator.destroy(s.*);
        }
        self.streams.deinit(self.allocator);
    }

    fn getOrCreateStream(self: *PeerConn, stream_id: i64) !*StreamData {
        if (self.streams.get(stream_id)) |existing| return existing;
        const stream = try self.allocator.create(StreamData);
        errdefer self.allocator.destroy(stream);
        stream.* = .{ .allocator = self.allocator };
        try self.streams.put(self.allocator, stream_id, stream);
        return stream;
    }

    fn initH3(self: *PeerConn) !void {
        if (self.h3 != null) return;
        var callbacks: c.nghttp3_callbacks = std.mem.zeroes(c.nghttp3_callbacks);
        callbacks.recv_header = h3RecvHeaderCb;
        callbacks.recv_data = h3RecvDataCb;
        callbacks.deferred_consume = h3DeferredConsumeCb;
        callbacks.end_stream = h3EndStreamCb;
        callbacks.stream_close = h3StreamCloseCb;
        callbacks.stop_sending = h3StopSendingCb;
        callbacks.reset_stream = h3ResetStreamCb;
        callbacks.rand = h3RandCb;

        var settings: c.nghttp3_settings = undefined;
        c.nghttp3_settings_default(&settings);
        settings.qpack_max_dtable_capacity = 4096;
        settings.qpack_blocked_streams = 100;

        var h3: ?*c.nghttp3_conn = null;
        if (c.nghttp3_conn_server_new(&h3, &callbacks, &settings, null, self) != 0 or h3 == null) {
            return error.QuicServerInitFailed;
        }
        errdefer c.nghttp3_conn_del(h3);

        var ctrl: i64 = 0;
        var qenc: i64 = 0;
        var qdec: i64 = 0;
        if (c.ngtcp2_conn_open_uni_stream(self.conn, &ctrl, null) != 0) return error.QuicServerInitFailed;
        if (c.nghttp3_conn_bind_control_stream(h3, ctrl) != 0) return error.QuicServerInitFailed;
        if (c.ngtcp2_conn_open_uni_stream(self.conn, &qenc, null) != 0) return error.QuicServerInitFailed;
        if (c.ngtcp2_conn_open_uni_stream(self.conn, &qdec, null) != 0) return error.QuicServerInitFailed;
        if (c.nghttp3_conn_bind_qpack_streams(h3, qenc, qdec) != 0) return error.QuicServerInitFailed;
        self.h3 = h3;
    }

    fn readPacket(self: *PeerConn, data: []const u8) void {
        var path: c.ngtcp2_path = .{
            .local = .{ .addr = @ptrCast(&self.local_sa), .addrlen = @sizeOf(SockaddrIn) },
            .remote = .{ .addr = @ptrCast(&self.remote_sa), .addrlen = @sizeOf(SockaddrIn) },
            .user_data = null,
        };
        var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
        const rv = c.ngtcp2_conn_read_pkt(self.conn, &path, &pi, data.ptr, data.len, timestamp());
        if (rv != 0) {
            self.writeConnectionClose(rv);
            self.closed = true;
        }
    }

    fn writeConnectionClose(self: *PeerConn, err_code: c_int) void {
        const conn = self.conn orelse return;
        var ccerr: c.ngtcp2_ccerr = undefined;
        c.ngtcp2_ccerr_default(&ccerr);
        if (err_code == c.NGTCP2_ERR_CRYPTO) {
            const alert = c.ngtcp2_conn_get_tls_alert(conn);
            c.ngtcp2_ccerr_set_tls_alert(&ccerr, alert, null, 0);
        } else {
            c.ngtcp2_ccerr_set_liberr(&ccerr, err_code, null, 0);
        }
        var ps_local: [16]u8 align(4) = @splat(0);
        var ps_remote: [16]u8 align(4) = @splat(0);
        var path: c.ngtcp2_path = .{
            .local = .{ .addr = @ptrCast(&ps_local), .addrlen = 0 },
            .remote = .{ .addr = @ptrCast(&ps_remote), .addrlen = 0 },
            .user_data = null,
        };
        var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
        var buf: [1280]u8 = undefined;
        const n = c.ngtcp2_conn_write_connection_close(conn, &path, &pi, &buf, buf.len, &ccerr, timestamp());
        if (n > 0) {
            self.server.socket.send(io, &self.remote_addr, buf[0..@intCast(n)]) catch {};
        }
    }

    fn writePackets(self: *PeerConn) void {
        if (self.closed) return;
        var out_buf: [1452]u8 = undefined;
        var ps_local: [16]u8 align(4) = @splat(0);
        var ps_remote: [16]u8 align(4) = @splat(0);
        var path: c.ngtcp2_path = .{
            .local = .{ .addr = @ptrCast(&ps_local), .addrlen = 0 },
            .remote = .{ .addr = @ptrCast(&ps_remote), .addrlen = 0 },
            .user_data = null,
        };
        var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
        const ts = timestamp();
        var sent_any = false;
        defer if (sent_any) c.ngtcp2_conn_update_pkt_tx_time(self.conn, ts);

        while (true) {
            var stream_id: i64 = -1;
            var fin: c_int = 0;
            var datav: c.ngtcp2_vec = .{ .base = null, .len = 0 };
            var h3v: [16]c.nghttp3_vec = undefined;
            var datav_ptr: ?[*]c.ngtcp2_vec = null;
            var datavcnt: usize = 0;
            var doq_stream: ?*StreamData = null;

            if (self.server.mode == .h3) {
                if (self.h3) |h3| {
                    const h3cnt = c.nghttp3_conn_writev_stream(h3, &stream_id, &fin, &h3v, h3v.len);
                    if (h3cnt < 0) {
                        self.closed = true;
                        return;
                    }
                    datavcnt = @intCast(h3cnt);
                    if (datavcnt != 0) datav_ptr = @ptrCast(&h3v);
                }
            } else {
                var it = self.streams.iterator();
                while (it.next()) |entry| {
                    const s = entry.value_ptr.*;
                    if (s.ready and !s.done) {
                        stream_id = entry.key_ptr.*;
                        fin = 1;
                        datav = .{ .base = s.resp.ptr + s.written, .len = s.resp.len - s.written };
                        datav_ptr = @ptrCast(&datav);
                        datavcnt = 1;
                        doq_stream = s;
                        break;
                    }
                }
            }

            var wdatalen: isize = 0;
            var flags: u32 = 0;
            if (datavcnt != 0 or stream_id != -1 or fin != 0) {
                flags |= c.NGTCP2_WRITE_STREAM_FLAG_MORE;
                if (fin != 0) flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;
            }
            const nwrite = c.ngtcp2_conn_writev_stream(
                self.conn,
                &path,
                &pi,
                &out_buf,
                out_buf.len,
                &wdatalen,
                flags,
                stream_id,
                datav_ptr,
                datavcnt,
                ts,
            );
            if (nwrite < 0) {
                if (nwrite == c.NGTCP2_ERR_WRITE_MORE) {
                    self.advanceWrite(stream_id, wdatalen, doq_stream);
                    continue;
                }
                if (nwrite == c.NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    if (self.server.mode == .h3 and self.h3 != null) c.nghttp3_conn_block_stream(self.h3, stream_id);
                    continue;
                }
                if (nwrite == c.NGTCP2_ERR_STREAM_SHUT_WR or nwrite == c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                    if (self.server.mode == .h3 and self.h3 != null) c.nghttp3_conn_shutdown_stream_write(self.h3, stream_id);
                    if (doq_stream) |s| s.done = true;
                    continue;
                }
                self.closed = true;
                return;
            }
            if (nwrite == 0) return;
            self.advanceWrite(stream_id, wdatalen, doq_stream);
            self.server.socket.send(io, &self.remote_addr, out_buf[0..@intCast(nwrite)]) catch return;
            sent_any = true;
        }
    }

    fn advanceWrite(self: *PeerConn, stream_id: i64, wdatalen: isize, doq_stream: ?*StreamData) void {
        if (stream_id == -1 or wdatalen < 0) return;
        if (self.server.mode == .h3) {
            if (self.h3) |h3| _ = c.nghttp3_conn_add_write_offset(h3, stream_id, @intCast(wdatalen));
            return;
        }
        if (doq_stream) |s| {
            s.written += @intCast(wdatalen);
            if (s.written >= s.resp.len) s.done = true;
        }
    }
};

pub const Server = struct {
    socket: std.Io.net.Socket,
    port: u16,
    fixture: *tls.Fixture,
    mode: Mode,
    expected_headers: []const ExpectedHeader = &.{},
    stop: std.atomic.Value(bool) = .init(false),
    served: std.atomic.Value(usize) = .init(0),
    connections: std.atomic.Value(usize) = .init(0),
    failure: ?anyerror = null,

    pub fn init(fixture: *tls.Fixture, mode: Mode) !Server {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const socket = try addr.bind(io, .{ .mode = .dgram });
        return .{
            .socket = socket,
            .port = socket.address.getPort(),
            .fixture = fixture,
            .mode = mode,
        };
    }

    pub fn deinit(self: *Server) void {
        self.socket.close(io);
    }

    pub fn run(self: *Server) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *Server) !void {
        const allocator = std.heap.smp_allocator;
        var peers: std.ArrayListUnmanaged(*PeerConn) = .empty;
        defer {
            for (peers.items) |peer| {
                peer.deinit();
                allocator.destroy(peer);
            }
            peers.deinit(allocator);
        }

        var recv_buf: [4096]u8 = undefined;

        while (!self.stop.load(.acquire)) {
            if (net.receiveTimeout(&self.socket, &recv_buf, 10)) |msg| {
                const remote_port = msg.from.getPort();
                var peer_opt: ?*PeerConn = null;
                for (peers.items) |candidate| {
                    if (!candidate.closed and candidate.remote_port == remote_port) {
                        peer_opt = candidate;
                        break;
                    }
                }
                if (peer_opt == null) {
                    // Only Long Header Initial packets (header form=1, fixed=1, type=00) open a new QUIC peer;
                    // ignore late Short Header / draining packets from already-closed connections.
                    const is_initial = msg.data.len > 0 and (msg.data[0] & 0x80) != 0 and (msg.data[0] & 0x30) == 0;
                    var vc: c.ngtcp2_version_cid = undefined;
                    if (is_initial and c.ngtcp2_pkt_decode_version_cid(&vc, msg.data.ptr, msg.data.len, 8) == 0 and vc.version != 0) {
                        var odcid: c.ngtcp2_cid = undefined;
                        var client_scid: c.ngtcp2_cid = undefined;
                        c.ngtcp2_cid_init(&odcid, vc.dcid, vc.dcidlen);
                        c.ngtcp2_cid_init(&client_scid, vc.scid, vc.scidlen);
                        const peer = try PeerConn.create(allocator, self, msg.from, vc.version, client_scid, odcid);
                        try peers.append(allocator, peer);
                        _ = self.connections.fetchAdd(1, .monotonic);
                        peer_opt = peer;
                    }
                }
                if (peer_opt) |peer| {
                    peer.readPacket(msg.data);
                    peer.writePackets();
                }
            } else |err| {
                if (err != error.Timeout and !net.isPeerGone(err)) return err;
            }

            const now = timestamp();
            for (peers.items) |peer| {
                if (peer.closed) continue;
                const expiry = c.ngtcp2_conn_get_expiry2(peer.conn);
                if (now >= expiry) {
                    if (c.ngtcp2_conn_handle_expiry(peer.conn, now) != 0) {
                        peer.closed = true;
                        continue;
                    }
                    peer.writePackets();
                }
            }
        }
    }
};

fn getConnCb(conn_ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_ref.*.user_data.?));
    return peer.conn;
}

fn randCb(dest: [*c]u8, destlen: usize, _: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
    io.random(dest[0..destlen]);
}

fn h3RandCb(dest: [*c]u8, destlen: usize) callconv(.c) void {
    io.random(dest[0..destlen]);
}

fn getNewConnectionIdCb(_: ?*c.ngtcp2_conn, cid: [*c]c.ngtcp2_cid, token: [*c]c.ngtcp2_stateless_reset_token, cidlen: usize, _: ?*anyopaque) callconv(.c) c_int {
    io.random(cid.*.data[0..cidlen]);
    cid.*.datalen = cidlen;
    io.random(token.*.data[0..]);
    return 0;
}

fn recvRxKeyCb(_: ?*c.ngtcp2_conn, level: c.ngtcp2_encryption_level, user_data: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (level == c.NGTCP2_ENCRYPTION_LEVEL_1RTT and peer.server.mode == .h3) {
        peer.initH3() catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn recvStreamDataCb(conn: ?*c.ngtcp2_conn, flags: u32, stream_id: i64, _: u64, data: [*c]const u8, datalen: usize, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    const slice: []const u8 = if (datalen == 0) &.{} else data[0..datalen];
    if (peer.server.mode == .h3) {
        const h3 = peer.h3 orelse return c.NGTCP2_ERR_CALLBACK_FAILURE;
        const consumed = c.nghttp3_conn_read_stream2(h3, stream_id, slice.ptr, slice.len, if ((flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) 1 else 0, timestamp());
        if (consumed < 0) return c.NGTCP2_ERR_CALLBACK_FAILURE;
        _ = c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, @intCast(consumed));
        _ = c.ngtcp2_conn_extend_max_offset(conn, @intCast(consumed));
        return 0;
    }
    const stream = peer.getOrCreateStream(stream_id) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    stream.req.appendSlice(peer.allocator, slice) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    _ = c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    _ = c.ngtcp2_conn_extend_max_offset(conn, datalen);
    if ((flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) {
        if (stream.req.items.len < 14) return c.NGTCP2_ERR_CALLBACK_FAILURE;
        const msg_len = std.mem.readInt(u16, stream.req.items[0..2], .big);
        if (stream.req.items.len != 2 + @as(usize, msg_len)) return c.NGTCP2_ERR_CALLBACK_FAILURE;
        const resp = peer.allocator.dupe(u8, stream.req.items) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
        resp[4] |= 0x80; // Set QR=1 in DNS header after 2-byte DoQ length prefix.
        stream.resp = resp;
        stream.ready = true;
        _ = peer.server.served.fetchAdd(1, .monotonic);
    }
    return 0;
}

fn ackedStreamDataOffsetCb(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, datalen: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (peer.server.mode == .h3 and peer.h3 != null) {
        return c.nghttp3_conn_add_ack_offset(peer.h3, stream_id, datalen);
    }
    return 0;
}

fn streamCloseCb(_: ?*c.ngtcp2_conn, _: u32, stream_id: i64, app_error_code: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (peer.server.mode == .h3) {
        if (peer.h3) |h3| {
            const rv = c.nghttp3_conn_close_stream(h3, stream_id, if (app_error_code == 0) c.NGHTTP3_H3_NO_ERROR else app_error_code);
            if (rv != 0 and rv != c.NGHTTP3_ERR_STREAM_NOT_FOUND and c.nghttp3_err_is_fatal(rv) != 0) {
                return c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }
    if (peer.streams.fetchRemove(stream_id)) |kv| {
        kv.value.deinit();
        peer.allocator.destroy(kv.value);
    }
    return 0;
}

fn streamResetCb(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (peer.server.mode == .h3 and peer.h3 != null) {
        const rv = c.nghttp3_conn_shutdown_stream_read(peer.h3, stream_id);
        if (rv != 0 and rv != c.NGHTTP3_ERR_STREAM_NOT_FOUND) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn streamStopSendingCb(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (peer.server.mode == .h3 and peer.h3 != null) {
        c.nghttp3_conn_shutdown_stream_write(peer.h3, stream_id);
    }
    return 0;
}

fn extendMaxStreamDataCb(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(user_data.?));
    if (peer.server.mode == .h3 and peer.h3 != null) {
        return c.nghttp3_conn_unblock_stream(peer.h3, stream_id);
    }
    return 0;
}

fn h3RecvHeaderCb(_: ?*c.nghttp3_conn, stream_id: i64, token: i32, name: ?*c.nghttp3_rcbuf, value: ?*c.nghttp3_rcbuf, _: u8, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    const stream = peer.getOrCreateStream(stream_id) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    if (value == null) return 0;
    const v = c.nghttp3_rcbuf_get_buf(value);
    const val = if (v.len == 0) "" else v.base[0..v.len];
    if (token == c.NGHTTP3_QPACK_TOKEN__METHOD) {
        stream.method_get = std.mem.eql(u8, val, "GET");
    } else if (token == c.NGHTTP3_QPACK_TOKEN__PATH) {
        stream.path.clearRetainingCapacity();
        stream.path.appendSlice(peer.allocator, val) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    } else if (name) |name_buf| {
        const n = c.nghttp3_rcbuf_get_buf(name_buf);
        if (n.len != 0 and n.base != null) {
            const key = n.base[0..n.len];
            for (peer.server.expected_headers, 0..) |expected, idx| {
                if (idx < 32 and std.mem.eql(u8, key, expected.name) and std.mem.eql(u8, val, expected.value)) {
                    stream.matched_headers |= @as(u32, 1) << @intCast(idx);
                }
            }
        }
    }
    return 0;
}

fn h3RecvDataCb(_: ?*c.nghttp3_conn, stream_id: i64, data: [*c]const u8, datalen: usize, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    _ = c.ngtcp2_conn_extend_max_stream_offset(peer.conn, stream_id, datalen);
    _ = c.ngtcp2_conn_extend_max_offset(peer.conn, datalen);
    const stream = peer.getOrCreateStream(stream_id) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    if (datalen != 0) stream.req.appendSlice(peer.allocator, data[0..datalen]) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

fn h3DeferredConsumeCb(_: ?*c.nghttp3_conn, stream_id: i64, consumed: usize, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    _ = c.ngtcp2_conn_extend_max_stream_offset(peer.conn, stream_id, consumed);
    _ = c.ngtcp2_conn_extend_max_offset(peer.conn, consumed);
    return 0;
}

fn h3EndStreamCb(h3: ?*c.nghttp3_conn, stream_id: i64, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    const stream = peer.streams.get(stream_id) orelse return 0;
    const required_mask: u32 = if (peer.server.expected_headers.len == 0) 0 else (@as(u32, 1) << @intCast(peer.server.expected_headers.len)) - 1;
    if ((stream.matched_headers & required_mask) != required_mask) {
        peer.server.failure = error.MissingExpectedHeader;
        return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    const wire: []u8 = if (stream.method_get) blk: {
        const marker = "dns=";
        const pos = std.mem.indexOf(u8, stream.path.items, marker) orelse return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        const raw = stream.path.items[pos + marker.len ..];
        const amp = std.mem.indexOfScalar(u8, raw, '&') orelse raw.len;
        const encoded = raw[0..amp];
        const decoded_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        const decoded = peer.allocator.alloc(u8, decoded_len) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        std.base64.url_safe_no_pad.Decoder.decode(decoded, encoded) catch {
            peer.allocator.free(decoded);
            return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        };
        break :blk decoded;
    } else peer.allocator.dupe(u8, stream.req.items) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;

    if (wire.len < 12) {
        peer.allocator.free(wire);
        return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    wire[2] |= 0x80; // Set QR=1 response flag.
    stream.resp = wire;
    _ = peer.server.served.fetchAdd(1, .monotonic);

    var len_buf: [20]u8 = undefined;
    const len_str = std.fmt.bufPrint(&len_buf, "{d}", .{stream.resp.len}) catch return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    var nva = [_]c.nghttp3_nv{
        h3Nv(":status", "200"),
        h3Nv("content-type", "application/dns-message"),
        h3Nv("content-length", len_str),
    };
    var dr: c.nghttp3_data_reader = .{ .read_data = h3ReadDataCb };
    _ = c.nghttp3_conn_set_stream_user_data(h3, stream_id, stream);
    if (c.nghttp3_conn_submit_response(h3, stream_id, &nva, nva.len, &dr) != 0) {
        return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn h3ReadDataCb(_: ?*c.nghttp3_conn, _: i64, vec: [*c]c.nghttp3_vec, veccnt: usize, pflags: [*c]u32, _: ?*anyopaque, stream_user_data: ?*anyopaque) callconv(.c) isize {
    const stream: *StreamData = @ptrCast(@alignCast(stream_user_data.?));
    if (veccnt == 0) return 0;
    vec[0] = .{ .base = stream.resp.ptr, .len = stream.resp.len };
    pflags.* |= c.NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

fn h3StreamCloseCb(_: ?*c.nghttp3_conn, stream_id: i64, _: u64, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    if (peer.streams.fetchRemove(stream_id)) |kv| {
        kv.value.deinit();
        peer.allocator.destroy(kv.value);
    }
    return 0;
}

fn h3StopSendingCb(_: ?*c.nghttp3_conn, stream_id: i64, app_error_code: u64, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    _ = c.ngtcp2_conn_shutdown_stream_read(peer.conn, 0, stream_id, app_error_code);
    return 0;
}

fn h3ResetStreamCb(_: ?*c.nghttp3_conn, stream_id: i64, app_error_code: u64, conn_user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerConn = @ptrCast(@alignCast(conn_user_data.?));
    _ = c.ngtcp2_conn_shutdown_stream_write(peer.conn, 0, stream_id, app_error_code);
    return 0;
}

fn h3Nv(name: []const u8, value: []const u8) c.nghttp3_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP3_NV_FLAG_NONE,
    };
}

fn timestamp() u64 {
    const ns = std.Io.Clock.awake.now(io).toNanoseconds();
    if (ns <= 0) return 1;
    return @intCast(@min(@as(u128, @intCast(ns)), std.math.maxInt(u64)));
}
