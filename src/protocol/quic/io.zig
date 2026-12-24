// Batched QUIC datagram I/O, flow-control write loop, and timer-driven socket waiting.
const std = @import("std");
const datagram_batch = @import("../../platform/compat/datagram_batch.zig");
const net = @import("../../platform/compat/net.zig");
const quic = @import("../../platform/bindings/quic.zig");
const quic_h3 = @import("h3.zig");
const quic_stream = @import("stream.zig");
const socks5 = @import("../../transport/socks5.zig");

const c = quic.raw;
const Stream = quic_stream.Stream;

pub const io_batch: usize = 16;
pub const recv_pkt_cap: usize = 4096;

pub const PathStorage = struct {
    path: c.ngtcp2_path,
    local: net.SockaddrStorage,
    remote: net.SockaddrStorage,

    pub fn init(self: *PathStorage) void {
        @memset(std.mem.asBytes(&self.local), 0);
        @memset(std.mem.asBytes(&self.remote), 0);
        self.path = .{
            .local = .{ .addr = @ptrCast(&self.local), .addrlen = 0 },
            .remote = .{ .addr = @ptrCast(&self.remote), .addrlen = 0 },
            .user_data = null,
        };
    }
};

pub fn sendConnectionClose(comptime Client: type, client: *Client) void {
    const conn = client.conn orelse return;
    if (client.udp == null or client.draining) return;
    var close_buf: [1280]u8 = undefined;
    var ps: PathStorage = undefined;
    ps.init();
    var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
    const n = c.ngtcp2_conn_write_connection_close(conn, &ps.path, &pi, &close_buf, close_buf.len, &client.last_error, Client.timestamp());
    if (n > 0) {
        _ = sendPacket(Client, client, close_buf[0..@intCast(n)]) catch {};
    }
}

pub fn runClient(comptime Client: type, client: *Client, timeout_ms: u32) !void {
    const deadline = Client.timestamp() +| @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (!client.allClosed()) {
        _ = try readPackets(Client, client);
        if (client.allClosed()) return;
        if (client.draining) return error.ConnectionClosed;
        if (Client.timestamp() >= deadline) return error.Timeout;
        try writePackets(Client, client);
        if (client.allClosed()) return;
        try waitForProgress(Client, client, deadline);
    }
}

pub fn waitForProgress(comptime Client: type, client: *Client, deadline: u64) !void {
    return waitForProgressBounded(Client, client, deadline, null);
}

pub fn waitForProgressBounded(comptime Client: type, client: *Client, deadline: u64, max_wait_ms: ?u32) !void {
    const now = Client.timestamp();
    if (now >= deadline) return error.Timeout;
    const expiry = c.ngtcp2_conn_get_expiry2(client.conn);
    if (expiry > now) {
        const wake_ns = @min(expiry, deadline);
        var wait_ms: u32 = @intCast(@min(((wake_ns - now) +| (std.time.ns_per_ms - 1)) / std.time.ns_per_ms, std.math.maxInt(u32)));
        if (max_wait_ms) |cap| wait_ms = @min(wait_ms, cap);
        // Include write readiness when kernel send buffers are saturated so TX resumes without waiting for PTO.
        net.waitReady(client.udp.?.peer.fd, true, client.tx_blocked, wait_ms) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
    }
    const after = Client.timestamp();
    if (after >= deadline) return error.Timeout;
    if (after >= expiry) {
        const rv = c.ngtcp2_conn_handle_expiry(client.conn, after);
        if (rv == c.NGTCP2_ERR_IDLE_CLOSE) return error.ConnectionClosed;
        if (rv != 0) return error.QuicProtocolError;
    }
}

pub fn readPackets(comptime Client: type, client: *Client) !bool {
    const udp = &client.udp.?;
    var received = false;
    var path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&udp.peer.local), .addrlen = @intCast(udp.peer.local_len) },
        .remote = .{ .addr = @ptrCast(&udp.peer.remote), .addrlen = @intCast(udp.peer.remote_len) },
    };
    if (udp.use_proxy) {
        while (true) {
            const nread = (try net.recvNonblocking(udp.peer.fd, &client.recv_buf[0])) orelse return received;
            received = true;
            // Drop malformed stray datagrams on the SOCKS5 relay instead of tearing down QUIC.
            const payload = socks5.udpPayload(client.recv_buf[0][0..nread]) catch continue;
            if (try feedQuicPacket(Client, client, &path, payload, Client.timestamp())) return received;
        }
    }

    var items: [io_batch]datagram_batch.MmsgBuf = undefined;
    for (&items, 0..) |*item, i| item.* = .{ .buf = &client.recv_buf[i] };
    while (true) {
        const count = datagram_batch.recvmmsgConnectedNonblocking(udp.peer.fd, &items) catch |err| switch (err) {
            error.WouldBlock => return received,
            else => return err,
        };
        if (count == 0) return received;
        received = true;
        const ts = Client.timestamp();
        for (items[0..count]) |item| {
            if (try feedQuicPacket(Client, client, &path, item.buf[0..item.len], ts)) return received;
        }
        if (count < io_batch) return received;
    }
}

pub fn writePackets(comptime Client: type, client: *Client) !void {
    try client.openPendingStreams();
    if (client.mode == .h3) try quic_h3.submitRequests(Client, client);
    client.doq_write_cursor = 0;
    client.tx_blocked = false;
    const use_proxy = client.udp.?.use_proxy;
    var send_batch: [io_batch][1452]u8 = undefined;
    var send_views: [io_batch][]const u8 = undefined;
    var batch_len: usize = 0;
    var proxy_packets: u8 = 0;
    var ps: PathStorage = undefined;
    ps.init();
    var doq_stream: ?*Stream = null;
    var sent_any = false;
    var last_ts = Client.timestamp();
    defer if (sent_any) c.ngtcp2_conn_update_pkt_tx_time(client.conn, last_ts);

    while (true) {
        var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
        while (true) {
            var stream_id: i64 = -1;
            var fin: c_int = 0;
            var datav = c.ngtcp2_vec{ .base = null, .len = 0 };
            var datavcnt: usize = 0;
            var h3v: [16]c.nghttp3_vec = undefined;
            var datav_ptr: ?[*]c.ngtcp2_vec = null;
            if (client.mode == .h3) {
                if (client.h3) |h3| {
                    const h3cnt = c.nghttp3_conn_writev_stream(h3, &stream_id, &fin, &h3v, h3v.len);
                    if (h3cnt < 0) return error.QuicProtocolError;
                    datavcnt = @intCast(h3cnt);
                    if (datavcnt != 0) datav_ptr = @ptrCast(&h3v);
                }
            } else if (quic_stream.nextWritable(client.streams, &client.doq_write_cursor)) |stream| {
                stream_id = stream.id;
                fin = 1;
                datav = .{ .base = stream.request.ptr + stream.written, .len = stream.request.len - stream.written };
                doq_stream = stream;
                datavcnt = 1;
                datav_ptr = @ptrCast(&datav);
            } else {
                doq_stream = null;
            }
            var wdatalen: isize = 0;
            var flags: u32 = 0;
            if (datavcnt != 0 or stream_id != -1 or fin != 0) {
                flags |= c.NGTCP2_WRITE_STREAM_FLAG_MORE;
                if (fin != 0) flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;
            }
            const dst = &send_batch[if (use_proxy) 0 else batch_len];
            const nwrite = c.ngtcp2_conn_writev_stream(
                client.conn,
                &ps.path,
                &pi,
                dst,
                dst.len,
                &wdatalen,
                flags,
                stream_id,
                datav_ptr,
                datavcnt,
                last_ts,
            );
            if (nwrite < 0) switch (nwrite) {
                c.NGTCP2_ERR_WRITE_MORE => {
                    try addWriteOffset(Client, client, stream_id, wdatalen, doq_stream);
                    continue;
                },
                c.NGTCP2_ERR_STREAM_DATA_BLOCKED => {
                    handleStreamDataBlocked(Client, client, stream_id, doq_stream);
                    continue;
                },
                c.NGTCP2_ERR_STREAM_SHUT_WR, c.NGTCP2_ERR_STREAM_NOT_FOUND => {
                    handleStreamShutWr(Client, client, stream_id, doq_stream);
                    continue;
                },
                else => return error.QuicProtocolError,
            };
            if (nwrite == 0) {
                if (batch_len != 0) {
                    const flushed = try flushQuicBatch(Client, client, send_views[0..batch_len]);
                    if (flushed > 0) sent_any = true;
                    if (flushed < batch_len) client.tx_blocked = true;
                }
                return;
            }
            try addWriteOffset(Client, client, stream_id, wdatalen, doq_stream);
            const pkt = dst[0..@intCast(nwrite)];
            if (use_proxy) {
                const sent = try sendPacket(Client, client, pkt);
                if (!sent) {
                    client.tx_blocked = true;
                    return;
                }
                sent_any = true;
                proxy_packets += 1;
                if (proxy_packets >= io_batch) {
                    proxy_packets = 0;
                    last_ts = Client.timestamp();
                    c.ngtcp2_conn_update_pkt_tx_time(client.conn, last_ts);
                    sent_any = false;
                    if (try readPackets(Client, client)) {
                        if (client.draining) return;
                        try client.openPendingStreams();
                        if (client.mode == .h3) try quic_h3.submitRequests(Client, client);
                        client.doq_write_cursor = 0;
                        last_ts = Client.timestamp();
                    }
                }
            } else {
                send_views[batch_len] = pkt;
                batch_len += 1;
                if (batch_len >= io_batch) {
                    const total = batch_len;
                    const flushed = try flushQuicBatch(Client, client, send_views[0..total]);
                    batch_len = 0;
                    last_ts = Client.timestamp();
                    if (flushed > 0) {
                        c.ngtcp2_conn_update_pkt_tx_time(client.conn, last_ts);
                        sent_any = false;
                    }
                    if (flushed < total) {
                        client.tx_blocked = true;
                        return;
                    }
                    if (try readPackets(Client, client)) {
                        if (client.draining) return;
                        try client.openPendingStreams();
                        if (client.mode == .h3) try quic_h3.submitRequests(Client, client);
                        client.doq_write_cursor = 0;
                        last_ts = Client.timestamp();
                    }
                }
            }
            break;
        }
    }
}

fn feedQuicPacket(comptime Client: type, client: *Client, path: *const c.ngtcp2_path, payload: []const u8, ts: u64) !bool {
    var pi: c.ngtcp2_pkt_info = std.mem.zeroes(c.ngtcp2_pkt_info);
    const rv = c.ngtcp2_conn_read_pkt(client.conn, path, &pi, payload.ptr, payload.len, ts);
    if (rv == 0) return false;
    if (rv == c.NGTCP2_ERR_DRAINING or rv == c.NGTCP2_ERR_CLOSING) {
        if (classifyPeerCloseError(client.conn)) |peer_err| return peer_err;
        client.draining = true;
        return true;
    }
    if (client.alpn_mismatch) return error.AlpnNotNegotiated;
    if (rv == c.NGTCP2_ERR_CRYPTO) return error.TlsHandshakeFailed;
    return error.QuicProtocolError;
}

fn classifyPeerCloseError(conn: ?*c.ngtcp2_conn) ?anyerror {
    const ccerr = c.ngtcp2_conn_get_ccerr2(conn) orelse return null;
    if (ccerr.*.type != c.NGTCP2_CCERR_TYPE_TRANSPORT) return null;
    const code = ccerr.*.error_code;
    // RFC 9001 §4.8: QUIC CRYPTO_ERROR encodes TLS alerts as 0x0100 + alert_description.
    const crypto_base: u64 = 0x0100;
    const tls_alert_no_application_protocol: u64 = 120;
    if (code == crypto_base + tls_alert_no_application_protocol) return error.AlpnNotNegotiated;
    if (code >= crypto_base and code <= crypto_base + 0xff) return error.TlsHandshakeFailed;
    return null;
}

fn flushQuicBatch(comptime Client: type, client: *Client, views: []const []const u8) !usize {
    const fd = client.udp.?.peer.fd;
    var off: usize = 0;
    while (off < views.len) {
        const sent = datagram_batch.sendmmsgConnected(fd, views[off..]) catch |err| switch (err) {
            error.WouldBlock => return off,
            else => return err,
        };
        if (sent == 0) return off;
        off += sent;
    }
    return off;
}

fn handleStreamDataBlocked(comptime Client: type, client: *Client, stream_id: i64, opt_stream: ?*Stream) void {
    if (client.mode == .h3) {
        if (client.h3) |h3| c.nghttp3_conn_block_stream(h3, stream_id);
        return;
    }
    if (opt_stream) |stream| {
        stream.write_blocked = true;
    } else if (client.findStream(stream_id)) |stream| {
        stream.write_blocked = true;
    }
}

fn handleStreamShutWr(comptime Client: type, client: *Client, stream_id: i64, opt_stream: ?*Stream) void {
    if (client.mode == .h3) {
        if (client.h3) |h3| c.nghttp3_conn_shutdown_stream_write(h3, stream_id);
        return;
    }
    if (opt_stream) |stream| {
        stream.written = stream.request.len;
        stream.write_blocked = false;
    } else if (client.findStream(stream_id)) |stream| {
        stream.written = stream.request.len;
        stream.write_blocked = false;
    }
}

fn addWriteOffset(comptime Client: type, client: *Client, stream_id: i64, n: isize, opt_stream: ?*Stream) !void {
    if (stream_id == -1 or n < 0) return;
    if (client.mode == .h3) {
        if (client.h3 != null and c.nghttp3_conn_add_write_offset(client.h3, stream_id, @intCast(n)) != 0) return error.QuicProtocolError;
        return;
    }
    if (opt_stream) |stream| {
        stream.written += @intCast(n);
    } else if (client.findStream(stream_id)) |stream| {
        stream.written += @intCast(n);
    }
}

/// Sends a QUIC datagram without blocking. Returns `false` if the kernel send buffer is full.
fn sendPacket(comptime Client: type, client: *Client, data: []const u8) !bool {
    const udp = &client.udp.?;
    var wrapped_buf: [1452 + socks5.max_udp_header_len]u8 = undefined;
    const wire = if (!udp.use_proxy)
        data
    else
        try socks5.encodeUdpPacket(&wrapped_buf, udp.target_host, udp.target_port, data);

    const n = net.sendNonblocking(udp.peer.fd, wire) catch |err| switch (err) {
        error.WouldBlock => return false,
        else => return err,
    };
    if (n != wire.len) return error.SendFailed;
    return true;
}
