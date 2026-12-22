// Shared QUIC connection client for DoQ and DoH3 queries.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const HttpHeader = @import("../../options.zig").HttpHeader;
const Server = @import("../../options.zig").Server;
const bssl = @import("../../platform/bindings/boringssl_quic.zig");
const doh_request = @import("../doh/request.zig");
const quic = @import("../../platform/bindings/quic.zig");
const quic_callbacks = @import("callbacks.zig");
const quic_io = @import("io.zig");
const quic_stream = @import("stream.zig");
const quic_tls = @import("tls.zig");
const quic_udp = @import("udp.zig");
const net = @import("../../platform/compat/net.zig");
const random = @import("../../platform/compat/random.zig");
const tls_transport = @import("../../transport/tls.zig");
const diag_types = @import("../../query_diagnostics.zig");

const c = quic.raw;
const SSL = bssl.SSL;
const Stream = quic_stream.Stream;

const Mode = enum { doq, h3 };
const max_dns_message_len = std.math.maxInt(u16);

const H3Header = struct {
    name: []u8,
    value: []u8,
};

const Client = struct {
    allocator: std.mem.Allocator,
    mode: Mode,
    expected_alpn: []const u8,
    udp: ?quic_udp.Conn = null,
    ssl: ?*SSL = null,
    conn: ?*c.ngtcp2_conn = null,
    h3: ?*c.nghttp3_conn = null,
    conn_ref: c.ngtcp2_crypto_conn_ref = undefined,
    last_error: c.ngtcp2_ccerr = undefined,
    streams: []Stream = &.{},
    closed_count: usize = 0,
    h3_authority: ?[]u8 = null,
    h3_post_path: ?[]u8 = null,
    h3_headers: []H3Header = &.{},
    host: ?[]u8 = null,
    h3_get: bool = false,
    draining: bool = false,
    poisoned: bool = false,
    alpn_mismatch: bool = false,
    tx_blocked: bool = false,
    capture_h3_headers: bool = false,
    handshake_done_ns: u64 = 0,
    /// Retain partially written streams without rescanning earlier entries.
    doq_write_cursor: usize = 0,
    recv_buf: [quic_io.io_batch][quic_io.recv_pkt_cap]u8 = undefined,

    fn deinit(self: *Client) void {
        quic_io.sendConnectionClose(Client, self);
        if (self.h3) |h3| c.nghttp3_conn_del(h3);
        if (self.conn) |conn| c.ngtcp2_conn_del(conn);
        if (self.ssl) |ssl| bssl.SSL_free(ssl);
        if (self.udp) |*udp| udp.close();
        for (self.streams) |*stream| stream.deinit(self.allocator);
        self.allocator.free(self.streams);
        if (self.h3_authority) |authority| self.allocator.free(authority);
        if (self.h3_post_path) |path| self.allocator.free(path);
        for (self.h3_headers) |hdr| {
            self.allocator.free(hdr.name);
            self.allocator.free(hdr.value);
        }
        self.allocator.free(self.h3_headers);
        if (self.host) |host| self.allocator.free(host);
    }

    pub fn findStream(self: *Client, stream_id: i64) ?*Stream {
        for (self.streams) |*stream| {
            if (stream.id == stream_id) return stream;
        }
        return null;
    }

    pub fn markStreamClosed(self: *Client, stream: *Stream) void {
        if (!stream.closed) {
            stream.closed = true;
            stream.end_ns = timestamp();
            self.closed_count += 1;
        }
    }

    pub fn allClosed(self: *const Client) bool {
        return self.streams.len != 0 and self.closed_count >= self.streams.len;
    }

    pub fn openPendingStreams(self: *Client) !void {
        for (self.streams) |*stream| {
            if (stream.id != -1) continue;
            if (c.ngtcp2_conn_get_streams_bidi_left(self.conn) == 0) break;
            var stream_id: i64 = 0;
            if (c.ngtcp2_conn_open_bidi_stream(self.conn, &stream_id, stream) != 0) return error.QuicProtocolError;
            stream.id = stream_id;
        }
    }

    pub fn timestamp() u64 {
        const ns = std.Io.Clock.awake.now(std.Options.debug_io).toNanoseconds();
        if (ns <= 0) return 1;
        return @intCast(@min(@as(u128, @intCast(ns)), std.math.maxInt(u64)));
    }
};

/// Movable handle wrapping a heap-pinned QUIC `Client` (whose address is
/// registered with ngtcp2, nghttp3, and BoringSSL app data).
pub const Connection = struct {
    client: *Client,
    last_elapsed_ns: []u64 = &.{},

    pub fn initDoq(allocator: std.mem.Allocator, opts: *const Options, server: Server) !Connection {
        const client = try allocator.create(Client);
        errdefer allocator.destroy(client);
        client.* = .{ .allocator = allocator, .mode = .doq, .expected_alpn = "doq" };
        errdefer client.deinit();

        const init_server = try setOwnedHost(client, server);
        try initClient(client, opts, init_server, "\x03doq");
        return .{ .client = client };
    }

    pub fn initDoh3(allocator: std.mem.Allocator, opts: *const Options, server: Server) !Connection {
        const client = try allocator.create(Client);
        errdefer allocator.destroy(client);
        client.* = .{ .allocator = allocator, .mode = .h3, .expected_alpn = "h3" };
        errdefer client.deinit();

        const init_server = try setOwnedHost(client, server);
        try initClient(client, opts, init_server, "\x02h3");
        client.h3_authority = try doh_request.authorityValue(allocator, opts, init_server);
        client.h3_post_path = try doh_request.requestPath(allocator, init_server, null);
        client.h3_headers = try cloneH3Headers(allocator, opts.doh_headers.items);
        client.h3_get = opts.doh_method == .get;
        return .{ .client = client };
    }

    pub fn deinit(self: *Connection) void {
        const allocator = self.client.allocator;
        allocator.free(self.last_elapsed_ns);
        self.client.deinit();
        allocator.destroy(self.client);
        self.* = undefined;
    }

    pub fn peerAddr(self: *const Connection, allocator: std.mem.Allocator) ![]u8 {
        const udp = self.client.udp orelse return error.ConnectionClosed;
        return net.peerAddr(allocator, udp.peer.fd);
    }

    /// Returns per-stream elapsed times in nanoseconds for the last queryMany call.
    pub fn streamElapsedNs(self: *const Connection, allocator: std.mem.Allocator) ![]u64 {
        return allocator.dupe(u64, self.last_elapsed_ns);
    }

    pub fn queryDoq(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8) ![]u8 {
        const packets = [_][]const u8{packet};
        const responses = try self.queryDoqMany(allocator, opts, &packets);
        defer allocator.free(responses);
        return responses[0];
    }

    pub fn queryDoqMany(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, packets: []const []const u8) ![][]u8 {
        self.clearLastElapsed();
        if (packets.len == 0) return allocator.alloc([]u8, 0);
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer {
            self.client.poisoned = true;
            self.clearStreams();
        }
        try initDoqStreams(self.client, packets);
        try quic_io.runClient(Client, self.client, opts.timeout_ms);
        const responses = try quic_stream.collectDoqResponses(allocator, self.client.streams);
        errdefer {
            for (responses) |r| allocator.free(r);
            allocator.free(responses);
        }
        try self.captureElapsedFromStreams();
        self.clearStreams();
        return responses;
    }

    pub fn queryDoqManyWindowed(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, packets: []const []const u8, window_size: usize) ![][]u8 {
        self.clearLastElapsed();
        if (packets.len == 0) return allocator.alloc([]u8, 0);
        if (packets.len <= window_size) return self.queryDoqMany(allocator, opts, packets);
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer {
            self.client.poisoned = true;
            self.clearStreams();
        }
        return queryManyWindowed(self, allocator, opts, null, packets, @max(1, window_size));
    }

    pub fn prepareDoqMany(self: *Connection, packets: []const []const u8) !void {
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer self.clearStreams();
        try initDoqStreams(self.client, packets);
        try reserveResponses(self.client, packets, 2);
        self.clearStreams();
    }

    pub fn queryDoh3(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) ![]u8 {
        const packets = [_][]const u8{packet};
        const responses = try self.queryDoh3Many(allocator, opts, server, &packets);
        defer allocator.free(responses);
        return responses[0];
    }

    pub fn queryDoh3Many(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packets: []const []const u8) ![][]u8 {
        self.clearLastElapsed();
        if (packets.len == 0) return allocator.alloc([]u8, 0);
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer {
            self.client.poisoned = true;
            self.clearStreams();
        }
        self.client.h3_get = opts.doh_method == .get;
        try initH3Streams(self.client, opts, server, packets);
        try quic_io.runClient(Client, self.client, opts.timeout_ms);
        const responses = try quic_stream.collectH3Responses(allocator, self.client.streams);
        errdefer {
            for (responses) |r| allocator.free(r);
            allocator.free(responses);
        }
        try self.captureElapsedFromStreams();
        self.clearStreams();
        return responses;
    }

    pub fn queryDoh3ManyWindowed(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packets: []const []const u8, window_size: usize) ![][]u8 {
        self.clearLastElapsed();
        if (packets.len == 0) return allocator.alloc([]u8, 0);
        if (packets.len <= window_size) return self.queryDoh3Many(allocator, opts, server, packets);
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer {
            self.client.poisoned = true;
            self.clearStreams();
        }
        self.client.h3_get = opts.doh_method == .get;
        return queryManyWindowed(self, allocator, opts, server, packets, @max(1, window_size));
    }

    pub fn prepareDoh3Many(self: *Connection, opts: *const Options, server: Server, packets: []const []const u8) !void {
        if (opts.doh_method == .get) return;
        if (self.client.poisoned or self.client.draining) return error.ConnectionClosed;
        self.clearStreams();
        errdefer self.clearStreams();
        self.client.h3_get = false;
        try initH3Streams(self.client, opts, server, packets);
        try reserveResponses(self.client, packets, 0);
        self.clearStreams();
    }

    fn captureElapsedFromStreams(self: *Connection) !void {
        const out = try self.client.allocator.alloc(u64, self.client.streams.len);
        for (self.client.streams, out) |stream, *ns| {
            ns.* = stream.end_ns -| stream.start_ns;
        }
        self.clearLastElapsed();
        self.last_elapsed_ns = out;
    }

    fn clearStreams(self: *Connection) void {
        for (self.client.streams) |*stream| quic_stream.resetForNext(self.client.allocator, stream);
        self.client.closed_count = 0;
    }

    fn clearLastElapsed(self: *Connection) void {
        self.client.allocator.free(self.last_elapsed_ns);
        self.last_elapsed_ns = &.{};
    }
};

pub fn queryDoq(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) ![]u8 {
    var result = try queryDoqWithPeer(allocator, opts, server, packet);
    if (result.peer_ip) |ip| allocator.free(ip);
    result.diagnostics.deinit(allocator);
    return result.response;
}

pub fn queryDoqWithPeer(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) !struct { response: []u8, peer_ip: ?[]u8, diagnostics: diag_types.QueryDiagnostics } {
    const t0 = Client.timestamp();
    var conn = try Connection.initDoq(allocator, opts, server);
    defer conn.deinit();
    const peer_ip = if (opts.proxy == null) conn.peerAddr(allocator) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);
    const response = try conn.queryDoq(allocator, opts, packet);
    errdefer allocator.free(response);
    const t_end = Client.timestamp();

    var diagnostics: diag_types.QueryDiagnostics = .{};
    errdefer diagnostics.deinit(allocator);
    if (opts.verbose) {
        if (conn.client.ssl) |ssl| diagnostics.tls = try tls_transport.inspectConnection(bssl, allocator, ssl);
    }
    const hs_done = conn.client.handshake_done_ns;
    if (hs_done >= t0 and hs_done <= t_end) {
        diagnostics.timing = .{
            .tls_ms = (hs_done -| t0) / std.time.ns_per_ms,
            .query_ms = (t_end -| hs_done) / std.time.ns_per_ms,
        };
    }
    return .{ .response = response, .peer_ip = peer_ip, .diagnostics = diagnostics };
}

pub fn queryDoh3(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) ![]u8 {
    var result = try queryDoh3WithPeer(allocator, opts, server, packet);
    if (result.peer_ip) |ip| allocator.free(ip);
    result.diagnostics.deinit(allocator);
    return result.response;
}

pub fn queryDoh3WithPeer(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) !struct { response: []u8, peer_ip: ?[]u8, diagnostics: diag_types.QueryDiagnostics } {
    const t0 = Client.timestamp();
    var conn = try Connection.initDoh3(allocator, opts, server);
    defer conn.deinit();
    const peer_ip = if (opts.proxy == null) conn.peerAddr(allocator) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);

    conn.client.capture_h3_headers = opts.verbose;
    conn.client.h3_get = opts.doh_method == .get;
    const packets = [_][]const u8{packet};
    try initH3Streams(conn.client, opts, server, &packets);
    try quic_io.runClient(Client, conn.client, opts.timeout_ms);
    const response = try quic_stream.collectH3Response(allocator, &conn.client.streams[0]);
    errdefer allocator.free(response);
    const t_end = Client.timestamp();

    var diagnostics: diag_types.QueryDiagnostics = .{};
    errdefer diagnostics.deinit(allocator);
    if (opts.verbose) {
        if (conn.client.ssl) |ssl| diagnostics.tls = try tls_transport.inspectConnection(bssl, allocator, ssl);
        diagnostics.http = .{
            .status = conn.client.streams[0].h3_status,
            .headers = conn.client.streams[0].h3_headers.headers,
        };
        conn.client.streams[0].h3_headers.headers = .empty;
    }
    conn.clearStreams();

    const hs_done = conn.client.handshake_done_ns;
    if (hs_done >= t0 and hs_done <= t_end) {
        diagnostics.timing = .{
            .tls_ms = (hs_done -| t0) / std.time.ns_per_ms,
            .query_ms = (t_end -| hs_done) / std.time.ns_per_ms,
        };
    }
    return .{ .response = response, .peer_ip = peer_ip, .diagnostics = diagnostics };
}

fn setOwnedHost(client: *Client, server: Server) !Server {
    client.host = try client.allocator.dupe(u8, server.host);
    var owned = server;
    owned.host = client.host.?;
    owned.owned_host = false;
    return owned;
}

fn cloneH3Headers(allocator: std.mem.Allocator, headers: []const HttpHeader) ![]H3Header {
    if (headers.len == 0) return &.{};
    const out = try allocator.alloc(H3Header, headers.len);
    errdefer allocator.free(out);
    var initialized: usize = 0;
    errdefer for (out[0..initialized]) |hdr| {
        allocator.free(hdr.name);
        allocator.free(hdr.value);
    };
    for (headers, 0..) |hdr, i| {
        const name = try allocator.dupe(u8, hdr.lower_name);
        errdefer allocator.free(name);
        const value = try allocator.dupe(u8, hdr.value);
        out[i] = .{ .name = name, .value = value };
        initialized += 1;
    }
    return out;
}

fn initClient(client: *Client, opts: *const Options, server: Server, alpn: []const u8) !void {
    _ = bssl.OPENSSL_init_ssl(0, null);
    client.udp = try quic_udp.connect(opts, server);
    client.ssl = try quic_tls.init(client.allocator, opts, server, alpn, &client.conn_ref);
    try initQuic(client);
}

fn initQuic(client: *Client) !void {
    const udp = &client.udp.?;
    const Callbacks = quic_callbacks.make(Client);
    client.conn_ref.get_conn = Callbacks.getConn;
    client.conn_ref.user_data = client;
    c.ngtcp2_ccerr_default(&client.last_error);

    var path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&udp.peer.local), .addrlen = @intCast(udp.peer.local_len) },
        .remote = .{ .addr = @ptrCast(&udp.peer.remote), .addrlen = @intCast(udp.peer.remote_len) },
    };
    var callbacks = Callbacks.initCallbacks();

    var dcid: c.ngtcp2_cid = undefined;
    var scid: c.ngtcp2_cid = undefined;
    dcid.datalen = c.NGTCP2_MIN_INITIAL_DCIDLEN;
    scid.datalen = 8;
    random.fill(dcid.data[0..dcid.datalen]);
    random.fill(scid.data[0..scid.datalen]);

    var settings: c.ngtcp2_settings = undefined;
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = Client.timestamp();
    settings.max_window = 16 * 1024 * 1024;
    // Keep QUIC UDP datagrams within typical MTU when wrapped in a SOCKS5 UDP header.
    if (udp.use_proxy) settings.max_tx_udp_payload_size = 1200;

    var params: c.ngtcp2_transport_params = undefined;
    c.ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = 3;
    // Neither DoQ (RFC 9250) nor HTTP/3 (RFC 9114) allows server-initiated bidirectional streams.
    params.initial_max_streams_bidi = 0;
    params.initial_max_stream_data_bidi_local = 256 * 1024;
    params.initial_max_stream_data_bidi_remote = 256 * 1024;
    params.initial_max_stream_data_uni = 256 * 1024;
    params.initial_max_data = 4 * 1024 * 1024;
    params.max_udp_payload_size = quic_io.recv_pkt_cap;

    var conn: ?*c.ngtcp2_conn = null;
    if (c.ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, c.NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, null, client) != 0 or conn == null) return error.QuicProtocolError;
    client.conn = conn;
    c.ngtcp2_conn_set_tls_native_handle(conn, client.ssl);
}

fn initDoqStreams(client: *Client, packets: []const []const u8) !void {
    if (client.streams.len != packets.len) {
        for (client.streams) |*stream| stream.deinit(client.allocator);
        client.allocator.free(client.streams);
        client.streams = &.{};
        client.streams = try client.allocator.alloc(Stream, packets.len);
        @memset(client.streams, .{});
    }
    for (packets, 0..) |packet, i| {
        try initDoqStream(client, &client.streams[i], packet);
    }
}

fn initDoqStream(client: *Client, stream: *Stream, packet: []const u8) !void {
    if (packet.len == 0 or packet.len > max_dns_message_len) return error.MessageTooLarge;
    const need = packet.len + 2;
    if (stream.request.len != need) {
        const request = try client.allocator.alloc(u8, need);
        client.allocator.free(stream.request);
        stream.request = request;
    }
    std.mem.writeInt(u16, stream.request[0..2], @intCast(packet.len), .big);
    @memcpy(stream.request[2..], packet);
    stream.start_ns = Client.timestamp();
    stream.end_ns = 0;
}

fn initH3Streams(client: *Client, opts: *const Options, server: Server, packets: []const []const u8) !void {
    if (client.streams.len != packets.len) {
        for (client.streams) |*stream| stream.deinit(client.allocator);
        client.allocator.free(client.streams);
        client.streams = &.{};
        client.streams = try client.allocator.alloc(Stream, packets.len);
        @memset(client.streams, .{});
    }
    for (packets, 0..) |packet, i| {
        try initH3Stream(client, opts, server, &client.streams[i], packet);
    }
}

fn initH3Stream(client: *Client, opts: *const Options, server: Server, stream: *Stream, packet: []const u8) !void {
    if (packet.len == 0 or packet.len > max_dns_message_len) return error.MessageTooLarge;
    if (stream.request.len != packet.len) {
        const request = try client.allocator.dupe(u8, packet);
        client.allocator.free(stream.request);
        stream.request = request;
    } else {
        @memcpy(stream.request, packet);
    }
    if (opts.doh_method == .get) {
        const new_path = try doh_request.requestPath(client.allocator, server, packet);
        if (stream.h3_path) |old| client.allocator.free(old);
        stream.h3_path = new_path;
    } else if (stream.h3_path) |old| {
        client.allocator.free(old);
        stream.h3_path = null;
    }
    stream.start_ns = Client.timestamp();
    stream.end_ns = 0;
}

fn reserveResponses(client: *Client, packets: []const []const u8, extra: usize) !void {
    for (client.streams, packets) |*stream, packet| {
        try stream.response.ensureTotalCapacity(client.allocator, packet.len + extra);
    }
}

fn queryManyWindowed(conn: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: ?Server, packets: []const []const u8, window_size: usize) ![][]u8 {
    const client = conn.client;
    const window_len = @min(window_size, packets.len);
    switch (client.mode) {
        .doq => try initDoqStreams(client, packets[0..window_len]),
        .h3 => try initH3Streams(client, opts, server.?, packets[0..window_len]),
    }
    for (client.streams, 0..) |*stream, i| stream.result_index = i;

    const responses = try allocator.alloc([]u8, packets.len);
    errdefer allocator.free(responses);
    const filled = try allocator.alloc(bool, packets.len);
    defer allocator.free(filled);
    @memset(filled, false);
    errdefer for (responses, filled) |response, ok| {
        if (ok) allocator.free(response);
    };

    const elapsed = try client.allocator.alloc(u64, packets.len);
    errdefer client.allocator.free(elapsed);
    @memset(elapsed, 0);

    var next_index = window_len;
    var completed: usize = 0;
    queries: while (completed < packets.len) {
        _ = try quic_io.readPackets(Client, client);

        for (client.streams) |*stream| {
            if (!stream.closed) continue;
            if (!stream.collected) {
                const result_index = stream.result_index;
                responses[result_index] = switch (client.mode) {
                    .doq => try quic_stream.collectDoqResponse(allocator, stream),
                    .h3 => try quic_stream.collectH3Response(allocator, stream),
                };
                filled[result_index] = true;
                elapsed[result_index] = stream.end_ns -| stream.start_ns;
                stream.collected = true;
                completed += 1;
            }
            // Only reuse an H3 slot once ngtcp2 has also closed the underlying QUIC stream.
            if (next_index < packets.len and stream.collected and (client.mode == .doq or stream.transport_closed)) {
                quic_stream.resetForNext(client.allocator, stream);
                stream.result_index = next_index;
                switch (client.mode) {
                    .doq => try initDoqStream(client, stream, packets[next_index]),
                    .h3 => try initH3Stream(client, opts, server.?, stream, packets[next_index]),
                }
                next_index += 1;
            }
        }
        if (completed == packets.len) break;
        if (client.draining) return error.ConnectionClosed;

        const timeout_ns = @as(u64, opts.timeout_ms) * std.time.ns_per_ms;
        var deadline: u64 = std.math.maxInt(u64);
        for (client.streams) |stream| {
            if (!stream.collected) {
                deadline = @min(deadline, stream.start_ns +| timeout_ns);
            } else if (client.mode == .h3 and next_index < packets.len and !stream.transport_closed) {
                deadline = @min(deadline, stream.end_ns +| timeout_ns);
            }
        }
        if (Client.timestamp() >= deadline) return error.Timeout;
        try quic_io.writePackets(Client, client);
        for (client.streams) |stream| {
            if (stream.closed and (!stream.collected or (next_index < packets.len and (client.mode == .doq or stream.transport_closed)))) {
                continue :queries;
            }
        }
        try quic_io.waitForProgress(Client, client, deadline);
    }

    conn.clearLastElapsed();
    conn.last_elapsed_ns = elapsed;
    conn.clearStreams();
    return responses;
}
