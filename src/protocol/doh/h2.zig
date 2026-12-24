// DNS-over-HTTPS HTTP/2 client query implementation.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const Server = @import("../../options.zig").Server;
const tcp = @import("../../transport/tcp.zig");
const tls = @import("../../transport/tls.zig");
const net = @import("../../platform/compat/net.zig");
const compat_signal = @import("../../platform/compat/signal.zig");
const h2 = @import("../../platform/bindings/nghttp2.zig");
const doh_request = @import("request.zig");
const diag_types = @import("../../query_diagnostics.zig");

const NGHTTP2_NV_FLAG_NONE = 0;
const NGHTTP2_SETTINGS_ENABLE_PUSH = 2;
const NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE = 4;
const NGHTTP2_DATA_FLAG_EOF: u32 = 0x01;
const max_dns_message_len = std.math.maxInt(u16);

pub const Connection = struct {
    allocator: std.mem.Allocator = std.heap.smp_allocator,
    fd: ?net.Socket = null,
    ssl: ?*tls.SSL = null,
    session: ?*h2.Session = null,
    authority: ?[]u8 = null,
    last_elapsed_ns: []u64 = &.{},

    pub fn deinit(self: *Connection) void {
        if (self.session) |session| h2.nghttp2_session_del(session);
        if (self.ssl) |ssl| tls.close(ssl);
        if (self.fd) |fd| net.close(fd);
        if (self.authority) |authority| self.allocator.free(authority);
        if (self.last_elapsed_ns.len != 0) self.allocator.free(self.last_elapsed_ns);
        self.* = .{};
    }

    /// Returns per-stream elapsed times in nanoseconds for the last queryMany call.
    pub fn streamElapsedNs(self: *const Connection, allocator: std.mem.Allocator) ![]u64 {
        return allocator.dupe(u64, self.last_elapsed_ns);
    }

    pub fn query(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) ![]u8 {
        self.clearLastElapsed();
        const deadline = net.Deadline.init(opts.timeout_ms);
        try self.connectDeadline(allocator, opts, server, deadline);
        // Tear down session on error so abandoned streams never retain dangling H2Context pointers.
        errdefer self.deinit();
        return requestConnected(allocator, opts, server, packet, self, deadline, false);
    }

    pub fn queryManyWindowed(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packets: []const []const u8, window_size: ?usize) ![][]u8 {
        self.clearLastElapsed();
        const deadline = net.Deadline.init(opts.timeout_ms);
        try self.connectDeadline(allocator, opts, server, deadline);
        errdefer self.deinit();
        const per_stream_timeout_ns = @as(u64, opts.timeout_ms) * std.time.ns_per_ms;
        return requestManyConnectedWithInfo(allocator, opts, server, packets, self, deadline, window_size, true, per_stream_timeout_ns, null);
    }

    fn clearLastElapsed(self: *Connection) void {
        if (self.last_elapsed_ns.len != 0) {
            self.allocator.free(self.last_elapsed_ns);
            self.last_elapsed_ns = &.{};
        }
    }

    pub fn connect(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server) !void {
        return self.connectDeadline(allocator, opts, server, .init(opts.timeout_ms));
    }

    fn connectDeadline(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, deadline: net.Deadline) !void {
        if (self.session) |session| {
            if (self.ssl != null and h2.nghttp2_session_check_request_allowed(session) != 0) return;
        }
        self.deinit();

        const fd = try tcp.connectQuerySocketDeadline(server.host, server.port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
        errdefer net.close(fd);
        const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x02h2", deadline);
        errdefer tls.close(ssl);
        try tls.requireSelectedAlpn(ssl, "h2");

        const session = try initSession();
        errdefer h2.nghttp2_session_del(session);
        const authority = try doh_request.authorityValue(allocator, opts, server);
        errdefer allocator.free(authority);

        if (h2.nghttp2_session_want_write(session) != 0) {
            try flushSession(fd, ssl, deadline, session);
        }

        self.allocator = allocator;
        self.fd = fd;
        self.ssl = ssl;
        self.session = session;
        self.authority = authority;
    }

    pub fn peerAddr(self: *Connection, allocator: std.mem.Allocator) ![]u8 {
        return net.peerAddr(allocator, self.fd.?);
    }
};

pub fn queryWithPeer(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) !struct { response: []u8, peer_ip: ?[]u8, diagnostics: diag_types.QueryDiagnostics } {
    const deadline = net.Deadline.init(opts.timeout_ms);
    const t0 = net.monotonicNs();
    const fd = try tcp.connectQuerySocketDeadline(server.host, server.port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
    defer net.close(fd);
    const t1 = net.monotonicNs();
    const peer_ip = if (opts.proxy == null) net.peerAddr(allocator, fd) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);
    const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x02h2", deadline);
    defer tls.close(ssl);
    try tls.requireSelectedAlpn(ssl, "h2");
    const t2 = net.monotonicNs();

    const authority = try doh_request.authorityValue(allocator, opts, server);
    defer allocator.free(authority);

    var diagnostics: diag_types.QueryDiagnostics = .{};
    errdefer diagnostics.deinit(allocator);
    if (opts.verbose) diagnostics.tls = try tls.inspect(allocator, ssl);

    var http_info: diag_types.HttpInfo = .{};
    errdefer http_info.deinit(allocator);
    const response = try requestOverTlsDeadline(
        allocator,
        opts,
        server,
        packet,
        fd,
        ssl,
        authority,
        deadline,
        if (opts.verbose) &http_info else null,
    );
    const t3 = net.monotonicNs();
    if (opts.verbose) diagnostics.http = http_info;
    diagnostics.timing = .{
        .connect_ms = (t1 -| t0) / std.time.ns_per_ms,
        .tls_ms = (t2 -| t1) / std.time.ns_per_ms,
        .query_ms = (t3 -| t2) / std.time.ns_per_ms,
    };
    return .{ .response = response, .peer_ip = peer_ip, .diagnostics = diagnostics };
}

pub fn requestOverTlsDeadline(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    packet: []const u8,
    fd: net.Socket,
    ssl: *tls.SSL,
    authority: []const u8,
    deadline: net.Deadline,
    out_http: ?*diag_types.HttpInfo,
) ![]u8 {
    const session = try initSession();
    defer h2.nghttp2_session_del(session);

    var conn: Connection = .{
        .allocator = allocator,
        .fd = fd,
        .ssl = ssl,
        .session = session,
        .authority = @constCast(authority),
    };
    defer {
        conn.fd = null;
        conn.ssl = null;
        conn.session = null;
        conn.authority = null;
    }
    const packets = [_][]const u8{packet};
    const responses = try requestManyConnectedWithInfo(allocator, opts, server, &packets, &conn, deadline, null, false, null, out_http);
    defer allocator.free(responses);
    return responses[0];
}

fn initSession() !*h2.Session {
    var callbacks: ?*h2.SessionCallbacks = null;
    if (h2.nghttp2_session_callbacks_new(&callbacks) != 0) return error.Http2InitFailed;
    defer h2.nghttp2_session_callbacks_del(callbacks);
    h2.nghttp2_session_callbacks_set_on_header_callback(callbacks, onHeader);
    h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, onData);
    h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, onClose);

    var option: ?*h2.Option = null;
    if (h2.nghttp2_option_new(&option) != 0) return error.Http2InitFailed;
    defer h2.nghttp2_option_del(option);

    var session: ?*h2.Session = null;
    if (h2.nghttp2_session_client_new2(&session, callbacks, null, option) != 0 or session == null) return error.Http2InitFailed;
    errdefer h2.nghttp2_session_del(session);

    const settings = [_]h2.SettingsEntry{
        .{ .settings_id = NGHTTP2_SETTINGS_ENABLE_PUSH, .value = 0 },
        .{ .settings_id = NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, .value = 256 * 1024 },
    };
    if (h2.nghttp2_submit_settings(session, 0, &settings, settings.len) != 0) return error.Http2InitFailed;
    return session.?;
}

fn requestConnected(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8, conn: *Connection, deadline: net.Deadline, capture_elapsed: bool) ![]u8 {
    const packets = [_][]const u8{packet};
    const responses = try requestManyConnected(allocator, opts, server, &packets, conn, deadline, null, capture_elapsed);
    defer allocator.free(responses);
    return responses[0];
}

fn requestManyConnected(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    packets: []const []const u8,
    conn: *Connection,
    deadline: net.Deadline,
    window_size: ?usize,
    capture_elapsed: bool,
) ![][]u8 {
    return requestManyConnectedWithInfo(allocator, opts, server, packets, conn, deadline, window_size, capture_elapsed, null, null);
}

fn requestManyConnectedWithInfo(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    packets: []const []const u8,
    conn: *Connection,
    deadline: net.Deadline,
    window_size: ?usize,
    capture_elapsed: bool,
    per_stream_timeout_ns: ?u64,
    out_http: ?*diag_types.HttpInfo,
) ![][]u8 {
    if (packets.len == 0) return allocator.alloc([]u8, 0);
    const contexts = try allocator.alloc(H2Context, packets.len);
    defer allocator.free(contexts);
    var completed_count: usize = 0;
    var in_flight: usize = 0;
    for (contexts, packets, 0..) |*ctx, packet, idx| {
        ctx.* = .{
            .allocator = allocator,
            .packet = packet,
            .completed_count = &completed_count,
            .in_flight = &in_flight,
            .capture_headers = out_http != null and idx == 0,
        };
    }
    defer for (contexts) |*ctx| {
        ctx.response.deinit(allocator);
        ctx.http_info.deinit(allocator);
    };

    const session = conn.session.?;
    const ssl = conn.ssl.?;
    const fd = conn.fd.?;

    const authority = conn.authority.?;
    const effective_window = if (window_size) |w| @min(@max(1, w), contexts.len) else contexts.len;
    var path_cache: GetPathCache = .{};
    defer path_cache.deinit(allocator);
    var submitted: usize = 0;
    while (submitted < contexts.len and in_flight < effective_window) {
        try submitRequest(allocator, opts, server, authority, session, &contexts[submitted], &path_cache);
        submitted += 1;
    }

    var read_buf: [16 * 1024]u8 = undefined;
    var pending_write: []const u8 = &.{};
    var first_active: usize = 0;
    while (completed_count < contexts.len) {
        if (per_stream_timeout_ns != null and compat_signal.isInterrupted()) return error.Canceled;
        while (submitted < contexts.len and in_flight < effective_window) {
            if (h2.nghttp2_session_check_request_allowed(session) == 0) break;
            try submitRequest(allocator, opts, server, authority, session, &contexts[submitted], &path_cache);
            submitted += 1;
        }
        if (in_flight == 0 and submitted < contexts.len and h2.nghttp2_session_check_request_allowed(session) == 0) break;

        var need_read = false;
        var need_write = false;

        // Drive non-blocking writes first, pulling fresh frames from nghttp2 when idle.
        while (true) {
            if (pending_write.len == 0) {
                if (h2.nghttp2_session_want_write(session) == 0) break;
                var data: ?[*]const u8 = null;
                const n = h2.nghttp2_session_mem_send2(session, &data);
                if (n < 0) return error.Http2ProtocolError;
                if (n == 0) break;
                pending_write = data.?[0..@intCast(n)];
            }
            const written = tls.writeNonblocking(ssl, pending_write) catch |err| switch (err) {
                error.WantRead => {
                    need_read = true;
                    break;
                },
                error.WantWrite => {
                    need_write = true;
                    break;
                },
                else => return err,
            };
            pending_write = pending_write[written..];
        }

        // Concurrently drain inbound TLS frames so large batched POSTs never deadlock against full buffers.
        if (h2.nghttp2_session_want_read(session) != 0) {
            while (completed_count < contexts.len) {
                const n = tls.readNonblocking(ssl, &read_buf) catch |err| switch (err) {
                    error.WantRead => {
                        need_read = true;
                        break;
                    },
                    error.WantWrite => {
                        need_write = true;
                        break;
                    },
                    else => return err,
                };
                if (n == 0) return error.ConnectionClosed;
                const consumed = h2.nghttp2_session_mem_recv2(session, &read_buf, n);
                if (consumed < 0) {
                    if (firstContextError(contexts)) |ctx_err| return ctx_err;
                    return error.Http2ProtocolError;
                }
                // Immediately refill the sliding window as streams close.
                while (submitted < contexts.len and in_flight < effective_window) {
                    if (h2.nghttp2_session_check_request_allowed(session) == 0) break;
                    try submitRequest(allocator, opts, server, authority, session, &contexts[submitted], &path_cache);
                    submitted += 1;
                }
                if (h2.nghttp2_session_want_write(session) != 0 or pending_write.len != 0) break;
            }
        }

        if (completed_count >= contexts.len) break;
        if (in_flight == 0 and submitted < contexts.len and h2.nghttp2_session_check_request_allowed(session) == 0) break;
        const want_more_write = pending_write.len != 0 or h2.nghttp2_session_want_write(session) != 0;
        const want_more_read = h2.nghttp2_session_want_read(session) != 0;
        if (!want_more_write and !want_more_read) break;
        if (need_read or need_write) {
            if (per_stream_timeout_ns) |timeout_ns| {
                if (compat_signal.isInterrupted()) return error.Canceled;
                while (first_active < submitted and contexts[first_active].done) first_active += 1;
                const now = net.monotonicNs();
                var stream_expires: u64 = std.math.maxInt(u64);
                for (contexts[first_active..submitted]) |ctx| {
                    if (!ctx.done) stream_expires = @min(stream_expires, ctx.start_ns +| timeout_ns);
                }
                if (stream_expires == std.math.maxInt(u64)) stream_expires = deadline.expires_ns;
                if (now >= stream_expires) return error.Timeout;
                const slice_expires = @min(stream_expires, now +| 100 * std.time.ns_per_ms);
                net.waitReadyDeadline(fd, need_read, need_write, .{ .expires_ns = slice_expires }) catch |err| switch (err) {
                    error.Timeout => {
                        if (compat_signal.isInterrupted()) return error.Canceled;
                        if (net.monotonicNs() >= stream_expires) return error.Timeout;
                    },
                    else => return err,
                };
            } else {
                try net.waitReadyDeadline(fd, need_read, need_write, deadline);
            }
        }
    }

    const responses = try allocator.alloc([]u8, contexts.len);
    errdefer allocator.free(responses);
    var owned: usize = 0;
    errdefer {
        for (responses[0..owned]) |response| allocator.free(response);
    }
    const elapsed: ?[]u64 = if (capture_elapsed) try conn.allocator.alloc(u64, contexts.len) else null;
    errdefer if (elapsed) |ns| conn.allocator.free(ns);

    for (contexts, 0..) |*ctx, i| {
        if (ctx.callback_err) |err| return err;
        if (!ctx.done) return error.ConnectionClosed;
        if (ctx.stream_error) return error.Http2ProtocolError;
        if (ctx.status != 200) return error.HttpStatus;
        if (ctx.response.items.len == 0) return error.EmptyResponse;
        responses[i] = try ctx.response.toOwnedSlice(allocator);
        ctx.response = .empty;
        if (elapsed) |ns| ns[i] = ctx.end_ns -| ctx.start_ns;
        owned += 1;
    }
    if (out_http) |info| {
        info.status = contexts[0].status;
        info.headers = contexts[0].http_info.headers;
        contexts[0].http_info.headers = .empty;
    }
    if (elapsed) |ns| {
        conn.clearLastElapsed();
        conn.last_elapsed_ns = ns;
    }
    return responses;
}

const GetPathCache = struct {
    packet_ptr: ?[*]const u8 = null,
    packet_len: usize = 0,
    path: ?[]u8 = null,

    fn deinit(self: *GetPathCache, allocator: std.mem.Allocator) void {
        if (self.path) |p| allocator.free(p);
        self.* = .{};
    }

    fn getOrEncode(self: *GetPathCache, allocator: std.mem.Allocator, server: Server, packet: []const u8) ![]const u8 {
        if (self.path) |cached| {
            if (self.packet_ptr == packet.ptr and self.packet_len == packet.len) return cached;
        }
        const encoded = try doh_request.requestPath(allocator, server, packet);
        if (self.path) |old| allocator.free(old);
        self.path = encoded;
        self.packet_ptr = packet.ptr;
        self.packet_len = packet.len;
        return encoded;
    }
};

const H2Context = struct {
    allocator: std.mem.Allocator,
    packet: []const u8,
    completed_count: *usize,
    in_flight: *usize,
    sent: usize = 0,
    stream_id: i32 = 0,
    status: u16 = 0,
    content_length_hint: usize = 0,
    start_ns: u64 = 0,
    end_ns: u64 = 0,
    done: bool = false,
    stream_error: bool = false,
    capture_headers: bool = false,
    callback_err: ?anyerror = null,
    http_info: diag_types.HttpInfo = .{},
    response: std.ArrayListUnmanaged(u8) = .empty,
};

fn firstContextError(contexts: []const H2Context) ?anyerror {
    for (contexts) |ctx| {
        if (ctx.callback_err) |err| return err;
    }
    return null;
}

fn submitRequest(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    authority: []const u8,
    session: ?*h2.Session,
    ctx: *H2Context,
    path_cache: *GetPathCache,
) !void {
    if (ctx.packet.len == 0) return error.InvalidDnsPacket;
    if (ctx.packet.len > max_dns_message_len) return error.MessageTooLarge;
    const path = if (opts.doh_method == .get)
        try path_cache.getOrEncode(allocator, server, ctx.packet)
    else if (server.doh_path.len == 0)
        "/dns-query"
    else
        server.doh_path;
    const custom = opts.doh_headers.items;
    const base_len: usize = if (opts.doh_method == .get) 5 else 7;
    const total_len = base_len + custom.len;
    var stack_headers: [24]h2.Nv = undefined;
    const heap_headers: ?[]h2.Nv = if (total_len > stack_headers.len) try allocator.alloc(h2.Nv, total_len) else null;
    defer if (heap_headers) |buf| allocator.free(buf);
    const headers = if (heap_headers) |buf| buf else stack_headers[0..total_len];

    var content_len_buf: [20]u8 = undefined;
    const stream_id = if (opts.doh_method == .get) blk: {
        headers[0] = nv(":method", "GET");
        headers[1] = nv(":scheme", "https");
        headers[2] = nv(":authority", authority);
        headers[3] = nv(":path", path);
        headers[4] = nv("accept", "application/dns-message");
        for (custom, 0..) |hdr, idx| headers[5 + idx] = nv(hdr.lower_name, hdr.value);
        break :blk h2.nghttp2_submit_request2(session, null, headers.ptr, headers.len, null, ctx);
    } else blk: {
        const content_len = try std.mem.print(&content_len_buf, "{d}", .{ctx.packet.len});
        headers[0] = nv(":method", "POST");
        headers[1] = nv(":scheme", "https");
        headers[2] = nv(":authority", authority);
        headers[3] = nv(":path", path);
        headers[4] = nv("content-type", "application/dns-message");
        headers[5] = nv("content-length", content_len);
        headers[6] = nv("accept", "application/dns-message");
        for (custom, 0..) |hdr, idx| headers[7 + idx] = nv(hdr.lower_name, hdr.value);
        var provider = h2.DataProvider{ .source = .{ .ptr = ctx }, .read_callback = readBody };
        break :blk h2.nghttp2_submit_request2(session, null, headers.ptr, headers.len, &provider, ctx);
    };
    if (stream_id < 0) return error.Http2RequestFailed;
    ctx.stream_id = stream_id;
    ctx.start_ns = net.monotonicNs();
    ctx.in_flight.* += 1;
}

fn readBody(_: ?*h2.Session, _: i32, buf: [*]u8, len: usize, flags: *u32, source: *h2.DataSource, _: ?*anyopaque) callconv(.c) h2.SSize {
    const ctx: *H2Context = @ptrCast(@alignCast(source.ptr.?));
    if (ctx.sent == ctx.packet.len) {
        flags.* |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }
    const n = @min(len, ctx.packet.len - ctx.sent);
    @memcpy(buf[0..n], ctx.packet[ctx.sent..][0..n]);
    ctx.sent += n;
    if (ctx.sent == ctx.packet.len) flags.* |= NGHTTP2_DATA_FLAG_EOF;
    return @intCast(n);
}

fn onHeader(session: ?*h2.Session, frame: ?*const h2.Frame, name: [*]const u8, namelen: usize, value: [*]const u8, valuelen: usize, _: u8, _: ?*anyopaque) callconv(.c) c_int {
    const f = frame orelse return 0;
    if (f.hd.type != h2.NGHTTP2_HEADERS) return 0;
    const ctx = streamContext(session, f.hd.stream_id) orelse return 0;
    const header_name = name[0..namelen];
    const header_value = value[0..valuelen];
    if (std.mem.eql(u8, header_name, ":status")) {
        ctx.status = std.fmt.parseInt(u16, header_value, 10) catch 0;
    } else if (std.mem.eql(u8, header_name, "content-length")) {
        if (std.fmt.parseInt(usize, header_value, 10)) |parsed| {
            if (parsed <= max_dns_message_len) ctx.content_length_hint = parsed;
        } else |_| {}
    } else if (ctx.capture_headers) {
        ctx.http_info.recordHeader(ctx.allocator, header_name, header_value) catch |err| {
            ctx.callback_err = err;
            return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
        };
    }
    return 0;
}

fn onData(session: ?*h2.Session, _: u8, stream_id: i32, data: [*]const u8, len: usize, _: ?*anyopaque) callconv(.c) c_int {
    const ctx = streamContext(session, stream_id) orelse return 0;
    if (len > max_dns_message_len or ctx.response.items.len > max_dns_message_len - len) {
        ctx.callback_err = error.PayloadTooLarge;
        return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    if (ctx.response.capacity == 0) {
        const reserve = @max(len, ctx.content_length_hint);
        ctx.response.ensureTotalCapacityPrecise(ctx.allocator, reserve) catch {
            ctx.callback_err = error.OutOfMemory;
            return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
        };
    }
    ctx.response.appendSlice(ctx.allocator, data[0..len]) catch {
        ctx.callback_err = error.OutOfMemory;
        return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
    };
    return 0;
}

fn onClose(session: ?*h2.Session, stream_id: i32, error_code: u32, _: ?*anyopaque) callconv(.c) c_int {
    const ctx = streamContext(session, stream_id) orelse return 0;
    ctx.stream_error = error_code != 0;
    if (!ctx.done) {
        ctx.done = true;
        ctx.end_ns = net.monotonicNs();
        ctx.in_flight.* -= 1;
        ctx.completed_count.* += 1;
    }
    return 0;
}

fn streamContext(session: ?*h2.Session, stream_id: i32) ?*H2Context {
    const ptr = h2.nghttp2_session_get_stream_user_data(session, stream_id) orelse return null;
    return @ptrCast(@alignCast(ptr));
}

fn flushSession(fd: net.Socket, ssl: *tls.SSL, deadline: net.Deadline, session: ?*h2.Session) !void {
    while (true) {
        var data: ?[*]const u8 = null;
        const n = h2.nghttp2_session_mem_send2(session, &data);
        if (n < 0) return error.Http2ProtocolError;
        if (n == 0) return;
        try tls.writeAllDeadline(fd, ssl, deadline, data.?[0..@intCast(n)]);
    }
}

fn nv(name: []const u8, value: []const u8) h2.Nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = NGHTTP2_NV_FLAG_NONE,
    };
}
