// DNS-over-HTTPS HTTP/1.1 client query implementation.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const HttpHeader = @import("../../options.zig").HttpHeader;
const Server = @import("../../options.zig").Server;
const tcp = @import("../../transport/tcp.zig");
const tls = @import("../../transport/tls.zig");
const net = @import("../../platform/compat/net.zig");
const http1 = @import("../http1.zig");
const doh_request = @import("request.zig");
const diag_types = @import("../../query_diagnostics.zig");

const max_dns_message_len = std.math.maxInt(u16);

pub const Connection = struct {
    allocator: std.mem.Allocator = std.heap.smp_allocator,
    fd: ?net.Socket = null,
    ssl: ?*tls.SSL = null,
    authority: ?[]u8 = null,
    raw_response: std.ArrayListUnmanaged(u8) = .empty,

    pub fn deinit(self: *Connection) void {
        if (self.ssl) |ssl| tls.close(ssl);
        if (self.fd) |fd| net.close(fd);
        if (self.authority) |authority| self.allocator.free(authority);
        self.raw_response.deinit(self.allocator);
        self.* = .{};
    }

    pub fn query(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) ![]u8 {
        const deadline = net.Deadline.init(opts.timeout_ms);
        try self.connectDeadline(allocator, opts, server, deadline);
        // Tear down the pooled TLS stream on any I/O or protocol error so the next query reconnects cleanly.
        errdefer self.deinit();
        return requestConnected(allocator, opts, server, packet, self, deadline);
    }

    pub fn connect(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server) !void {
        return self.connectDeadline(allocator, opts, server, .init(opts.timeout_ms));
    }

    fn connectDeadline(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, server: Server, deadline: net.Deadline) !void {
        if (self.ssl != null) return;
        self.deinit();

        const fd = try tcp.connectQuerySocketDeadline(server.host, server.port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
        errdefer net.close(fd);
        const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x08http/1.1", deadline);
        errdefer tls.close(ssl);
        const authority = try doh_request.authorityValue(allocator, opts, server);
        errdefer allocator.free(authority);
        self.allocator = allocator;
        self.fd = fd;
        self.ssl = ssl;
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
    const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x08http/1.1", deadline);
    defer tls.close(ssl);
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
    var raw: std.ArrayListUnmanaged(u8) = .empty;
    defer raw.deinit(allocator);
    try writeRequest(allocator, opts, server, authority, packet, fd, ssl, false, deadline);
    var res = try http1.readResponse(allocator, allocator, fd, ssl, &raw, .{
        .max_body_len = max_dns_message_len,
        .capture_headers = out_http != null,
    }, deadline);
    errdefer res.deinit(allocator);
    if (res.status != 200) return error.HttpStatus;
    if (out_http) |info| {
        info.status = res.status;
        info.headers = res.headers;
        res.headers = .empty;
    }
    const body = res.body;
    res.body = &.{};
    res.deinit(allocator);
    return body;
}

fn requestConnected(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    packet: []const u8,
    conn: *Connection,
    deadline: net.Deadline,
) ![]u8 {
    const fd = conn.fd.?;
    const ssl = conn.ssl.?;
    try writeRequest(allocator, opts, server, conn.authority.?, packet, fd, ssl, true, deadline);
    var res = try http1.readResponse(conn.allocator, allocator, fd, ssl, &conn.raw_response, .{
        .max_body_len = max_dns_message_len,
    }, deadline);
    errdefer res.deinit(allocator);
    if (res.close_after) conn.deinit();
    if (res.status != 200) return error.HttpStatus;
    const body = res.body;
    res.body = &.{};
    res.deinit(allocator);
    return body;
}

fn writeRequest(
    allocator: std.mem.Allocator,
    opts: *const Options,
    server: Server,
    authority: []const u8,
    packet: []const u8,
    fd: net.Socket,
    ssl: *tls.SSL,
    keep_alive: bool,
    deadline: net.Deadline,
) !void {
    const conn_hdr: []const u8 = if (keep_alive) "keep-alive" else "close";
    if (opts.doh_method == .post) {
        return writePostRequest(allocator, server, authority, packet, conn_hdr, opts.doh_headers.items, fd, ssl, deadline);
    }
    const path = try doh_request.requestPath(allocator, server, packet);
    defer allocator.free(path);
    var header: std.Io.Writer.Allocating = .init(allocator);
    defer header.deinit();
    try header.writer.print(
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nAccept: application/dns-message\r\nConnection: {s}\r\n",
        .{ path, authority, conn_hdr },
    );
    try writeCustomHeaders(&header.writer, opts.doh_headers.items);
    try header.writer.writeAll("\r\n");
    try tls.writeAllDeadline(fd, ssl, deadline, header.written());
}

fn writePostRequest(
    allocator: std.mem.Allocator,
    server: Server,
    authority: []const u8,
    packet: []const u8,
    conn_hdr: []const u8,
    custom_headers: []const HttpHeader,
    fd: net.Socket,
    ssl: *tls.SSL,
    deadline: net.Deadline,
) !void {
    const path = if (server.doh_path.len == 0) "/dns-query" else server.doh_path;
    var header_buf: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&header_buf);
    writePostHeader(&writer, path, authority, packet.len, conn_hdr, custom_headers) catch {
        return writePostRequestAlloc(allocator, path, authority, packet, conn_hdr, custom_headers, fd, ssl, deadline);
    };
    const header = writer.buffered();
    var send_buf: [4096]u8 = undefined;
    if (header.len + packet.len <= send_buf.len) {
        @memcpy(send_buf[0..header.len], header);
        @memcpy(send_buf[header.len .. header.len + packet.len], packet);
        try tls.writeAllDeadline(fd, ssl, deadline, send_buf[0 .. header.len + packet.len]);
        return;
    }
    try tls.writeAllDeadline(fd, ssl, deadline, header);
    try tls.writeAllDeadline(fd, ssl, deadline, packet);
}

fn writePostRequestAlloc(
    allocator: std.mem.Allocator,
    path: []const u8,
    authority: []const u8,
    packet: []const u8,
    conn_hdr: []const u8,
    custom_headers: []const HttpHeader,
    fd: net.Socket,
    ssl: *tls.SSL,
    deadline: net.Deadline,
) !void {
    var header: std.Io.Writer.Allocating = .init(allocator);
    defer header.deinit();
    try writePostHeader(&header.writer, path, authority, packet.len, conn_hdr, custom_headers);
    try tls.writeAllDeadline(fd, ssl, deadline, header.written());
    try tls.writeAllDeadline(fd, ssl, deadline, packet);
}

fn writePostHeader(
    w: *std.Io.Writer,
    path: []const u8,
    authority: []const u8,
    content_len: usize,
    conn_hdr: []const u8,
    custom_headers: []const HttpHeader,
) !void {
    try w.print(
        "POST {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {d}\r\nConnection: {s}\r\n",
        .{ path, authority, content_len, conn_hdr },
    );
    try writeCustomHeaders(w, custom_headers);
    try w.writeAll("\r\n");
}

fn writeCustomHeaders(w: *std.Io.Writer, custom_headers: []const HttpHeader) !void {
    for (custom_headers) |hdr| {
        if (hdr.value.len == 0) {
            try w.print("{s}:\r\n", .{hdr.name});
        } else {
            try w.print("{s}: {s}\r\n", .{ hdr.name, hdr.value });
        }
    }
}
