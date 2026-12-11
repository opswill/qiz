// DNS-over-TLS client query implementation.
const std = @import("std");
const Options = @import("../options.zig").Options;
const tcp = @import("../transport/tcp.zig");
const tls = @import("../transport/tls.zig");
const net = @import("../platform/compat/net.zig");
const diag_types = @import("../query_diagnostics.zig");

pub const Connection = struct {
    fd: ?net.Socket = null,
    ssl: ?*tls.SSL = null,
    timeout_ms: u32 = 0,

    pub fn init(allocator: std.mem.Allocator, opts: *const Options, host: []const u8, port: u16) !Connection {
        var self: Connection = .{};
        errdefer self.deinit();
        try self.connect(allocator, opts, host, port);
        return self;
    }

    pub fn deinit(self: *Connection) void {
        if (self.ssl) |ssl| tls.close(ssl);
        if (self.fd) |fd| net.close(fd);
        self.* = .{};
    }

    pub fn query(self: *Connection, allocator: std.mem.Allocator, packet: []const u8) ![]u8 {
        return queryConnectedDeadline(allocator, self.fd.?, self.ssl.?, packet, .init(self.timeout_ms));
    }

    pub fn peerAddr(self: *Connection, allocator: std.mem.Allocator) ![]u8 {
        return net.peerAddr(allocator, self.fd.?);
    }

    fn connect(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, host: []const u8, port: u16) !void {
        return self.connectDeadline(allocator, opts, host, port, .init(opts.timeout_ms));
    }

    fn connectDeadline(self: *Connection, allocator: std.mem.Allocator, opts: *const Options, host: []const u8, port: u16, deadline: net.Deadline) !void {
        const fd = try tcp.connectQuerySocketDeadline(host, port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
        errdefer net.close(fd);
        const ssl = try tls.connectDeadline(allocator, opts, host, fd, null, deadline);
        self.fd = fd;
        self.ssl = ssl;
        self.timeout_ms = opts.timeout_ms;
    }
};

pub fn queryWithPeer(
    allocator: std.mem.Allocator,
    opts: *const Options,
    host: []const u8,
    port: u16,
    packet: []const u8,
) !struct { response: []u8, peer_ip: ?[]u8, diagnostics: diag_types.QueryDiagnostics } {
    const deadline = net.Deadline.init(opts.timeout_ms);
    const t0 = net.monotonicNs();
    const fd = try tcp.connectQuerySocketDeadline(host, port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
    defer net.close(fd);
    const t1 = net.monotonicNs();
    const peer_ip = if (opts.proxy == null) net.peerAddr(allocator, fd) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);
    const ssl = try tls.connectDeadline(allocator, opts, host, fd, null, deadline);
    defer tls.close(ssl);
    const t2 = net.monotonicNs();
    var diagnostics: diag_types.QueryDiagnostics = .{};
    errdefer diagnostics.deinit(allocator);
    if (opts.verbose) diagnostics.tls = try tls.inspect(allocator, ssl);
    const response = try queryConnectedDeadline(allocator, fd, ssl, packet, deadline);
    const t3 = net.monotonicNs();
    diagnostics.timing = .{
        .connect_ms = (t1 -| t0) / std.time.ns_per_ms,
        .tls_ms = (t2 -| t1) / std.time.ns_per_ms,
        .query_ms = (t3 -| t2) / std.time.ns_per_ms,
    };
    return .{ .response = response, .peer_ip = peer_ip, .diagnostics = diagnostics };
}

const TlsStream = struct {
    fd: net.Socket,
    ssl: *tls.SSL,

    pub fn writeAll(self: TlsStream, bytes: []const u8, deadline: net.Deadline) !void {
        return tls.writeAllDeadline(self.fd, self.ssl, deadline, bytes);
    }

    pub fn readExact(self: TlsStream, out: []u8, deadline: net.Deadline) !void {
        return tls.readExactDeadline(self.fd, self.ssl, deadline, out);
    }
};

fn queryConnectedDeadline(allocator: std.mem.Allocator, fd: net.Socket, ssl: *tls.SSL, packet: []const u8, deadline: net.Deadline) ![]u8 {
    return tcp.queryFramedDeadline(allocator, TlsStream{ .fd = fd, .ssl = ssl }, packet, deadline);
}
