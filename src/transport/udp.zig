// UDP transport query helpers, including SOCKS5 UDP relay support.
const std = @import("std");
const options = @import("../options.zig");
const net = @import("../platform/compat/net.zig");
const tcp = @import("tcp.zig");
const socks5 = @import("socks5.zig");

const AddressFamily = options.AddressFamily;
const Proxy = options.Proxy;
const Server = options.Server;

pub const RaceResult = struct {
    response: []u8,
    server_index: usize,
    peer_ip: ?[]u8 = null,
};

pub const Connection = struct {
    fd: net.Socket,

    pub fn init(host: []const u8, port: u16, timeout_ms: u32, address_family: AddressFamily, bind_host: ?[]const u8, bind_port: u16) !Connection {
        const fd = try net.openDatagramConnected(host, port, tcp.netFamily(address_family), bind_host, bind_port);
        errdefer net.close(fd);
        try net.setNonblocking(fd);
        try net.setRecvTimeout(fd, timeout_ms);
        return .{ .fd = fd };
    }

    pub fn initOverlapped(host: []const u8, port: u16, timeout_ms: u32, address_family: AddressFamily, bind_host: ?[]const u8, bind_port: u16) !Connection {
        const fd = try net.openDatagramConnectedOverlapped(host, port, tcp.netFamily(address_family), bind_host, bind_port);
        errdefer net.close(fd);
        try net.setNonblocking(fd);
        try net.setRecvTimeout(fd, timeout_ms);
        return .{ .fd = fd };
    }

    pub fn deinit(self: *Connection) void {
        net.close(self.fd);
        self.* = undefined;
    }

    pub fn query(self: *Connection, allocator: std.mem.Allocator, packet: []const u8, timeout_ms: u32, max_response_len: usize) ![]u8 {
        const deadline = net.Deadline.init(timeout_ms);
        try net.sendDatagramDeadline(self.fd, packet, deadline);
        return recvOwnedDeadline(allocator, self.fd, max_response_len, deadline);
    }
};

pub fn query(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    packet: []const u8,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: ?Proxy,
    max_response_len: usize,
) ![]u8 {
    const result = try queryWithPeer(allocator, host, port, packet, timeout_ms, address_family, bind_host, bind_port, proxy, max_response_len);
    if (result.peer_ip) |ip| allocator.free(ip);
    return result.response;
}

pub fn queryWithPeer(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    packet: []const u8,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: ?Proxy,
    max_response_len: usize,
) !struct { response: []u8, peer_ip: ?[]u8 } {
    if (proxy) |p| {
        return .{
            .response = try queryViaSocks5(allocator, host, port, packet, timeout_ms, bind_host, bind_port, p, max_response_len),
            .peer_ip = null,
        };
    }
    const deadline = net.Deadline.init(timeout_ms);
    const fd = try net.openDatagramConnected(host, port, tcp.netFamily(address_family), bind_host, bind_port);
    defer net.close(fd);
    try net.setNonblocking(fd);
    const peer_ip = net.peerAddr(allocator, fd) catch null;
    errdefer if (peer_ip) |ip| allocator.free(ip);
    try net.sendDatagramDeadline(fd, packet, deadline);
    const response = try recvOwnedDeadline(allocator, fd, max_response_len, deadline);
    return .{ .response = response, .peer_ip = peer_ip };
}

fn queryViaSocks5(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    packet: []const u8,
    timeout_ms: u32,
    bind_host: ?[]const u8,
    bind_port: u16,
    proxy: Proxy,
    max_response_len: usize,
) ![]u8 {
    const deadline = net.Deadline.init(timeout_ms);
    // Dial the SOCKS5 proxy and its UDP relay with `.any` so target `-4`/`-6`
    // does not break connecting to an IPv4/IPv6 proxy.
    const control_fd = try tcp.connectSocketDeadline(proxy.host, proxy.port, .any, bind_host, bind_port, deadline);
    defer net.close(control_fd);
    try socks5.handshake(control_fd, proxy, deadline);

    var relay_host_buf: [256]u8 = undefined;
    const relay = try socks5.udpAssociate(control_fd, proxy.host, deadline, &relay_host_buf);
    const relay_fd = try net.openDatagramConnected(relay.host, relay.port, .any, bind_host, bind_port);
    defer net.close(relay_fd);
    try net.setNonblocking(relay_fd);

    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(allocator);
    try socks5.appendUdpDomainPacket(allocator, &request, host, port, packet);
    net.sendDatagramDeadline(relay_fd, request.items, deadline) catch return error.Socks5UdpAssociateFailed;

    const buf = try allocator.alloc(u8, 65535);
    defer allocator.free(buf);
    while (true) {
        if (try net.recvDatagramNonblocking(relay_fd, buf)) |got| {
            const body = try socks5.udpPayload(buf[0..got]);
            if (body.len > max_response_len) return error.PayloadTooLarge;
            return allocator.dupe(u8, body);
        }
        try net.waitReadableDeadline(relay_fd, deadline);
    }
}

pub fn queryRace(
    io: std.Io,
    allocator: std.mem.Allocator,
    servers: []const Server,
    packet: []const u8,
    timeout_ms: u32,
    address_family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    max_response_len: usize,
    validate_response: *const fn (std.mem.Allocator, []const u8, []const u8) anyerror!void,
) !RaceResult {
    _ = io;
    if (servers.len == 0) return error.MissingServer;

    const deadline = net.Deadline.init(timeout_ms);
    const sockets = try allocator.alloc(net.Socket, servers.len);
    defer allocator.free(sockets);
    const server_indexes = try allocator.alloc(usize, servers.len);
    defer allocator.free(server_indexes);
    var active: usize = 0;
    defer {
        for (sockets[0..active]) |fd| net.close(fd);
    }

    var last_err: anyerror = error.NetworkFailed;
    for (servers, 0..) |server, server_index| {
        const fd = net.openDatagramConnected(server.host, server.port, tcp.netFamily(address_family), bind_host, bind_port) catch |err| {
            last_err = err;
            continue;
        };
        net.setNonblocking(fd) catch |err| {
            net.close(fd);
            last_err = err;
            continue;
        };
        net.sendDatagramDeadline(fd, packet, deadline) catch |err| {
            net.close(fd);
            last_err = err;
            continue;
        };
        sockets[active] = fd;
        server_indexes[active] = server_index;
        active += 1;
    }
    if (active == 0) return last_err;

    while (active != 0) {
        const remaining_ms = try deadline.remainingMs();
        const i = try net.pollReadableIndex(allocator, sockets[0..active], remaining_ms);
        const maybe_response = recvOwnedNonblocking(allocator, sockets[i], max_response_len) catch |err| {
            net.close(sockets[i]);
            last_err = err;
            active -= 1;
            sockets[i] = sockets[active];
            server_indexes[i] = server_indexes[active];
            continue;
        };
        const response = maybe_response orelse continue;
        validate_response(allocator, packet, response) catch |err| {
            allocator.free(response);
            net.close(sockets[i]);
            last_err = err;
            active -= 1;
            sockets[i] = sockets[active];
            server_indexes[i] = server_indexes[active];
            continue;
        };
        const peer_ip = net.peerAddr(allocator, sockets[i]) catch null;
        return .{ .response = response, .server_index = server_indexes[i], .peer_ip = peer_ip };
    }
    return last_err;
}

const stack_recv_limit: usize = 4096;

fn recvOwnedDeadline(allocator: std.mem.Allocator, fd: net.Socket, max_response_len: usize, deadline: net.Deadline) ![]u8 {
    if (max_response_len == 0 or max_response_len > std.math.maxInt(u16)) return error.InvalidBufsize;
    if (max_response_len <= stack_recv_limit) {
        var stack_buf: [stack_recv_limit]u8 = undefined;
        const slice = stack_buf[0..max_response_len];
        while (true) {
            if (try net.recvDatagramNonblocking(fd, slice)) |got| {
                return allocator.dupe(u8, slice[0..got]);
            }
            try net.waitReadableDeadline(fd, deadline);
        }
    }
    const buf = try allocator.alloc(u8, max_response_len);
    errdefer allocator.free(buf);
    while (true) {
        if (try net.recvDatagramNonblocking(fd, buf)) |got| {
            return allocator.realloc(buf, got);
        }
        try net.waitReadableDeadline(fd, deadline);
    }
}

fn recvOwnedNonblocking(allocator: std.mem.Allocator, fd: net.Socket, max_response_len: usize) !?[]u8 {
    if (max_response_len == 0 or max_response_len > std.math.maxInt(u16)) return error.InvalidBufsize;
    if (max_response_len <= stack_recv_limit) {
        var stack_buf: [stack_recv_limit]u8 = undefined;
        const slice = stack_buf[0..max_response_len];
        const got = (try net.recvDatagramNonblocking(fd, slice)) orelse return null;
        return try allocator.dupe(u8, slice[0..got]);
    }
    const buf = try allocator.alloc(u8, max_response_len);
    errdefer allocator.free(buf);
    const got = (try net.recvDatagramNonblocking(fd, buf)) orelse {
        allocator.free(buf);
        return null;
    };
    return try allocator.realloc(buf, got);
}
