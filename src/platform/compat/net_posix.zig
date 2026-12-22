// POSIX socket, non-blocking connect, poll, and datagram/stream I/O backend.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");

const posix = std.posix;
const Socket = net.Socket;
const AddressFamily = net.AddressFamily;
const DatagramPeer = net.DatagramPeer;
const Deadline = net.Deadline;
const SockaddrStorage = net.SockaddrStorage;
const SocketKind = net.SocketKind;

pub fn closeSocket(fd: Socket) void {
    _ = posix.system.close(fd);
}

pub fn connectDatagramPeer(
    host_z: [:0]const u8,
    port_z: [:0]const u8,
    family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
) !DatagramPeer {
    const hints: posix.addrinfo = .{
        .flags = .{ .NUMERICSERV = true },
        .family = posixFamily(family),
        .socktype = posix.SOCK.DGRAM,
        .protocol = posix.IPPROTO.UDP,
        .canonname = null,
        .addr = null,
        .addrlen = 0,
        .next = null,
    };
    var resolved: ?*posix.addrinfo = null;
    try mapPosixGai(posix.system.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved));
    defer if (resolved) |r| posix.system.freeaddrinfo(r);

    var last_bind_err: ?anyerror = null;
    var it = resolved;
    while (it) |info| : (it = info.next) {
        try net.checkCancellation();
        const addr = info.addr orelse continue;
        if (info.addrlen > @sizeOf(SockaddrStorage)) continue;
        return tryConnectDatagramCandidate(info, addr, bind_host, bind_port) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.BindResolveFailed, error.BindFailed => {
                last_bind_err = err;
                continue;
            },
            else => continue,
        };
    }
    return last_bind_err orelse error.NetworkFailed;
}

fn tryConnectDatagramCandidate(
    info: *const posix.addrinfo,
    addr: *posix.sockaddr,
    bind_host: ?[]const u8,
    bind_port: u16,
) !DatagramPeer {
    const fd = try createPosixSocket(info.family, info.socktype, info.protocol);
    errdefer closeSocket(fd);

    if (bind_host != null or bind_port != 0) {
        try bindPosixSocket(fd, info.family, info.socktype, info.protocol, bind_host, bind_port);
    }
    try connectPosixBlocking(fd, addr, info.addrlen);

    var local = net.zeroSockaddrStorage();
    var local_len: posix.socklen_t = @sizeOf(SockaddrStorage);
    if (posix.system.getsockname(fd, @ptrCast(&local), &local_len) != 0 or local_len > @sizeOf(SockaddrStorage)) {
        return error.NetworkFailed;
    }
    try setNonblocking(fd);

    var remote = net.zeroSockaddrStorage();
    @memcpy(std.mem.asBytes(&remote)[0..info.addrlen], @as([*]const u8, @ptrCast(addr))[0..info.addrlen]);
    return .{
        .fd = fd,
        .local = local,
        .local_len = @intCast(local_len),
        .remote = remote,
        .remote_len = @intCast(info.addrlen),
    };
}

pub fn openSocket(
    host_z: [:0]const u8,
    port_z: [:0]const u8,
    family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    kind: SocketKind,
    deadline: ?Deadline,
) !Socket {
    const hints: posix.addrinfo = .{
        .flags = .{ .NUMERICSERV = true },
        .family = posixFamily(family),
        .socktype = sockType(kind),
        .protocol = protocol(kind),
        .canonname = null,
        .addr = null,
        .addrlen = 0,
        .next = null,
    };
    var resolved: ?*posix.addrinfo = null;
    try mapPosixGai(posix.system.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved));
    defer if (resolved) |r| posix.system.freeaddrinfo(r);

    var last_err: ?anyerror = null;
    var it = resolved;
    while (it) |info| : (it = info.next) {
        try net.checkCancellation();
        const addr = info.addr orelse continue;
        return tryOpenCandidate(info, addr, bind_host, bind_port, kind, deadline) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                last_err = err;
                if (deadline) |dl| {
                    _ = dl.remainingMs() catch return error.Timeout;
                }
                continue;
            },
        };
    }
    return last_err orelse error.NetworkFailed;
}

fn tryOpenCandidate(
    info: *const posix.addrinfo,
    addr: *posix.sockaddr,
    bind_host: ?[]const u8,
    bind_port: u16,
    kind: SocketKind,
    deadline: ?Deadline,
) !Socket {
    const fd = try createPosixSocket(info.family, info.socktype, info.protocol);
    errdefer closeSocket(fd);

    if (bind_host != null or bind_port != 0) {
        try bindPosixSocket(fd, info.family, info.socktype, info.protocol, bind_host, bind_port);
    }
    try connectPosix(fd, addr, info.addrlen, deadline);
    if (kind == .stream) try setNonblocking(fd);
    return fd;
}

pub fn send(fd: Socket, bytes: []const u8) !usize {
    const flags: u32 = if (@hasDecl(posix.MSG, "NOSIGNAL")) posix.MSG.NOSIGNAL else 0;
    while (true) {
        const n = posix.system.send(fd, bytes.ptr, bytes.len, flags);
        switch (posix.errno(n)) {
            .SUCCESS => {
                if (n == 0) return error.SendFailed;
                return @intCast(n);
            },
            .INTR => continue,
            else => return error.SendFailed,
        }
    }
}

pub fn sendNonblocking(fd: Socket, bytes: []const u8) !usize {
    const nosignal: u32 = if (@hasDecl(posix.MSG, "NOSIGNAL")) posix.MSG.NOSIGNAL else 0;
    const flags: u32 = nosignal | posix.MSG.DONTWAIT;
    while (true) {
        const n = posix.system.send(fd, bytes.ptr, bytes.len, flags);
        switch (posix.errno(n)) {
            .SUCCESS => return @intCast(n),
            .INTR => continue,
            // macOS/BSD report ENOBUFS instead of EAGAIN when a datagram send queue is full.
            .AGAIN, .NOBUFS => return error.WouldBlock,
            else => return error.SendFailed,
        }
    }
}

pub fn recv(fd: Socket, buf: []u8) !usize {
    while (true) {
        const n = posix.system.recv(fd, buf.ptr, buf.len, 0);
        switch (posix.errno(n)) {
            .SUCCESS => {
                if (n == 0) return error.ConnectionClosed;
                return @intCast(n);
            },
            .INTR => continue,
            .AGAIN => return error.Timeout,
            .CONNRESET, .CONNREFUSED => return error.ConnectionRefused,
            else => return error.RecvFailed,
        }
    }
}

pub fn recvNonblocking(fd: Socket, buf: []u8) !?usize {
    while (true) {
        const n = posix.system.recv(fd, buf.ptr, buf.len, posix.MSG.DONTWAIT);
        switch (posix.errno(n)) {
            .SUCCESS => return @intCast(n),
            .INTR => continue,
            .AGAIN => return null,
            .CONNRESET, .CONNREFUSED => return error.ConnectionRefused,
            else => return error.RecvFailed,
        }
    }
}

pub fn recvDatagramNonblocking(fd: Socket, buf: []u8) !?usize {
    const trunc_flag: u32 = if (@hasDecl(posix.MSG, "TRUNC")) posix.MSG.TRUNC else 0;
    while (true) {
        const n = posix.system.recv(fd, buf.ptr, buf.len, posix.MSG.DONTWAIT | trunc_flag);
        switch (posix.errno(n)) {
            .SUCCESS => {
                const got: usize = @intCast(n);
                if (got > buf.len) return error.PayloadTooLarge;
                return got;
            },
            .INTR => continue,
            .AGAIN => return null,
            .CONNRESET, .CONNREFUSED => return error.ConnectionRefused,
            else => return error.RecvFailed,
        }
    }
}

pub fn setRecvTimeout(fd: Socket, effective_ms: u32) !void {
    var tv: posix.timeval = .{
        .sec = @intCast(effective_ms / 1000),
        .usec = @intCast((effective_ms % 1000) * 1000),
    };
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
}

pub fn setTcpNoDelay(fd: Socket) !void {
    const on: c_int = 1;
    try posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, std.mem.asBytes(&on));
}

pub fn setNonblocking(fd: Socket) !void {
    const flags = try posixFcntlGetFl(fd);
    try posixFcntlSetFl(fd, flags | posixNonblockFlag());
}

pub fn setRecvBufferBytes(fd: Socket, val: c_int) !void {
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&val));
}

pub fn pollReadableIndexOnce(allocator: std.mem.Allocator, sockets: []const Socket, clamped_ms: i32) !usize {
    var stack_fds: [16]posix.pollfd = undefined;
    const heap_fds = if (sockets.len > stack_fds.len) try allocator.alloc(posix.pollfd, sockets.len) else null;
    defer if (heap_fds) |h| allocator.free(h);
    const fds = if (heap_fds) |h| h else stack_fds[0..sockets.len];
    for (sockets, 0..) |fd, i| {
        fds[i] = .{ .fd = fd, .events = posix.POLL.IN, .revents = 0 };
    }
    if (try posix.poll(fds, clamped_ms) == 0) return error.Timeout;
    for (fds, 0..) |fd, i| {
        if ((fd.revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR)) != 0) return i;
    }
    return error.NetworkFailed;
}

pub fn waitOnce(fd: Socket, want_read: bool, want_write: bool, clamped_ms: i32) !void {
    const events: i16 = (if (want_read) @as(i16, posix.POLL.IN) else @as(i16, 0)) | (if (want_write) @as(i16, posix.POLL.OUT) else @as(i16, 0));
    var fds = [_]posix.pollfd{.{
        .fd = fd,
        .events = events,
        .revents = 0,
    }};
    if (try posix.poll(&fds, clamped_ms) == 0) return error.Timeout;
}

fn bindPosixSocket(fd: Socket, family: i32, socktype: i32, proto: i32, host_opt: ?[]const u8, port: u16) !void {
    const host = host_opt orelse if (family == posix.AF.INET6) "::" else "0.0.0.0";
    var host_buf: [256]u8 = undefined;
    const host_z = try net.copySentinel(&host_buf, host);

    var port_buf: [8]u8 = undefined;
    const port_z = try std.mem.printSentinel(&port_buf, "{d}", .{port}, 0);
    const hints: posix.addrinfo = .{
        .flags = .{ .NUMERICSERV = true, .PASSIVE = true },
        .family = family,
        .socktype = socktype,
        .protocol = proto,
        .canonname = null,
        .addr = null,
        .addrlen = 0,
        .next = null,
    };
    var resolved: ?*posix.addrinfo = null;
    switch (posix.system.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved)) {
        @as(posix.system.EAI, @fromBackingInt(@intCast(0))) => {},
        else => return error.BindResolveFailed,
    }
    defer if (resolved) |r| posix.system.freeaddrinfo(r);
    var it = resolved;
    while (it) |info| : (it = info.next) {
        try net.checkCancellation();
        const addr = info.addr orelse continue;
        if (posix.system.bind(fd, addr, info.addrlen) == 0) return;
    }
    return error.BindFailed;
}

fn connectPosixBlocking(fd: Socket, addr: *posix.sockaddr, addr_len: posix.socklen_t) !void {
    while (true) {
        const rc = posix.system.connect(fd, addr, addr_len);
        const err = posix.errno(rc);
        switch (err) {
            .SUCCESS => return,
            .INTR => continue,
            else => return mapPosixConnectErrno(err),
        }
    }
}

fn connectPosix(fd: Socket, addr: *posix.sockaddr, addr_len: posix.socklen_t, deadline: ?Deadline) !void {
    const timeout = if (deadline) |value| try value.remainingMs() else return connectPosixBlocking(fd, addr, addr_len);

    const flags = try posixFcntlGetFl(fd);
    try posixFcntlSetFl(fd, flags | posixNonblockFlag());
    defer posixFcntlSetFl(fd, flags) catch {};

    while (true) {
        const rc = posix.system.connect(fd, addr, addr_len);
        const err = posix.errno(rc);
        switch (err) {
            .SUCCESS, .ISCONN => return,
            .INTR => continue,
            .INPROGRESS, .ALREADY, .AGAIN => break,
            else => return mapPosixConnectErrno(err),
        }
    }

    try net.wait(fd, false, true, timeout);
    const so_err = try socketErrorPosix(fd);
    if (so_err != 0) return mapPosixConnectCode(so_err);
}

fn mapPosixConnectCode(code: c_int) anyerror {
    if (code <= 0) return error.NetworkFailed;
    const raw: u16 = std.math.cast(u16, code) orelse return error.NetworkFailed;
    return mapPosixConnectErrno(@fromBackingInt(@intCast(raw)));
}

fn mapPosixConnectErrno(err: posix.E) anyerror {
    return switch (err) {
        .CONNREFUSED => error.ConnectionRefused,
        .TIMEDOUT => error.Timeout,
        .NETUNREACH => error.NetworkUnreachable,
        .HOSTUNREACH => error.HostUnreachable,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .ACCES, .PERM => error.AccessDenied,
        else => error.NetworkFailed,
    };
}

fn createPosixSocket(family: i32, socktype: i32, proto: i32) !Socket {
    if (family < 0 or socktype < 0 or proto < 0) return error.SocketFailed;
    try net.checkCancellation();
    const cloexec_flag: u32 = if (!builtin.target.os.tag.isDarwin() and @hasDecl(posix.SOCK, "CLOEXEC")) posix.SOCK.CLOEXEC else 0;
    const fd: Socket = while (true) {
        const rc = posix.system.socket(@intCast(family), @as(u32, @intCast(socktype)) | cloexec_flag, @intCast(proto));
        switch (posix.errno(rc)) {
            .SUCCESS => break @intCast(rc),
            .INTR => continue,
            else => return error.SocketFailed,
        }
    };
    errdefer closeSocket(fd);
    if (cloexec_flag == 0) try setPosixCloseOnExec(fd);
    if (comptime builtin.target.os.tag.isDarwin()) {
        const on: c_int = 1;
        _ = posix.system.setsockopt(fd, posix.SOL.SOCKET, std.c.SO.NOSIGPIPE, std.mem.asBytes(&on).ptr, @sizeOf(c_int));
    }
    return fd;
}

fn posixNonblockFlag() c_int {
    return @intCast(@backingInt(posix.O{ .NONBLOCK = true }));
}

fn posixFcntlGetFl(fd: Socket) !c_int {
    while (true) {
        const rc = posix.system.fcntl(fd, posix.F.GETFL, @as(c_int, 0));
        if (rc != -1) return @intCast(rc);
        if (posix.errno(rc) == .INTR) continue;
        return error.NetworkFailed;
    }
}

fn posixFcntlSetFl(fd: Socket, flags: c_int) !void {
    while (true) {
        const rc = posix.system.fcntl(fd, posix.F.SETFL, flags);
        if (rc != -1) return;
        if (posix.errno(rc) == .INTR) continue;
        return error.NetworkFailed;
    }
}

fn setPosixCloseOnExec(fd: Socket) !void {
    while (true) {
        const rc = posix.system.fcntl(fd, posix.F.SETFD, @as(c_int, posix.FD_CLOEXEC));
        if (rc != -1) return;
        if (posix.errno(rc) == .INTR) continue;
        return error.SocketFailed;
    }
}

fn socketErrorPosix(fd: Socket) !c_int {
    var value: c_int = 0;
    var len: std.c.socklen_t = @sizeOf(c_int);
    if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.ERROR, &value, &len) != 0) return error.NetworkFailed;
    return value;
}

fn mapPosixGai(code: posix.system.EAI) !void {
    if (code == @as(posix.system.EAI, @fromBackingInt(@intCast(0)))) return;
    if (comptime @hasField(posix.system.EAI, "NODATA")) {
        if (code == .NODATA) return error.UnknownHostName;
    }
    if (comptime @hasField(posix.system.EAI, "ADDRFAMILY")) {
        if (code == .ADDRFAMILY) return error.AddressFamilyUnsupported;
    }
    return switch (code) {
        .AGAIN, .FAIL => error.NameServerFailure,
        .NONAME => error.UnknownHostName,
        .FAMILY => error.AddressFamilyUnsupported,
        else => error.ResolveFailed,
    };
}

fn posixFamily(family: AddressFamily) i32 {
    return switch (family) {
        .any => posix.AF.UNSPEC,
        .ipv4 => posix.AF.INET,
        .ipv6 => posix.AF.INET6,
    };
}

fn sockType(kind: SocketKind) i32 {
    return switch (kind) {
        .stream => posix.SOCK.STREAM,
        .datagram => posix.SOCK.DGRAM,
    };
}

fn protocol(kind: SocketKind) i32 {
    return switch (kind) {
        .stream => posix.IPPROTO.TCP,
        .datagram => posix.IPPROTO.UDP,
    };
}
