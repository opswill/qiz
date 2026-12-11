// Windows Winsock2 socket, non-blocking connect, WSAPoll, and datagram/stream I/O backend.
const std = @import("std");
const net = @import("net.zig");

const windows = std.os.windows;
const ws2 = windows.ws2_32;
const Socket = net.Socket;
const AddressFamily = net.AddressFamily;
const DatagramPeer = net.DatagramPeer;
const Deadline = net.Deadline;
const SockaddrStorage = net.SockaddrStorage;
const SocketKind = net.SocketKind;

pub const PollFd = extern struct {
    fd: usize,
    events: c_short,
    revents: c_short,
};

pub const POLLERR = win.POLLERR;
pub const POLLHUP = win.POLLHUP;
pub const POLLNVAL = win.POLLNVAL;
pub const POLLRDNORM = win.POLLRDNORM;
pub const POLLWRNORM = win.POLLWRNORM;

pub const LoopbackPair = struct {
    recv_fd: Socket,
    send_fd: Socket,
};

pub fn ensureInitialized() !void {
    return win.ensure();
}

pub fn wsaPoll(fds: []PollFd, timeout_ms: c_int) c_int {
    return win.WSAPoll(fds.ptr, @intCast(fds.len), timeout_ms);
}

/// Creates a connected non-blocking loopback TCP socket pair for Windows 10 WSAPoll wakeups.
pub fn createLoopbackPair() !LoopbackPair {
    try win.ensure();
    const listener = win.WSASocketA(ws2.AF.INET, ws2.SOCK.STREAM, ws2.IPPROTO.TCP, null, 0, win.WSA_FLAG_NO_HANDLE_INHERIT);
    if (listener == win.INVALID_SOCKET) return error.SocketFailed;
    defer closeSocket(listener);

    var bind_addr: ws2.sockaddr.in = .{
        .family = ws2.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
        .zero = .{ 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    if (win.bind(listener, @ptrCast(&bind_addr), @sizeOf(ws2.sockaddr.in)) != 0) return error.BindFailed;
    if (win.listen(listener, 1) != 0) return error.NetworkFailed;

    var bound_addr: ws2.sockaddr.in = undefined;
    var bound_len: c_int = @sizeOf(ws2.sockaddr.in);
    if (win.getsockname(listener, @ptrCast(&bound_addr), &bound_len) != 0) return error.NetworkFailed;

    const send_fd = win.WSASocketA(ws2.AF.INET, ws2.SOCK.STREAM, ws2.IPPROTO.TCP, null, 0, win.WSA_FLAG_NO_HANDLE_INHERIT);
    if (send_fd == win.INVALID_SOCKET) return error.SocketFailed;
    errdefer closeSocket(send_fd);

    if (win.connect(send_fd, @ptrCast(&bound_addr), bound_len) != 0) return mapWindowsConnectError(win.WSAGetLastError());

    const recv_fd = win.accept(listener, null, null);
    if (recv_fd == win.INVALID_SOCKET) return error.NetworkFailed;
    errdefer closeSocket(recv_fd);

    try setWindowsNonblocking(send_fd, true);
    try setWindowsNonblocking(recv_fd, true);
    setTcpNoDelay(send_fd) catch {};
    return .{ .recv_fd = recv_fd, .send_fd = send_fd };
}

pub fn closeSocket(fd: Socket) void {
    _ = win.closesocket(fd);
}

pub fn connectDatagramPeer(
    host_z: [:0]const u8,
    port_z: [:0]const u8,
    family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
) !DatagramPeer {
    try win.ensure();
    const hints = win.AddrInfo{
        .flags = win.AI_NUMERICSERV,
        .family = windowsFamily(family),
        .socktype = ws2.SOCK.DGRAM,
        .protocol = ws2.IPPROTO.UDP,
        .addrlen = 0,
        .canonname = null,
        .addr = null,
        .next = null,
    };
    var resolved: ?*win.AddrInfo = null;
    try mapWindowsGai(win.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved));
    defer if (resolved) |r| win.freeaddrinfo(r);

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
    info: *const win.AddrInfo,
    addr: *ws2.sockaddr,
    bind_host: ?[]const u8,
    bind_port: u16,
) !DatagramPeer {
    const fd = win.WSASocketA(info.family, info.socktype, info.protocol, null, 0, win.WSA_FLAG_NO_HANDLE_INHERIT);
    if (fd == win.INVALID_SOCKET) return error.SocketFailed;
    errdefer closeSocket(fd);

    if (bind_host != null or bind_port != 0) {
        try bindWindowsSocket(fd, info.family, info.socktype, info.protocol, bind_host, bind_port);
    }
    if (win.connect(fd, addr, @intCast(info.addrlen)) != 0) return mapWindowsConnectError(win.WSAGetLastError());

    var local = net.zeroSockaddrStorage();
    var local_len: c_int = @sizeOf(SockaddrStorage);
    if (win.getsockname(fd, @ptrCast(&local), &local_len) != 0 or local_len < 0 or @as(usize, @intCast(local_len)) > @sizeOf(SockaddrStorage)) {
        return error.NetworkFailed;
    }
    try setWindowsNonblocking(fd, true);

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
    overlapped: bool,
    deadline: ?Deadline,
) !Socket {
    try win.ensure();
    const hints = win.AddrInfo{
        .flags = win.AI_NUMERICSERV,
        .family = windowsFamily(family),
        .socktype = windowsSockType(kind),
        .protocol = windowsProtocol(kind),
        .addrlen = 0,
        .canonname = null,
        .addr = null,
        .next = null,
    };
    var resolved: ?*win.AddrInfo = null;
    try mapWindowsGai(win.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved));
    defer if (resolved) |r| win.freeaddrinfo(r);

    var last_err: ?anyerror = null;
    var it = resolved;
    while (it) |info| : (it = info.next) {
        try net.checkCancellation();
        const addr = info.addr orelse continue;
        return tryOpenCandidate(info, addr, bind_host, bind_port, kind, overlapped, deadline) catch |err| switch (err) {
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
    info: *const win.AddrInfo,
    addr: *ws2.sockaddr,
    bind_host: ?[]const u8,
    bind_port: u16,
    kind: SocketKind,
    overlapped: bool,
    deadline: ?Deadline,
) !Socket {
    const flags: u32 = win.WSA_FLAG_NO_HANDLE_INHERIT | (if (overlapped) win.WSA_FLAG_OVERLAPPED else @as(u32, 0));
    const fd = win.WSASocketA(info.family, info.socktype, info.protocol, null, 0, flags);
    if (fd == win.INVALID_SOCKET) return error.SocketFailed;
    errdefer closeSocket(fd);

    if (bind_host != null or bind_port != 0) {
        try bindWindowsSocket(fd, info.family, info.socktype, info.protocol, bind_host, bind_port);
    }
    try connectWindows(fd, addr, @intCast(info.addrlen), deadline);
    if (kind == .stream) try setWindowsNonblocking(fd, true);
    return fd;
}

pub fn send(fd: Socket, bytes: []const u8) !usize {
    try win.ensure();
    const chunk: c_int = @intCast(@min(bytes.len, @as(usize, std.math.maxInt(c_int))));
    const n = win.send(fd, bytes.ptr, chunk, 0);
    if (n <= 0) return error.SendFailed;
    return @intCast(n);
}

pub fn sendNonblocking(fd: Socket, bytes: []const u8) !usize {
    try win.ensure();
    const chunk: c_int = @intCast(@min(bytes.len, @as(usize, std.math.maxInt(c_int))));
    const n = win.send(fd, bytes.ptr, chunk, 0);
    if (n < 0) {
        return switch (win.WSAGetLastError()) {
            win.WSAEWOULDBLOCK => error.WouldBlock,
            else => error.SendFailed,
        };
    }
    return @intCast(n);
}

pub fn recv(fd: Socket, buf: []u8) !usize {
    try win.ensure();
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    const n = win.recv(fd, buf.ptr, chunk, 0);
    if (n < 0) {
        return switch (win.WSAGetLastError()) {
            win.WSAEWOULDBLOCK, win.WSAETIMEDOUT => error.Timeout,
            win.WSAECONNRESET, win.WSAECONNREFUSED => error.ConnectionRefused,
            else => error.RecvFailed,
        };
    }
    if (n == 0) return error.ConnectionClosed;
    return @intCast(n);
}

pub fn recvNonblocking(fd: Socket, buf: []u8) !?usize {
    try win.ensure();
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    const n = win.recv(fd, buf.ptr, chunk, 0);
    if (n < 0) {
        return switch (win.WSAGetLastError()) {
            win.WSAEWOULDBLOCK => null,
            win.WSAECONNRESET, win.WSAECONNREFUSED => error.ConnectionRefused,
            else => error.RecvFailed,
        };
    }
    return @intCast(n);
}

pub fn recvDatagramNonblocking(fd: Socket, buf: []u8) !?usize {
    try win.ensure();
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    const n = win.recv(fd, buf.ptr, chunk, 0);
    if (n < 0) {
        return switch (win.WSAGetLastError()) {
            win.WSAEWOULDBLOCK => null,
            win.WSAEMSGSIZE => error.PayloadTooLarge,
            win.WSAECONNRESET, win.WSAECONNREFUSED => error.ConnectionRefused,
            else => error.RecvFailed,
        };
    }
    return @intCast(n);
}

pub fn setRecvTimeout(fd: Socket, effective_ms: u32) !void {
    try win.ensure();
    var ms: u32 = @min(effective_ms, @as(u32, std.math.maxInt(i32)));
    if (win.setsockopt(fd, ws2.SOL.SOCKET, ws2.SO.RCVTIMEO, @ptrCast(&ms), @sizeOf(u32)) != 0) return error.NetworkFailed;
}

pub fn setTcpNoDelay(fd: Socket) !void {
    try win.ensure();
    const on: c_int = 1;
    if (win.setsockopt(fd, ws2.IPPROTO.TCP, ws2.TCP.NODELAY, @ptrCast(&on), @sizeOf(c_int)) != 0) return error.NetworkFailed;
}

pub fn setNonblocking(fd: Socket) !void {
    try setWindowsNonblocking(fd, true);
}

pub fn setRecvBufferBytes(fd: Socket, val: c_int) !void {
    try win.ensure();
    if (win.setsockopt(fd, ws2.SOL.SOCKET, ws2.SO.RCVBUF, @ptrCast(&val), @sizeOf(c_int)) != 0) return error.NetworkFailed;
}

pub fn pollReadableIndexOnce(allocator: std.mem.Allocator, sockets: []const Socket, clamped_ms: i32) !usize {
    try win.ensure();
    var stack_fds: [16]PollFd = undefined;
    const heap_fds = if (sockets.len > stack_fds.len) try allocator.alloc(PollFd, sockets.len) else null;
    defer if (heap_fds) |h| allocator.free(h);
    const fds = if (heap_fds) |h| h else stack_fds[0..sockets.len];
    for (sockets, 0..) |fd, i| fds[i] = .{ .fd = fd, .events = win.POLLRDNORM, .revents = 0 };
    const rc = win.WSAPoll(fds.ptr, @intCast(fds.len), clamped_ms);
    if (rc == 0) return error.Timeout;
    if (rc < 0) return error.NetworkFailed;
    for (fds, 0..) |fd, i| {
        if ((fd.revents & (win.POLLRDNORM | win.POLLHUP | win.POLLERR)) != 0) return i;
    }
    return error.NetworkFailed;
}

pub fn waitOnce(fd: Socket, want_read: bool, want_write: bool, clamped_ms: i32) !void {
    try win.ensure();
    const events: c_short = (if (want_read) win.POLLRDNORM else @as(c_short, 0)) | (if (want_write) win.POLLWRNORM else @as(c_short, 0));
    var fds = [_]PollFd{.{ .fd = fd, .events = events, .revents = 0 }};
    const rc = win.WSAPoll(&fds, 1, clamped_ms);
    if (rc == 0) return error.Timeout;
    if (rc < 0) return error.NetworkFailed;
}

fn bindWindowsSocket(fd: Socket, family: i32, socktype: i32, proto: i32, host_opt: ?[]const u8, port: u16) !void {
    const host = host_opt orelse if (family == ws2.AF.INET6) "::" else "0.0.0.0";
    var host_buf: [256]u8 = undefined;
    const host_z = try net.copySentinel(&host_buf, host);

    var port_buf: [8]u8 = undefined;
    const port_z = try std.mem.printSentinel(&port_buf, "{d}", .{port}, 0);
    const hints = win.AddrInfo{
        .flags = win.AI_NUMERICSERV | win.AI_PASSIVE,
        .family = family,
        .socktype = socktype,
        .protocol = proto,
        .addrlen = 0,
        .canonname = null,
        .addr = null,
        .next = null,
    };
    var resolved: ?*win.AddrInfo = null;
    if (win.getaddrinfo(host_z.ptr, port_z.ptr, &hints, &resolved) != 0) return error.BindResolveFailed;
    defer if (resolved) |r| win.freeaddrinfo(r);
    var it = resolved;
    while (it) |info| : (it = info.next) {
        try net.checkCancellation();
        const addr = info.addr orelse continue;
        if (win.bind(fd, addr, @intCast(info.addrlen)) == 0) return;
    }
    return error.BindFailed;
}

fn connectWindows(fd: Socket, addr: *ws2.sockaddr, addr_len: c_int, deadline: ?Deadline) !void {
    const dl = deadline orelse {
        if (win.connect(fd, addr, addr_len) != 0) return mapWindowsConnectError(win.WSAGetLastError());
        return;
    };
    _ = try dl.remainingMs();

    try setWindowsNonblocking(fd, true);
    defer setWindowsNonblocking(fd, false) catch {};

    if (win.connect(fd, addr, addr_len) == 0) return;
    const err = win.WSAGetLastError();
    switch (err) {
        win.WSAEWOULDBLOCK, win.WSAEINPROGRESS, win.WSAEALREADY => {},
        else => return mapWindowsConnectError(err),
    }

    // Use select() with writefds + exceptfds rather than WSAPoll() so failed
    // non-blocking connects fail fast on all Windows 10 builds (< 2004).
    try waitWindowsConnect(fd, dl);
    const so_err = try socketErrorWindows(fd);
    if (so_err != 0) return mapWindowsConnectError(so_err);
}

fn mapWindowsConnectError(code: c_int) anyerror {
    return switch (code) {
        win.WSAECONNREFUSED => error.ConnectionRefused,
        win.WSAETIMEDOUT => error.Timeout,
        win.WSAENETUNREACH => error.NetworkUnreachable,
        win.WSAEHOSTUNREACH => error.HostUnreachable,
        win.WSAEADDRNOTAVAIL => error.AddressNotAvailable,
        win.WSAEACCES => error.AccessDenied,
        else => error.NetworkFailed,
    };
}

fn waitWindowsConnect(fd: Socket, deadline: Deadline) !void {
    while (true) {
        try net.checkCancellation();
        const remaining = try deadline.remainingMs();
        const step_ms = if (net.hasActiveCancellation()) @min(remaining, net.cancellation_poll_ms) else remaining;
        var write_set: win.FdSet = .{ .fd_count = 1, .fd_array = .{fd} };
        var except_set: win.FdSet = .{ .fd_count = 1, .fd_array = .{fd} };
        var tv: win.TimeVal = .{
            .tv_sec = @intCast(step_ms / 1000),
            .tv_usec = @intCast((step_ms % 1000) * 1000),
        };
        const rc = win.select(0, null, &write_set, &except_set, &tv);
        if (rc > 0) return;
        if (rc < 0) return error.NetworkFailed;
        if (!net.hasActiveCancellation()) return error.Timeout;
    }
}

fn setWindowsNonblocking(fd: Socket, enabled: bool) !void {
    var mode: u32 = @intFromBool(enabled);
    if (win.ioctlsocket(fd, win.FIONBIO, &mode) != 0) return error.NetworkFailed;
}

fn socketErrorWindows(fd: Socket) !c_int {
    var value: c_int = 0;
    var len: c_int = @sizeOf(c_int);
    if (win.getsockopt(fd, ws2.SOL.SOCKET, ws2.SO.ERROR, @ptrCast(&value), &len) != 0) return error.NetworkFailed;
    return value;
}

fn mapWindowsGai(code: c_int) !void {
    return switch (code) {
        0 => {},
        win.WSATRY_AGAIN, win.WSANO_RECOVERY => error.NameServerFailure,
        win.EAI_NONAME, win.WSANO_DATA => error.UnknownHostName,
        win.WSAEAFNOSUPPORT => error.AddressFamilyUnsupported,
        else => error.ResolveFailed,
    };
}

fn windowsFamily(family: AddressFamily) c_int {
    return switch (family) {
        .any => ws2.AF.UNSPEC,
        .ipv4 => ws2.AF.INET,
        .ipv6 => ws2.AF.INET6,
    };
}

fn windowsSockType(kind: SocketKind) c_int {
    return switch (kind) {
        .stream => ws2.SOCK.STREAM,
        .datagram => ws2.SOCK.DGRAM,
    };
}

fn windowsProtocol(kind: SocketKind) c_int {
    return switch (kind) {
        .stream => ws2.IPPROTO.TCP,
        .datagram => ws2.IPPROTO.UDP,
    };
}

const win = struct {
    const INVALID_SOCKET: usize = ~@as(usize, 0);
    const AI_PASSIVE: c_int = 0x00000001;
    const AI_NUMERICSERV: c_int = 0x00000008;
    const POLLERR: c_short = 0x0001;
    const POLLHUP: c_short = 0x0002;
    const POLLNVAL: c_short = 0x0004;
    const POLLRDNORM: c_short = 0x0100;
    const POLLWRNORM: c_short = 0x0010;
    const EAI_NONAME: c_int = 11001;
    const WSATRY_AGAIN: c_int = 11002;
    const WSANO_RECOVERY: c_int = 11003;
    const WSANO_DATA: c_int = 11004;
    const FIONBIO: c_long = @bitCast(@as(u32, 0x8004667e));
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const WSAEACCES: c_int = 10013;
    const WSAEWOULDBLOCK: c_int = 10035;
    const WSAEINPROGRESS: c_int = 10036;
    const WSAEALREADY: c_int = 10037;
    const WSAEMSGSIZE: c_int = 10040;
    const WSAEAFNOSUPPORT: c_int = 10047;
    const WSAEADDRNOTAVAIL: c_int = 10049;
    const WSAENETUNREACH: c_int = 10051;
    const WSAECONNRESET: c_int = 10054;
    const WSAETIMEDOUT: c_int = 10060;
    const WSAECONNREFUSED: c_int = 10061;
    const WSAEHOSTUNREACH: c_int = 10065;

    const WSADATA = if (@sizeOf(usize) == 8) extern struct {
        wVersion: u16,
        wHighVersion: u16,
        iMaxSockets: u16,
        iMaxUdpDg: u16,
        lpVendorInfo: ?[*:0]u8,
        szDescription: [257]u8,
        szSystemStatus: [129]u8,
    } else extern struct {
        wVersion: u16,
        wHighVersion: u16,
        szDescription: [257]u8,
        szSystemStatus: [129]u8,
        iMaxSockets: u16,
        iMaxUdpDg: u16,
        lpVendorInfo: ?[*:0]u8,
    };

    const AddrInfo = extern struct {
        flags: c_int,
        family: c_int,
        socktype: c_int,
        protocol: c_int,
        addrlen: usize,
        canonname: ?[*:0]u8,
        addr: ?*ws2.sockaddr,
        next: ?*AddrInfo,
    };

    const FdSet = extern struct {
        fd_count: c_uint,
        fd_array: [1]usize,
    };

    const TimeVal = extern struct {
        tv_sec: c_long,
        tv_usec: c_long,
    };

    var ready = std.atomic.Value(bool).init(false);

    extern "ws2_32" fn WSAStartup(wVersionRequested: u16, lpWSAData: *WSADATA) callconv(.winapi) c_int;
    extern "ws2_32" fn WSASocketA(af: c_int, typ: c_int, protocol: c_int, lpProtocolInfo: ?*anyopaque, g: u32, dwFlags: u32) callconv(.winapi) usize;
    extern "ws2_32" fn closesocket(s: usize) callconv(.winapi) c_int;
    extern "ws2_32" fn connect(s: usize, name: *const ws2.sockaddr, namelen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn bind(s: usize, name: *const ws2.sockaddr, namelen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn listen(s: usize, backlog: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn accept(s: usize, addr: ?*ws2.sockaddr, addrlen: ?*c_int) callconv(.winapi) usize;
    extern "ws2_32" fn getsockname(s: usize, name: *ws2.sockaddr, namelen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(s: usize, cmd: c_long, argp: *u32) callconv(.winapi) c_int;
    extern "ws2_32" fn setsockopt(s: usize, level: c_int, optname: c_int, optval: [*]const u8, optlen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockopt(s: usize, level: c_int, optname: c_int, optval: [*]u8, optlen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn send(s: usize, buf: [*]const u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn recv(s: usize, buf: [*]u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getaddrinfo(node: [*:0]const u8, service: [*:0]const u8, hints: *const AddrInfo, res: *?*AddrInfo) callconv(.winapi) c_int;
    extern "ws2_32" fn freeaddrinfo(res: *AddrInfo) callconv(.winapi) void;
    extern "ws2_32" fn WSAPoll(fdarray: [*]PollFd, nfds: c_ulong, timeout: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn select(nfds: c_int, readfds: ?*FdSet, writefds: ?*FdSet, exceptfds: ?*FdSet, timeout: ?*const TimeVal) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;

    fn ensure() !void {
        if (ready.load(.acquire)) return;
        var data: WSADATA = undefined;
        if (WSAStartup(0x0202, &data) != 0) return error.NetworkFailed;
        ready.store(true, .release);
    }
};
