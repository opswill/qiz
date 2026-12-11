// Cross-platform socket, connect, poll, and network I/O compatibility facade.
const std = @import("std");
const builtin = @import("builtin");
const net_addr = @import("net_addr.zig");
const net_posix = @import("net_posix.zig");
const net_windows = @import("net_windows.zig");

const is_windows = builtin.target.os.tag == .windows;

pub const Socket = if (is_windows) usize else std.posix.socket_t;
pub const SockaddrStorage = extern struct {
    bytes: [128]u8 align(8),
};

pub const DatagramPeer = struct {
    fd: Socket,
    local: SockaddrStorage,
    local_len: u32,
    remote: SockaddrStorage,
    remote_len: u32,

    pub fn close(self: *DatagramPeer) void {
        closeSocket(self.fd);
        self.* = undefined;
    }
};

/// Per-thread cancellation flag used by one multi-server race worker.
pub const Cancellation = struct {
    requested: std.atomic.Value(bool) = .init(false),

    pub const init: Cancellation = .{};

    pub fn request(self: *Cancellation) void {
        self.requested.store(true, .release);
    }

    fn check(self: *const Cancellation) !void {
        if (self.requested.load(.acquire)) return error.Canceled;
    }
};

threadlocal var active_cancellation: ?*Cancellation = null;
// Race-only polling keeps loser cleanup prompt without changing regular I/O.
pub const cancellation_poll_ms: u32 = 10;

pub fn swapCancellation(value: ?*Cancellation) ?*Cancellation {
    const old = active_cancellation;
    active_cancellation = value;
    return old;
}

pub fn checkCancellation() !void {
    if (active_cancellation) |cancellation| try cancellation.check();
}

pub fn hasActiveCancellation() bool {
    return active_cancellation != null;
}

pub const AddressFamily = enum {
    any,
    ipv4,
    ipv6,
};

pub const SocketKind = enum {
    stream,
    datagram,
};

pub const Deadline = struct {
    expires_ns: u64,

    pub fn init(timeout_ms: u32) Deadline {
        return .{ .expires_ns = monotonicNs() +| @as(u64, timeout_ms) * std.time.ns_per_ms };
    }

    pub fn remainingMs(self: Deadline) !u32 {
        const now = monotonicNs();
        if (now >= self.expires_ns) return error.Timeout;
        const ms = (self.expires_ns - now + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        return @intCast(@min(ms, std.math.maxInt(u32)));
    }
};

pub const peerAddr = net_addr.peerAddr;
pub const formatIpv4 = net_addr.formatIpv4;
pub const formatIpv6 = net_addr.formatIpv6;

pub fn close(fd: Socket) void {
    closeSocket(fd);
}

fn closeSocket(fd: Socket) void {
    if (is_windows) {
        net_windows.closeSocket(fd);
    } else {
        net_posix.closeSocket(fd);
    }
}

pub fn connectStream(host: []const u8, port: u16, family: AddressFamily, bind_host: ?[]const u8, bind_port: u16, timeout_ms: u32) !Socket {
    return connectStreamDeadline(host, port, family, bind_host, bind_port, .init(timeout_ms));
}

pub fn connectStreamDeadline(host: []const u8, port: u16, family: AddressFamily, bind_host: ?[]const u8, bind_port: u16, deadline: Deadline) !Socket {
    return openSocketWithFlags(host, port, family, bind_host, bind_port, .stream, false, deadline);
}

pub fn openDatagramConnected(host: []const u8, port: u16, family: AddressFamily, bind_host: ?[]const u8, bind_port: u16) !Socket {
    return openSocketWithFlags(host, port, family, bind_host, bind_port, .datagram, false, null);
}

pub fn openDatagramConnectedOverlapped(host: []const u8, port: u16, family: AddressFamily, bind_host: ?[]const u8, bind_port: u16) !Socket {
    return openSocketWithFlags(host, port, family, bind_host, bind_port, .datagram, true, null);
}

pub fn connectDatagramPeer(
    host: []const u8,
    port: u16,
    family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
) !DatagramPeer {
    try checkCancellation();
    var host_buf: [256]u8 = undefined;
    const host_z = try copySentinel(&host_buf, host);
    var port_buf: [8]u8 = undefined;
    const port_z = try std.mem.printSentinel(&port_buf, "{d}", .{port}, 0);
    if (is_windows) {
        return net_windows.connectDatagramPeer(host_z, port_z, family, bind_host, bind_port);
    }
    return net_posix.connectDatagramPeer(host_z, port_z, family, bind_host, bind_port);
}

pub fn send(fd: Socket, bytes: []const u8) !usize {
    if (bytes.len == 0) return 0;
    if (is_windows) return net_windows.send(fd, bytes);
    return net_posix.send(fd, bytes);
}

pub fn sendConnected(fd: Socket, bytes: []const u8) !void {
    const n = try send(fd, bytes);
    if (n != bytes.len) return error.SendFailed;
}

/// Non-blocking send. On Windows the caller must have configured `fd` as non-blocking.
/// Returns bytes written (may be < bytes.len) or `error.WouldBlock`.
pub fn sendNonblocking(fd: Socket, bytes: []const u8) !usize {
    if (bytes.len == 0) return 0;
    if (is_windows) return net_windows.sendNonblocking(fd, bytes);
    return net_posix.sendNonblocking(fd, bytes);
}

pub fn sendAllDeadline(fd: Socket, bytes: []const u8, deadline: Deadline) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const written = sendNonblocking(fd, bytes[off..]) catch |err| switch (err) {
            error.WouldBlock => {
                try waitWritableDeadline(fd, deadline);
                continue;
            },
            else => return err,
        };
        if (written == 0) return error.SendFailed;
        off += written;
    }
}

/// Sends a single datagram atomically without splitting partial writes across packets.
pub fn sendDatagramDeadline(fd: Socket, bytes: []const u8, deadline: Deadline) !void {
    if (bytes.len == 0) return;
    while (true) {
        const written = sendNonblocking(fd, bytes) catch |err| switch (err) {
            error.WouldBlock => {
                try waitWritableDeadline(fd, deadline);
                continue;
            },
            else => return err,
        };
        if (written != bytes.len) return error.SendFailed;
        return;
    }
}

pub fn recv(fd: Socket, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    if (is_windows) return net_windows.recv(fd, buf);
    return net_posix.recv(fd, buf);
}

pub fn setRecvTimeout(fd: Socket, timeout_ms: u32) !void {
    const effective_ms: u32 = if (timeout_ms == 0) 1 else timeout_ms;
    if (is_windows) return net_windows.setRecvTimeout(fd, effective_ms);
    return net_posix.setRecvTimeout(fd, effective_ms);
}

/// Non-blocking receive. On Windows the caller must have configured `fd` as non-blocking.
/// Returns `null` on would-block, `0` on stream EOF, or bytes read.
pub fn recvNonblocking(fd: Socket, buf: []u8) !?usize {
    if (buf.len == 0) return 0;
    if (is_windows) return net_windows.recvNonblocking(fd, buf);
    return net_posix.recvNonblocking(fd, buf);
}

/// Receives a single datagram without blocking, returning `error.PayloadTooLarge` if truncated.
pub fn recvDatagramNonblocking(fd: Socket, buf: []u8) !?usize {
    if (buf.len == 0) return error.PayloadTooLarge;
    if (is_windows) return net_windows.recvDatagramNonblocking(fd, buf);
    return net_posix.recvDatagramNonblocking(fd, buf);
}

pub fn readAllDeadline(fd: Socket, out: []u8, deadline: Deadline) !void {
    var off: usize = 0;
    while (off < out.len) {
        if (try recvNonblocking(fd, out[off..])) |n| {
            if (n == 0) return error.ConnectionClosed;
            off += n;
            continue;
        }
        try waitReadableDeadline(fd, deadline);
    }
}

pub fn waitReadable(fd: Socket, timeout_ms: u32) !void {
    return wait(fd, true, false, timeout_ms);
}

pub fn waitReady(fd: Socket, want_read: bool, want_write: bool, timeout_ms: u32) !void {
    return wait(fd, want_read, want_write, timeout_ms);
}

pub fn waitReadableDeadline(fd: Socket, deadline: Deadline) !void {
    return waitReadable(fd, try deadline.remainingMs());
}

pub fn waitWritableDeadline(fd: Socket, deadline: Deadline) !void {
    return wait(fd, false, true, try deadline.remainingMs());
}

pub fn waitReadyDeadline(fd: Socket, want_read: bool, want_write: bool, deadline: Deadline) !void {
    return wait(fd, want_read, want_write, try deadline.remainingMs());
}

pub fn pollReadableIndex(allocator: std.mem.Allocator, sockets: []const Socket, timeout_ms: u32) !usize {
    if (sockets.len == 0) return error.NetworkFailed;
    const deadline = Deadline.init(timeout_ms);
    while (true) {
        try checkCancellation();
        const remaining = try deadline.remainingMs();
        const step_ms = if (active_cancellation != null) @min(remaining, cancellation_poll_ms) else remaining;
        const clamped_ms: i32 = @intCast(@min(step_ms, @as(u32, std.math.maxInt(i32))));
        const idx = (if (is_windows)
            net_windows.pollReadableIndexOnce(allocator, sockets, clamped_ms)
        else
            net_posix.pollReadableIndexOnce(allocator, sockets, clamped_ms)) catch |err| switch (err) {
            error.Timeout => {
                if (active_cancellation != null) continue;
                return error.Timeout;
            },
            else => return err,
        };
        return idx;
    }
}

pub fn setTcpNoDelay(fd: Socket) !void {
    if (is_windows) return net_windows.setTcpNoDelay(fd);
    return net_posix.setTcpNoDelay(fd);
}

pub fn toCInt(fd: Socket) !c_int {
    return std.math.cast(c_int, fd) orelse return error.InvalidSocket;
}

pub fn setNonblocking(fd: Socket) !void {
    if (is_windows) return net_windows.setNonblocking(fd);
    return net_posix.setNonblocking(fd);
}

/// Best-effort enlargement of the kernel receive buffer (SO_RCVBUF); the
/// kernel may clamp the value to rmem_max without reporting an error.
pub fn setRecvBufferBytes(fd: Socket, bytes: u32) !void {
    const val: c_int = @intCast(@min(bytes, @as(u32, std.math.maxInt(c_int))));
    if (is_windows) return net_windows.setRecvBufferBytes(fd, val);
    return net_posix.setRecvBufferBytes(fd, val);
}

pub fn wait(fd: Socket, want_read: bool, want_write: bool, timeout_ms: u32) !void {
    if (active_cancellation == null) return waitOnce(fd, want_read, want_write, timeout_ms);
    const deadline = Deadline.init(timeout_ms);
    while (true) {
        try checkCancellation();
        const wait_ms = @min(try deadline.remainingMs(), cancellation_poll_ms);
        waitOnce(fd, want_read, want_write, wait_ms) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        return;
    }
}

pub fn zeroSockaddrStorage() SockaddrStorage {
    var storage: SockaddrStorage = undefined;
    @memset(std.mem.asBytes(&storage), 0);
    return storage;
}

pub fn copySentinel(buf: []u8, text: []const u8) ![:0]const u8 {
    if (text.len >= buf.len) return error.HostNameTooLong;
    @memcpy(buf[0..text.len], text);
    buf[text.len] = 0;
    return buf[0..text.len :0];
}

pub fn monotonicNs() u64 {
    const ns = std.Io.Clock.awake.now(std.Options.debug_io).toNanoseconds();
    if (ns <= 0) return 1;
    return @intCast(@min(@as(u128, @intCast(ns)), std.math.maxInt(u64)));
}

fn openSocketWithFlags(
    host: []const u8,
    port: u16,
    family: AddressFamily,
    bind_host: ?[]const u8,
    bind_port: u16,
    kind: SocketKind,
    overlapped: bool,
    deadline: ?Deadline,
) !Socket {
    try checkCancellation();
    var addr_buf: [256]u8 = undefined;
    const host_z = try copySentinel(&addr_buf, host);
    var port_buf: [8]u8 = undefined;
    const port_z = try std.mem.printSentinel(&port_buf, "{d}", .{port}, 0);
    if (is_windows) {
        return net_windows.openSocket(host_z, port_z, family, bind_host, bind_port, kind, overlapped, deadline);
    }
    return net_posix.openSocket(host_z, port_z, family, bind_host, bind_port, kind, deadline);
}

fn waitOnce(fd: Socket, want_read: bool, want_write: bool, timeout_ms: u32) !void {
    const clamped_ms: i32 = @intCast(@min(timeout_ms, @as(u32, std.math.maxInt(i32))));
    if (is_windows) return net_windows.waitOnce(fd, want_read, want_write, clamped_ms);
    return net_posix.waitOnce(fd, want_read, want_write, clamped_ms);
}
