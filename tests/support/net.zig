// Cross-platform std.Io loopback networking, timeouts, and cancellable fixture tasks.
const std = @import("std");
const builtin = @import("builtin");
pub const io = std.testing.io;
pub const Task = std.Io.Future(anyerror!void);

pub const UdpTcpPair = struct {
    udp: std.Io.net.Socket,
    tcp: std.Io.net.Server,
    port: u16,
};

pub fn listen(port: u16) !std.Io.net.Server {
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    return address.listen(io, .{});
}

pub fn bindUdp(port: u16) !std.Io.net.Socket {
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    return address.bind(io, .{ .mode = .dgram, .protocol = .udp });
}

pub fn isPeerGone(err: anyerror) bool {
    return switch (err) {
        error.PortUnreachable,
        error.ConnectionResetByPeer,
        error.ConnectionRefused,
        error.ConnectionAborted,
        error.BrokenPipe,
        error.EndOfStream,
        => true,
        else => false,
    };
}

fn isBindRetryable(err: anyerror) bool {
    return switch (err) {
        error.AddressInUse,
        error.AccessDenied,
        error.PermissionDenied,
        error.Unexpected,
        => true,
        else => false,
    };
}

/// Binds a loopback UDP socket and TCP listener on the same port.
/// Tries an OS-assigned UDP ephemeral port first, then probes random ports
/// below the Windows dynamic/Hyper-V exclusion range (49152-65535) so retries
/// never stall inside a contiguous 100-port Windows excluded block.
pub fn bindUdpTcpPair() !UdpTcpPair {
    var udp_sock: std.Io.net.Socket = undefined;
    for (0..128) |attempt| {
        const requested_port: u16 = if (attempt == 0) 0 else blk: {
            var rand_bytes: [2]u8 = undefined;
            io.random(&rand_bytes);
            break :blk 10000 + (std.mem.readInt(u16, &rand_bytes, .little) % 39001);
        };
        udp_sock = bindUdp(requested_port) catch |err| {
            if (isBindRetryable(err)) continue;
            return err;
        };
        const bound_port = udp_sock.address.getPort();
        const tcp_srv = listen(bound_port) catch |err| {
            udp_sock.close(io);
            if (isBindRetryable(err)) continue;
            return err;
        };
        return .{ .udp = udp_sock, .tcp = tcp_srv, .port = bound_port };
    }
    return error.AddressInUse;
}

pub fn timeout(ms: u32) std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
}

pub fn sleep(ms: u32) !void {
    try std.Io.sleep(io, .fromMilliseconds(ms), .awake);
}

pub fn stop(task: *?Task) void {
    if (task.*) |*running| running.cancel(io) catch |err| switch (err) {
        error.Canceled, error.EndOfStream, error.ConnectionResetByPeer, error.PortUnreachable, error.SocketUnconnected, error.BrokenPipe, error.ConnectionAborted, error.ConnectionRefused => {},
        else => std.debug.panic("local network fixture failed: {s}", .{@errorName(err)}),
    };
    task.* = null;
}

pub fn accept(server: *std.Io.net.Server, ms: u32) !std.Io.net.Stream {
    const Result = union(enum) { stream: std.Io.net.Server.AcceptError!std.Io.net.Stream, timer: std.Io.Cancelable!void };
    var results: [2]Result = undefined;
    var select = std.Io.Select(Result).init(io, &results);
    defer while (select.cancel()) |result| switch (result) {
        .stream => |stream| if (stream) |s| s.close(io) else |_| {},
        .timer => {},
    };
    try select.concurrent(.stream, std.Io.net.Server.accept, .{ server, io });
    try select.concurrent(.timer, std.Io.sleep, .{ io, .fromMilliseconds(ms), .awake });
    return switch (try select.await()) {
        .stream => |stream| try stream,
        .timer => |result| {
            try result;
            return error.Timeout;
        },
    };
}

pub fn receiveTimeout(socket: *const std.Io.net.Socket, buffer: []u8, ms: u32) !std.Io.net.IncomingMessage {
    if (builtin.os.tag != .windows) {
        return socket.receiveTimeout(io, buffer, timeout(ms));
    }
    // Zig 0.17.1 std.Io.Threaded returns error.ConcurrencyUnavailable for Windows batch
    // socket timeouts; race a cancelable synchronous receive against a timer instead.
    const Result = union(enum) {
        msg: std.Io.net.Socket.ReceiveError!std.Io.net.IncomingMessage,
        timer: std.Io.Cancelable!void,
    };
    var results: [2]Result = undefined;
    var select = std.Io.Select(Result).init(io, &results);
    errdefer while (select.cancel()) |_| {};
    try select.concurrent(.msg, std.Io.net.Socket.receive, .{ socket, io, buffer });
    try select.concurrent(.timer, std.Io.sleep, .{ io, .fromMilliseconds(ms), .awake });
    return switch (try select.await()) {
        .msg => |msg| blk: {
            while (select.cancel()) |_| {}
            break :blk try msg;
        },
        .timer => |result| blk: {
            var late_msg: ?std.Io.net.IncomingMessage = null;
            while (select.cancel()) |canceled| switch (canceled) {
                .msg => |msg| if (msg) |value| {
                    late_msg = value;
                } else |_| {},
                .timer => {},
            };
            if (late_msg) |value| break :blk value;
            try result;
            break :blk error.Timeout;
        },
    };
}

fn operateWithDeadline(op: std.Io.Operation, deadline: std.Io.Timeout) !std.Io.Operation.Result {
    if (builtin.os.tag != .windows) {
        return io.operateTimeout(op, deadline);
    }
    const remaining = deadline.toDurationFromNow(io) orelse return io.operate(op);
    if (remaining.raw.nanoseconds <= 0) return error.Timeout;
    const Result = union(enum) {
        op: std.Io.Cancelable!std.Io.Operation.Result,
        timer: std.Io.Cancelable!void,
    };
    var results: [2]Result = undefined;
    var select = std.Io.Select(Result).init(io, &results);
    defer while (select.cancel()) |_| {};
    try select.concurrent(.op, std.Io.operate, .{ io, op });
    try select.concurrent(.timer, std.Io.sleep, .{ io, remaining.raw, remaining.clock });
    return switch (try select.await()) {
        .op => |result| try result,
        .timer => |result| {
            try result;
            return error.Timeout;
        },
    };
}

pub fn read(stream: std.Io.net.Stream, buffer: []u8, deadline: std.Io.Timeout) !usize {
    var chunks = [_][]u8{buffer};
    return (try (try operateWithDeadline(.{ .net_read = .{ .socket_handle = stream.socket.handle, .data = &chunks } }, deadline)).net_read).data_len;
}

pub fn readAll(stream: std.Io.net.Stream, buffer: []u8) !void {
    const deadline = timeout(15000).toDeadline(io);
    var pos: usize = 0;
    while (pos < buffer.len) {
        const n = try read(stream, buffer[pos..], deadline);
        if (n == 0) return error.EndOfStream;
        pos += n;
    }
}

pub fn writeAll(stream: std.Io.net.Stream, buffer: []const u8) !void {
    const deadline = timeout(15000).toDeadline(io);
    var pos: usize = 0;
    while (pos < buffer.len) {
        const chunks = [_][]const u8{buffer[pos..]};
        const n = try (try operateWithDeadline(.{ .net_write = .{ .socket_handle = stream.socket.handle, .data = &chunks } }, deadline)).net_write;
        if (n == 0) return error.EndOfStream;
        pos += n;
    }
}
