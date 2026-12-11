// Platform datagram batching helpers for UDP benchmark I/O.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");

const posix = std.posix;

/// Buffer slot for batch datagram I/O on a connected UDP socket.
/// `len` is filled with the received datagram size by recvmmsgConnectedNonblocking.
pub const MmsgBuf = struct {
    buf: []u8,
    len: usize = 0,
};

/// Batch-send datagrams on a connected UDP socket via sendmmsg (Linux).
/// Other platforms fall back to sequential send. Returns the number of
/// datagrams handed to the kernel; errors only when the first send fails.
pub fn sendmmsgConnected(fd: net.Socket, bufs: []const []const u8) !usize {
    if (bufs.len == 0) return 0;
    if (builtin.target.os.tag == .linux and bufs.len >= 2) {
        const linux = std.os.linux;
        var msgs: [64]linux.mmsghdr = undefined;
        var iovs: [64]posix.iovec = undefined;
        const batch = @min(bufs.len, msgs.len);
        for (bufs[0..batch], 0..) |buf, i| {
            iovs[i] = .{ .base = @constCast(buf.ptr), .len = buf.len };
            msgs[i] = .{
                .hdr = .{
                    .name = null,
                    .namelen = 0,
                    .iov = (&iovs[i])[0..1],
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                },
                .len = 0,
            };
        }
        const rc = linux.sendmmsg(@intCast(fd), &msgs, @intCast(batch), posix.MSG.DONTWAIT | posix.MSG.NOSIGNAL);
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => return 0,
            .AGAIN, .NOBUFS => return error.WouldBlock,
            else => return error.SendFailed,
        }
    }
    for (bufs, 0..) |buf, i| {
        const sent = net.sendNonblocking(fd, buf) catch |err| {
            if (i == 0) return err;
            return i;
        };
        if (sent != buf.len) return if (i == 0) error.SendFailed else i;
    }
    return bufs.len;
}

/// Batch-receive datagrams from a connected UDP socket without blocking.
/// Returns the number of datagrams received; error.WouldBlock when none
/// are queued. Uses recvmmsg on Linux and a non-blocking drain loop elsewhere.
pub fn recvmmsgConnectedNonblocking(fd: net.Socket, items: []MmsgBuf) !usize {
    if (items.len == 0) return 0;
    if (builtin.target.os.tag == .linux and items.len >= 2) {
        const linux = std.os.linux;
        var msgs: [64]linux.mmsghdr = undefined;
        var iovs: [64]posix.iovec = undefined;
        const batch = @min(items.len, msgs.len);
        for (items[0..batch], 0..) |*item, i| {
            iovs[i] = .{ .base = item.buf.ptr, .len = item.buf.len };
            msgs[i] = .{
                .hdr = .{
                    .name = null,
                    .namelen = 0,
                    .iov = (&iovs[i])[0..1],
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                },
                .len = 0,
            };
        }
        const rc = linux.recvmmsg(@intCast(fd), &msgs, @intCast(batch), posix.MSG.DONTWAIT, null);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .AGAIN => return error.WouldBlock,
            .INTR => return 0,
            .CONNREFUSED => return error.ConnectionRefused,
            else => return error.RecvFailed,
        }
        const count: usize = @intCast(rc);
        for (items[0..count], 0..) |*item, i| item.len = @intCast(msgs[i].len);
        return count;
    }
    var count: usize = 0;
    while (count < items.len) : (count += 1) {
        const n = (net.recvNonblocking(fd, items[count].buf) catch |err| {
            if (count == 0) return err;
            return count;
        }) orelse break;
        items[count].len = n;
    }
    if (count == 0) return error.WouldBlock;
    return count;
}
