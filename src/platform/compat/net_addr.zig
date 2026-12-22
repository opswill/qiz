// Cross-platform socket address formatting and peer address lookup helpers.
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const windows = std.os.windows;
const ws2 = windows.ws2_32;

const Socket = if (builtin.target.os.tag == .windows) usize else posix.socket_t;

const win = struct {
    extern "ws2_32" fn getpeername(s: usize, name: *ws2.sockaddr, namelen: *c_int) callconv(.winapi) c_int;
};

pub fn peerAddr(allocator: std.mem.Allocator, fd: Socket) ![]u8 {
    if (builtin.target.os.tag == .windows) return peerAddrWindows(allocator, fd);
    return peerAddrPosix(allocator, fd);
}

pub fn formatIpv4(allocator: std.mem.Allocator, bytes: [4]u8) ![]u8 {
    return allocator.print("{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] });
}

/// Formats an IPv6 address per RFC 5952 canonical compression, appending `%scope_id` when non-zero.
pub fn formatIpv6(allocator: std.mem.Allocator, addr: *const [16]u8, scope_id: u32) ![]u8 {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*g, i| {
        g.* = std.mem.readInt(u16, addr[i * 2 ..][0..2], .big);
    }

    var best_start: usize = 8;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < 8) {
        if (groups[i] != 0) {
            i += 1;
            continue;
        }
        const start = i;
        while (i < 8 and groups[i] == 0) : (i += 1) {}
        const run_len = i - start;
        if (run_len >= 2 and run_len > best_len) {
            best_start = start;
            best_len = run_len;
        }
    }

    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var idx: usize = 0;
    while (idx < 8) {
        if (best_len >= 2 and idx == best_start) {
            try w.writeAll("::");
            idx += best_len;
            continue;
        }
        if (idx > 0 and !(best_len >= 2 and idx == best_start + best_len)) {
            try w.writeByte(':');
        }
        try w.print("{x}", .{groups[idx]});
        idx += 1;
    }
    if (scope_id != 0) {
        try w.print("%{d}", .{scope_id});
    }
    return allocator.dupe(u8, w.buffered());
}

fn peerAddrPosix(allocator: std.mem.Allocator, fd: Socket) ![]u8 {
    var addr: posix.sockaddr.storage = undefined;
    var addrlen: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (posix.system.getpeername(fd, @ptrCast(&addr), &addrlen) != 0) return error.ResolveFailed;
    if (addrlen < @sizeOf(posix.sockaddr)) return error.ResolveFailed;
    const base: *const posix.sockaddr = @ptrCast(&addr);
    return switch (base.family) {
        posix.AF.INET => blk: {
            if (addrlen < @sizeOf(posix.sockaddr.in)) return error.ResolveFailed;
            const sa: *const posix.sockaddr.in = @ptrCast(@alignCast(&addr));
            break :blk formatIpv4(allocator, @bitCast(sa.addr));
        },
        posix.AF.INET6 => blk: {
            if (addrlen < @sizeOf(posix.sockaddr.in6)) return error.ResolveFailed;
            const sa: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&addr));
            break :blk formatIpv6(allocator, &sa.addr, sa.scope_id);
        },
        else => error.AddressFamilyUnsupported,
    };
}

fn peerAddrWindows(allocator: std.mem.Allocator, fd: Socket) ![]u8 {
    var addr: ws2.sockaddr.storage = undefined;
    var addrlen: c_int = @sizeOf(ws2.sockaddr.storage);
    if (win.getpeername(fd, @ptrCast(&addr), &addrlen) != 0) return error.ResolveFailed;
    if (addrlen < @sizeOf(ws2.sockaddr)) return error.ResolveFailed;
    const base: *const ws2.sockaddr = @ptrCast(&addr);
    return switch (base.family) {
        ws2.AF.INET => blk: {
            if (addrlen < @sizeOf(ws2.sockaddr.in)) return error.ResolveFailed;
            const sa: *const ws2.sockaddr.in = @ptrCast(@alignCast(&addr));
            break :blk formatIpv4(allocator, @bitCast(sa.addr));
        },
        ws2.AF.INET6 => blk: {
            if (addrlen < @sizeOf(ws2.sockaddr.in6)) return error.ResolveFailed;
            const sa: *const ws2.sockaddr.in6 = @ptrCast(@alignCast(&addr));
            break :blk formatIpv6(allocator, &sa.addr, sa.scope_id);
        },
        else => error.AddressFamilyUnsupported,
    };
}
