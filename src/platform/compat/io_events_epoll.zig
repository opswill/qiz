// Linux zero-allocation epoll readiness poller with native eventfd wakeup.
const std = @import("std");
const io_events = @import("io_events.zig");
const net = @import("net.zig");

const linux = std.os.linux;
const Socket = net.Socket;
const Event = io_events.Event;

const MAX_WAIT_EVENTS: usize = 256;
const WAKE_KEY: u64 = 0;

pub const Poller = struct {
    fd: i32 = -1,
    wake_fd: i32 = -1,

    pub fn init(allocator: std.mem.Allocator) !Poller {
        _ = allocator;
        const ep_raw = linux.epoll_create1(@intCast(linux.EPOLL.CLOEXEC));
        const ep_rc: isize = @bitCast(ep_raw);
        if (ep_rc < 0) return error.EventLoopInitFailed;
        const fd: i32 = @intCast(ep_rc);
        errdefer _ = linux.close(fd);

        const efd_raw = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
        if (linux.errno(efd_raw) != .SUCCESS) return error.EventLoopInitFailed;
        const wake_fd: i32 = @intCast(efd_raw);
        errdefer _ = linux.close(wake_fd);

        var wake_ev: linux.epoll_event = .{
            .events = linux.EPOLL.IN,
            .data = .{ .u64 = WAKE_KEY },
        };
        const ctl_rc: isize = @bitCast(linux.epoll_ctl(fd, linux.EPOLL.CTL_ADD, wake_fd, &wake_ev));
        if (ctl_rc < 0) return error.EventLoopInitFailed;

        return .{ .fd = fd, .wake_fd = wake_fd };
    }

    pub fn deinit(self: *Poller) void {
        if (self.wake_fd >= 0) _ = linux.close(self.wake_fd);
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.wake_fd = -1;
        self.fd = -1;
    }

    pub fn kind(self: *const Poller) io_events.StreamPollerKind {
        _ = self;
        return .epoll;
    }

    pub fn add(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        var ev = try epollEvent(token, read, write);
        const raw = linux.epoll_ctl(self.fd, linux.EPOLL.CTL_ADD, @intCast(fd), &ev);
        const rc: isize = @bitCast(raw);
        if (rc < 0) {
            if (linux.errno(raw) == .EXIST) {
                const mod_rc: isize = @bitCast(linux.epoll_ctl(self.fd, linux.EPOLL.CTL_MOD, @intCast(fd), &ev));
                if (mod_rc < 0) return error.EventLoopAddFailed;
                return;
            }
            return error.EventLoopAddFailed;
        }
    }

    pub fn mod(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        var ev = try epollEvent(token, read, write);
        const rc: isize = @bitCast(linux.epoll_ctl(self.fd, linux.EPOLL.CTL_MOD, @intCast(fd), &ev));
        if (rc < 0) return error.EventLoopModFailed;
    }

    pub fn del(self: *Poller, fd: Socket) void {
        if (self.fd < 0) return;
        var ev: linux.epoll_event = std.mem.zeroes(linux.epoll_event);
        _ = linux.epoll_ctl(self.fd, linux.EPOLL.CTL_DEL, @intCast(fd), &ev);
    }

    pub fn wait(self: *Poller, out: []Event, timeout_ms: u32) !usize {
        if (out.len == 0) return 0;
        const maxevents = @min(out.len, MAX_WAIT_EVENTS);
        var epoll_events: [MAX_WAIT_EVENTS]linux.epoll_event = undefined;
        const clamped_ms: i32 = @intCast(@min(timeout_ms, @as(u32, std.math.maxInt(i32))));
        const raw = linux.epoll_wait(self.fd, &epoll_events, @intCast(maxevents), clamped_ms);
        const rc: isize = @bitCast(raw);
        if (rc < 0) {
            if (linux.errno(raw) == .INTR) return 0;
            return error.EventLoopWaitFailed;
        }
        const count: usize = @intCast(rc);
        for (epoll_events[0..count], out[0..count]) |ee, *dst| {
            if (ee.data.u64 == WAKE_KEY) {
                self.drainWake();
                dst.* = .{ .token = 0, .wake = true };
            } else {
                dst.* = .{
                    .token = @intCast(ee.data.u64 - 1),
                    .readable = (ee.events & (linux.EPOLL.IN | linux.EPOLL.HUP | linux.EPOLL.ERR)) != 0,
                    .writable = (ee.events & linux.EPOLL.OUT) != 0,
                    .has_error = (ee.events & linux.EPOLL.ERR) != 0,
                };
            }
        }
        return count;
    }

    pub fn wake(self: *Poller) !void {
        if (self.wake_fd < 0) return error.EventLoopWakeFailed;
        const one: u64 = 1;
        while (true) {
            const rc = linux.write(self.wake_fd, @ptrCast(&one), @sizeOf(u64));
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => return error.EventLoopWakeFailed,
            }
        }
    }

    fn drainWake(self: *Poller) void {
        var value: u64 = undefined;
        while (true) {
            const rc = linux.read(self.wake_fd, @ptrCast(&value), @sizeOf(u64));
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => return,
            }
        }
    }
};

fn epollEvent(token: usize, read: bool, write: bool) !linux.epoll_event {
    const key = std.math.add(u64, @intCast(token), 1) catch return error.EventLoopAddFailed;
    var event_mask: u32 = 0;
    if (read) event_mask |= linux.EPOLL.IN;
    if (write) event_mask |= linux.EPOLL.OUT;
    return .{
        .events = event_mask,
        .data = .{ .u64 = key },
    };
}
