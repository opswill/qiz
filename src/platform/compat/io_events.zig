// Narrow cross-platform readiness and stream event facade for benchmark I/O backends.
//
// Linux uses zero-allocation epoll with eventfd wakeup; BSD/macOS use delta-tracked
// kqueue with EV_RECEIPT and EVFILT_USER wakeup; Windows uses ProcessSocketNotifications
// IOCP readiness with transparent runtime fallback to WSAPoll for stream sockets while
// UDP benchmarking uses batched completion-based IOCP in iocp.zig.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");
const Impl = switch (builtin.target.os.tag) {
    .linux => @import("io_events_epoll.zig").Poller,
    .macos, .ios, .tvos, .watchos, .visionos, .freebsd, .netbsd, .openbsd, .dragonfly => @import("io_events_kqueue.zig").Poller,
    .windows => @import("io_events_windows.zig").Poller,
    else => UnsupportedPoller,
};

const Socket = net.Socket;

pub const Backend = enum {
    epoll,
    kqueue,
    iocp,
    fallback,
};

pub const StreamPollerKind = enum {
    epoll,
    kqueue,
    iocp_notify,
    wsapoll,
    unsupported,
};

pub fn preferredBackend() Backend {
    return switch (builtin.target.os.tag) {
        .linux => .epoll,
        .macos, .ios, .tvos, .watchos, .visionos, .freebsd, .netbsd, .openbsd, .dragonfly => .kqueue,
        .windows => .iocp,
        else => .fallback,
    };
}

/// True when the platform uses readiness polling for UDP multiplexing (Linux epoll, BSD/macOS kqueue).
pub fn supportsReadinessPoller() bool {
    return switch (preferredBackend()) {
        .epoll, .kqueue => true,
        .iocp, .fallback => false,
    };
}

/// True when `Poller` supports multiplexed connected stream sockets (epoll, kqueue, or Windows IOCP/WSAPoll).
pub fn supportsStreamPoller() bool {
    return switch (preferredBackend()) {
        .epoll, .kqueue, .iocp => true,
        .fallback => false,
    };
}

pub const Event = struct {
    token: usize,
    readable: bool = false,
    writable: bool = false,
    has_error: bool = false,
    wake: bool = false,
};

pub const Poller = struct {
    inner: Impl,

    pub fn init(allocator: std.mem.Allocator) !Poller {
        return .{ .inner = try Impl.init(allocator) };
    }

    pub fn deinit(self: *Poller) void {
        self.inner.deinit();
    }

    pub fn kind(self: *const Poller) StreamPollerKind {
        return self.inner.kind();
    }

    pub fn add(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        return self.inner.add(fd, token, read, write);
    }

    pub fn mod(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        return self.inner.mod(fd, token, read, write);
    }

    pub fn del(self: *Poller, fd: Socket) void {
        self.inner.del(fd);
    }

    pub fn wait(self: *Poller, out: []Event, timeout_ms: u32) !usize {
        return self.inner.wait(out, timeout_ms);
    }

    /// Thread-safe wakeup that interrupts an active or subsequent `wait()`.
    pub fn wake(self: *Poller) !void {
        return self.inner.wake();
    }
};

const UnsupportedPoller = struct {
    pub fn init(_: std.mem.Allocator) !UnsupportedPoller {
        return error.EventLoopUnsupportedPlatform;
    }
    pub fn deinit(_: *UnsupportedPoller) void {}
    pub fn kind(_: *const UnsupportedPoller) StreamPollerKind {
        return .unsupported;
    }
    pub fn add(_: *UnsupportedPoller, _: Socket, _: usize, _: bool, _: bool) !void {
        return error.EventLoopUnsupportedPlatform;
    }
    pub fn mod(_: *UnsupportedPoller, _: Socket, _: usize, _: bool, _: bool) !void {
        return error.EventLoopUnsupportedPlatform;
    }
    pub fn del(_: *UnsupportedPoller, _: Socket) void {}
    pub fn wait(_: *UnsupportedPoller, _: []Event, _: u32) !usize {
        return error.EventLoopUnsupportedPlatform;
    }
    pub fn wake(_: *UnsupportedPoller) !void {
        return error.EventLoopUnsupportedPlatform;
    }
};
