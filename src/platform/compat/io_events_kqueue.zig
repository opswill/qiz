// BSD and macOS delta-tracked kqueue readiness poller with EV_RECEIPT and EVFILT_USER wakeup.
const std = @import("std");
const io_events = @import("io_events.zig");
const net = @import("net.zig");

const posix = std.posix;
const Socket = net.Socket;
const Event = io_events.Event;

const MAX_WAIT_EVENTS: usize = 256;
const BIT_READ: u8 = 1;
const BIT_WRITE: u8 = 2;
const WAKE_IDENT: usize = 0;

pub const Poller = struct {
    const KqueueState = struct {
        mask: u8,
        token: usize,
    };

    allocator: std.mem.Allocator,
    filters: std.AutoHashMapUnmanaged(Socket, KqueueState) = .empty,
    fd: i32 = -1,

    pub fn init(allocator: std.mem.Allocator) !Poller {
        const rc = std.c.kqueue();
        if (rc < 0) return error.EventLoopInitFailed;
        errdefer _ = posix.system.close(rc);
        while (true) {
            const set_rc = posix.system.fcntl(rc, posix.F.SETFD, @as(c_int, posix.FD_CLOEXEC));
            if (set_rc != -1) break;
            if (posix.errno(set_rc) != .INTR) return error.EventLoopInitFailed;
        }
        var poller: Poller = .{ .allocator = allocator, .fd = rc };
        const wake_ev = kqueueEvent(WAKE_IDENT, std.c.EVFILT.USER, std.c.EV.ADD | std.c.EV.CLEAR | std.c.EV.RECEIPT, 0);
        poller.applyChanges(&.{wake_ev}) catch return error.EventLoopInitFailed;
        return poller;
    }

    pub fn deinit(self: *Poller) void {
        if (self.fd >= 0) _ = posix.system.close(self.fd);
        self.fd = -1;
        self.filters.deinit(self.allocator);
    }

    pub fn kind(self: *const Poller) io_events.StreamPollerKind {
        _ = self;
        return .kqueue;
    }

    pub fn add(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        return self.update(fd, token, read, write, false);
    }

    pub fn mod(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        return self.update(fd, token, read, write, true);
    }

    pub fn del(self: *Poller, fd: Socket) void {
        if (self.fd < 0) return;
        const had = self.filters.fetchRemove(fd);
        const mask: u8 = if (had) |kv| kv.value.mask else (BIT_READ | BIT_WRITE);
        var changes: [2]std.c.Kevent = undefined;
        var count: usize = 0;
        if ((mask & BIT_READ) != 0) {
            changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.DELETE | std.c.EV.RECEIPT, 0);
            count += 1;
        }
        if ((mask & BIT_WRITE) != 0) {
            changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.DELETE | std.c.EV.RECEIPT, 0);
            count += 1;
        }
        if (count == 0) return;
        var receipts: [2]std.c.Kevent = undefined;
        while (true) {
            const rc = std.c.kevent(self.fd, changes[0..].ptr, @intCast(count), receipts[0..].ptr, @intCast(count), null);
            if (rc < 0 and posix.errno(rc) == .INTR) continue;
            break;
        }
    }

    pub fn wait(self: *Poller, out: []Event, timeout_ms: u32) !usize {
        if (out.len == 0) return 0;
        const maxevents = @min(out.len, MAX_WAIT_EVENTS);
        var kqueue_events: [MAX_WAIT_EVENTS]std.c.Kevent = undefined;
        var timeout: std.c.timespec = .{
            .sec = @intCast(timeout_ms / 1000),
            .nsec = @intCast((timeout_ms % 1000) * std.time.ns_per_ms),
        };
        var changes: [0]std.c.Kevent = .{};
        const rc = std.c.kevent(self.fd, changes[0..].ptr, 0, kqueue_events[0..].ptr, @intCast(maxevents), &timeout);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) return 0;
            return error.EventLoopWaitFailed;
        }
        const count: usize = @intCast(rc);
        for (kqueue_events[0..count], out[0..count]) |ke, *dst| {
            if (ke.filter == std.c.EVFILT.USER) {
                dst.* = .{ .token = 0, .wake = true };
                continue;
            }
            const flags: u32 = @intCast(ke.flags);
            const is_io_filter = ke.filter == std.c.EVFILT.READ or ke.filter == std.c.EVFILT.WRITE;
            const eof = (flags & std.c.EV.EOF) != 0;
            // BSD/macOS kqueue reports async socket errors via EV_EOF with errno in fflags.
            const has_error = (flags & std.c.EV.ERROR) != 0 or (is_io_filter and eof and ke.fflags != 0);
            dst.* = .{
                .token = decodeUdata(ke.udata),
                .readable = ke.filter == std.c.EVFILT.READ or eof or has_error,
                .writable = ke.filter == std.c.EVFILT.WRITE,
                .has_error = has_error,
            };
        }
        return count;
    }

    pub fn wake(self: *Poller) !void {
        if (self.fd < 0) return error.EventLoopWakeFailed;
        var ev = kqueueEvent(WAKE_IDENT, std.c.EVFILT.USER, std.c.EV.RECEIPT, 0);
        ev.fflags = std.c.NOTE.TRIGGER;
        self.applyChanges(&.{ev}) catch return error.EventLoopWakeFailed;
    }

    fn update(self: *Poller, fd: Socket, token: usize, read: bool, write: bool, is_mod: bool) !void {
        const prev = self.filters.get(fd);
        const had: u8 = if (prev) |state| state.mask else 0;
        const token_changed = if (prev) |state| state.token != token else true;
        const next_mask: u8 = (if (read) BIT_READ else 0) | (if (write) BIT_WRITE else 0);

        if (next_mask != 0 and prev == null) {
            try self.filters.ensureUnusedCapacity(self.allocator, 1);
        }

        var changes: [2]std.c.Kevent = undefined;
        var count: usize = 0;

        if (read) {
            if ((had & BIT_READ) == 0 or token_changed) {
                changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.RECEIPT, token);
                count += 1;
            }
        } else if ((had & BIT_READ) != 0) {
            changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.READ, std.c.EV.DELETE | std.c.EV.RECEIPT, 0);
            count += 1;
        }

        if (write) {
            if ((had & BIT_WRITE) == 0 or token_changed) {
                changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.ADD | std.c.EV.ENABLE | std.c.EV.RECEIPT, token);
                count += 1;
            }
        } else if ((had & BIT_WRITE) != 0) {
            changes[count] = kqueueEvent(@intCast(fd), std.c.EVFILT.WRITE, std.c.EV.DELETE | std.c.EV.RECEIPT, 0);
            count += 1;
        }

        if (count != 0) {
            self.applyChanges(changes[0..count]) catch {
                return if (is_mod) error.EventLoopModFailed else error.EventLoopAddFailed;
            };
        }

        if (next_mask == 0) {
            _ = self.filters.remove(fd);
        } else {
            self.filters.putAssumeCapacity(fd, .{ .mask = next_mask, .token = token });
        }
    }

    fn applyChanges(self: *Poller, changes: []const std.c.Kevent) !void {
        var receipts: [2]std.c.Kevent = undefined;
        while (true) {
            const rc = std.c.kevent(self.fd, changes.ptr, @intCast(changes.len), receipts[0..].ptr, @intCast(changes.len), null);
            if (rc < 0) {
                if (posix.errno(rc) == .INTR) continue;
                return error.EventLoopAddFailed;
            }
            if (rc != @as(c_int, @intCast(changes.len))) return error.EventLoopAddFailed;
            for (receipts[0..changes.len]) |receipt| {
                if ((receipt.flags & std.c.EV.ERROR) == 0 or receipt.data != 0) {
                    return error.EventLoopAddFailed;
                }
            }
            return;
        }
    }
};

fn encodeUdata(token: usize) @FieldType(std.c.Kevent, "udata") {
    const T = @FieldType(std.c.Kevent, "udata");
    return switch (@typeInfo(T)) {
        .int => @intCast(token),
        .optional => if (token == 0) null else @ptrFromInt(token),
        .pointer => @ptrFromInt(token),
        else => @compileError("unsupported kevent udata type"),
    };
}

fn decodeUdata(udata: @FieldType(std.c.Kevent, "udata")) usize {
    const T = @FieldType(std.c.Kevent, "udata");
    return switch (@typeInfo(T)) {
        .int => @intCast(udata),
        .optional => if (udata) |ptr| @intFromPtr(ptr) else 0,
        .pointer => @intFromPtr(udata),
        else => @compileError("unsupported kevent udata type"),
    };
}

fn kqueueEvent(ident: usize, filter: anytype, flags: anytype, token: usize) std.c.Kevent {
    var ev = std.mem.zeroes(std.c.Kevent);
    ev.ident = @intCast(ident);
    ev.filter = @intCast(filter);
    ev.flags = @intCast(flags);
    ev.udata = encodeUdata(token);
    return ev;
}
