// Windows stream readiness poller: ProcessSocketNotifications IOCP with WSAPoll runtime fallback.
const std = @import("std");
const c = @import("c_windows_events");
const io_events = @import("io_events.zig");
const net = @import("net.zig");
const net_windows = @import("net_windows.zig");

const Socket = net.Socket;
const Event = io_events.Event;

const MAX_WAIT_EVENTS: usize = 64;
const WAKE_KEY: usize = 0;

const ProcessSocketNotificationsFn = *const fn (
    port: c.HANDLE,
    registration_count: u32,
    registrations: ?[*]c.SOCK_NOTIFY_REGISTRATION,
    timeout_ms: u32,
    completion_count: c.ULONG,
    completions: ?[*]c.OVERLAPPED_ENTRY,
    received: ?*u32,
) callconv(.winapi) c.DWORD;

// Declared here instead of using the translated kernel32 binding: translate-c
// renders the mingw `FARPROC` typedef (`int (WINAPI *)()`) as a variadic
// stdcall function pointer, which Zig rejects on 32-bit x86 (variadic
// functions cannot be x86_stdcall). Returning an opaque pointer avoids it.
extern "kernel32" fn GetProcAddress(module: c.HMODULE, name: [*:0]const u8) callconv(.winapi) ?*const anyopaque;

pub const Poller = struct {
    impl: Impl,

    const Impl = union(enum) {
        iocp: IocpNotifyPoller,
        wsapoll: WsaPollPoller,
    };

    pub fn init(allocator: std.mem.Allocator) !Poller {
        net_windows.ensureInitialized() catch return error.EventLoopInitFailed;
        if (IocpNotifyPoller.init(allocator)) |iocp_poller| {
            return .{ .impl = .{ .iocp = iocp_poller } };
        } else |err| switch (err) {
            error.UnsupportedEventBackend => {},
            else => return err,
        }
        return .{ .impl = .{ .wsapoll = try WsaPollPoller.init(allocator) } };
    }

    pub fn deinit(self: *Poller) void {
        switch (self.impl) {
            .iocp => |*p| p.deinit(),
            .wsapoll => |*p| p.deinit(),
        }
    }

    pub fn kind(self: *const Poller) io_events.StreamPollerKind {
        return switch (self.impl) {
            .iocp => .iocp_notify,
            .wsapoll => .wsapoll,
        };
    }

    pub fn add(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        switch (self.impl) {
            .iocp => |*p| return p.update(fd, token, read, write, false),
            .wsapoll => |*p| return p.update(fd, token, read, write, false),
        }
    }

    pub fn mod(self: *Poller, fd: Socket, token: usize, read: bool, write: bool) !void {
        switch (self.impl) {
            .iocp => |*p| return p.update(fd, token, read, write, true),
            .wsapoll => |*p| return p.update(fd, token, read, write, true),
        }
    }

    pub fn del(self: *Poller, fd: Socket) void {
        switch (self.impl) {
            .iocp => |*p| p.del(fd),
            .wsapoll => |*p| p.del(fd),
        }
    }

    pub fn wait(self: *Poller, out: []Event, timeout_ms: u32) !usize {
        switch (self.impl) {
            .iocp => |*p| return p.wait(out, timeout_ms),
            .wsapoll => |*p| return p.wait(out, timeout_ms),
        }
    }

    pub fn wake(self: *Poller) !void {
        switch (self.impl) {
            .iocp => |*p| return p.wake(),
            .wsapoll => |*p| return p.wake(),
        }
    }
};

const IocpNotifyPoller = struct {
    const Slot = struct {
        fd: Socket = 0,
        token: usize = 0,
        filter: u16 = 0,
        active: bool = false,
        removing: bool = false,
    };

    allocator: std.mem.Allocator,
    library: c.HMODULE,
    notifications: ProcessSocketNotificationsFn,
    port: c.HANDLE,
    slots: std.ArrayListUnmanaged(Slot) = .empty,
    free_slots: std.ArrayListUnmanaged(usize) = .empty,
    fd_to_slot: std.AutoHashMapUnmanaged(Socket, usize) = .empty,
    wake_pending: std.atomic.Value(bool) = .init(false),

    fn init(allocator: std.mem.Allocator) !IocpNotifyPoller {
        const library = c.LoadLibraryExW(
            std.unicode.utf8ToUtf16LeStringLiteral("ws2_32.dll"),
            null,
            c.LOAD_LIBRARY_SEARCH_SYSTEM32,
        ) orelse return error.UnsupportedEventBackend;
        errdefer _ = c.FreeLibrary(library);

        const symbol = GetProcAddress(library, "ProcessSocketNotifications") orelse return error.UnsupportedEventBackend;
        const notifications: ProcessSocketNotificationsFn = @ptrCast(@alignCast(symbol));
        const port = c.CreateIoCompletionPort(c.INVALID_HANDLE_VALUE, null, 0, 1) orelse return error.EventLoopInitFailed;
        return .{
            .allocator = allocator,
            .library = library,
            .notifications = notifications,
            .port = port,
        };
    }

    fn deinit(self: *IocpNotifyPoller) void {
        _ = c.CloseHandle(self.port);
        _ = c.FreeLibrary(self.library);
        self.slots.deinit(self.allocator);
        self.free_slots.deinit(self.allocator);
        self.fd_to_slot.deinit(self.allocator);
    }

    fn update(self: *IocpNotifyPoller, fd: Socket, token: usize, read: bool, write: bool, is_mod: bool) !void {
        const filter = buildFilter(read, write);
        if (self.fd_to_slot.get(fd)) |slot_idx| {
            const slot = &self.slots.items[slot_idx];
            slot.token = token;
            if (filter == 0) {
                if (slot.filter != 0) {
                    self.applyRegistration(fd, slot_idx + 1, 0, c.SOCK_NOTIFY_OP_DISABLE) catch {
                        return if (is_mod) error.EventLoopModFailed else error.EventLoopAddFailed;
                    };
                    slot.filter = 0;
                }
                return;
            }
            self.applyRegistration(fd, slot_idx + 1, filter, c.SOCK_NOTIFY_OP_ENABLE) catch {
                return if (is_mod) error.EventLoopModFailed else error.EventLoopAddFailed;
            };
            slot.filter = filter;
            return;
        }
        if (is_mod) return error.EventLoopModFailed;

        const slot_idx = try self.allocSlot();
        var reused = true;
        errdefer if (reused) self.free_slots.append(self.allocator, slot_idx) catch {};

        try self.fd_to_slot.ensureUnusedCapacity(self.allocator, 1);
        if (filter != 0) {
            self.applyRegistration(fd, slot_idx + 1, filter, c.SOCK_NOTIFY_OP_ENABLE) catch return error.EventLoopAddFailed;
        }
        reused = false;
        self.slots.items[slot_idx] = .{
            .fd = fd,
            .token = token,
            .filter = filter,
            .active = true,
            .removing = false,
        };
        self.fd_to_slot.putAssumeCapacity(fd, slot_idx);
    }

    fn del(self: *IocpNotifyPoller, fd: Socket) void {
        const kv = self.fd_to_slot.fetchRemove(fd) orelse return;
        const slot_idx = kv.value;
        const slot = &self.slots.items[slot_idx];
        if (!slot.active) return;
        slot.removing = true;
        // If never registered with the kernel or REMOVE fails synchronously, reclaim immediately.
        if (slot.filter == 0) {
            slot.* = .{};
            self.free_slots.append(self.allocator, slot_idx) catch {};
            return;
        }
        self.applyRegistration(fd, slot_idx + 1, 0, c.SOCK_NOTIFY_OP_REMOVE) catch {
            slot.* = .{};
            self.free_slots.append(self.allocator, slot_idx) catch {};
        };
    }

    fn wait(self: *IocpNotifyPoller, out: []Event, timeout_ms: u32) !usize {
        if (out.len == 0) return 0;
        const deadline = net.Deadline.init(timeout_ms);
        const limit = @min(out.len, MAX_WAIT_EVENTS);
        var entries: [MAX_WAIT_EVENTS]c.OVERLAPPED_ENTRY = undefined;

        while (true) {
            const wait_ms: u32 = if (timeout_ms == 0) 0 else (deadline.remainingMs() catch return 0);
            var received: u32 = 0;
            const rc = self.notifications(
                self.port,
                0,
                null,
                wait_ms,
                @intCast(limit),
                &entries,
                &received,
            );
            if (rc == c.WAIT_TIMEOUT or rc == c.ERROR_TIMEOUT) return 0;
            if (rc != c.ERROR_SUCCESS) return error.EventLoopWaitFailed;
            if (received > limit) return error.EventLoopWaitFailed;

            var count: usize = 0;
            for (entries[0..received]) |entry| {
                const key = entry.lpCompletionKey;
                const flags = entry.dwNumberOfBytesTransferred;
                if (key == WAKE_KEY) {
                    self.wake_pending.store(false, .release);
                    if (count < out.len) {
                        out[count] = .{ .token = 0, .wake = true };
                        count += 1;
                    }
                    continue;
                }
                const slot_idx = key - 1;
                if (slot_idx >= self.slots.items.len) continue;
                const slot = &self.slots.items[slot_idx];
                if ((flags & c.SOCK_NOTIFY_EVENT_REMOVE) != 0) {
                    slot.* = .{};
                    self.free_slots.append(self.allocator, slot_idx) catch {};
                    continue;
                }
                if (!slot.active or slot.removing or count >= out.len) continue;
                const has_error = (flags & c.SOCK_NOTIFY_EVENT_ERR) != 0;
                const hup = (flags & c.SOCK_NOTIFY_EVENT_HANGUP) != 0;
                out[count] = .{
                    .token = slot.token,
                    .readable = (flags & c.SOCK_NOTIFY_EVENT_IN) != 0 or hup or has_error,
                    .writable = (flags & c.SOCK_NOTIFY_EVENT_OUT) != 0,
                    .has_error = has_error,
                };
                count += 1;
            }
            if (count != 0 or timeout_ms == 0) return count;
        }
    }

    fn wake(self: *IocpNotifyPoller) !void {
        if (self.wake_pending.swap(true, .acq_rel)) return;
        if (c.PostQueuedCompletionStatus(self.port, 0, WAKE_KEY, null) == 0) {
            self.wake_pending.store(false, .release);
            return error.EventLoopWakeFailed;
        }
    }

    fn allocSlot(self: *IocpNotifyPoller) !usize {
        if (self.free_slots.pop()) |idx| return idx;
        const idx = self.slots.items.len;
        try self.slots.append(self.allocator, .{});
        return idx;
    }

    fn applyRegistration(self: *IocpNotifyPoller, fd: Socket, key: usize, filter: u16, operation: u8) !void {
        var registration: c.SOCK_NOTIFY_REGISTRATION = .{
            .socket = fd,
            .completionKey = @ptrFromInt(key),
            .eventFilter = filter,
            .operation = operation,
            .triggerFlags = if (operation == c.SOCK_NOTIFY_OP_ENABLE)
                c.SOCK_NOTIFY_TRIGGER_PERSISTENT | c.SOCK_NOTIFY_TRIGGER_LEVEL
            else
                0,
            .registrationResult = 0,
        };
        const rc = self.notifications(self.port, 1, @ptrCast(&registration), 0, 0, null, null);
        if (rc != c.ERROR_SUCCESS and rc != c.WAIT_TIMEOUT) return error.EventLoopAddFailed;
        if (registration.registrationResult != c.ERROR_SUCCESS) return error.EventLoopAddFailed;
    }

    fn buildFilter(read: bool, write: bool) u16 {
        var filter: u16 = 0;
        if (read) filter |= c.SOCK_NOTIFY_REGISTER_EVENT_IN | c.SOCK_NOTIFY_REGISTER_EVENT_HANGUP;
        if (write) filter |= c.SOCK_NOTIFY_REGISTER_EVENT_OUT;
        return filter;
    }
};

const WsaPollPoller = struct {
    allocator: std.mem.Allocator,
    wake_recv: Socket,
    wake_send: Socket,
    wake_pending: std.atomic.Value(bool) = .init(false),
    fds: std.ArrayListUnmanaged(net_windows.PollFd) = .empty,
    tokens: std.ArrayListUnmanaged(usize) = .empty,

    fn init(allocator: std.mem.Allocator) !WsaPollPoller {
        const pair = net_windows.createLoopbackPair() catch return error.EventLoopInitFailed;
        errdefer {
            net_windows.closeSocket(pair.recv_fd);
            net_windows.closeSocket(pair.send_fd);
        }
        var poller: WsaPollPoller = .{
            .allocator = allocator,
            .wake_recv = pair.recv_fd,
            .wake_send = pair.send_fd,
        };
        errdefer {
            poller.fds.deinit(allocator);
            poller.tokens.deinit(allocator);
        }
        try poller.fds.append(allocator, .{ .fd = pair.recv_fd, .events = net_windows.POLLRDNORM, .revents = 0 });
        try poller.tokens.append(allocator, 0);
        return poller;
    }

    fn deinit(self: *WsaPollPoller) void {
        net_windows.closeSocket(self.wake_recv);
        net_windows.closeSocket(self.wake_send);
        self.fds.deinit(self.allocator);
        self.tokens.deinit(self.allocator);
    }

    fn update(self: *WsaPollPoller, fd: Socket, token: usize, read: bool, write: bool, is_mod: bool) !void {
        const events = wsaEvents(read, write);
        for (self.fds.items[1..], self.tokens.items[1..]) |*pfd, *tok| {
            if (pfd.fd == fd) {
                pfd.events = events;
                pfd.revents = 0;
                tok.* = token;
                return;
            }
        }
        if (is_mod) return error.EventLoopModFailed;
        try self.fds.ensureUnusedCapacity(self.allocator, 1);
        try self.tokens.ensureUnusedCapacity(self.allocator, 1);
        self.fds.appendAssumeCapacity(.{ .fd = fd, .events = events, .revents = 0 });
        self.tokens.appendAssumeCapacity(token);
    }

    fn del(self: *WsaPollPoller, fd: Socket) void {
        for (self.fds.items[1..], 1..) |pfd, i| {
            if (pfd.fd == fd) {
                _ = self.fds.swapRemove(i);
                _ = self.tokens.swapRemove(i);
                return;
            }
        }
    }

    fn wait(self: *WsaPollPoller, out: []Event, timeout_ms: u32) !usize {
        if (out.len == 0) return 0;
        for (self.fds.items) |*pfd| pfd.revents = 0;
        const clamped_ms: c_int = @intCast(@min(timeout_ms, @as(u32, std.math.maxInt(c_int))));
        const rc = net_windows.wsaPoll(self.fds.items, clamped_ms);
        if (rc == 0) return 0;
        if (rc < 0) return error.EventLoopWaitFailed;

        var count: usize = 0;
        if (self.fds.items[0].revents != 0) {
            self.drainWake();
            out[count] = .{ .token = 0, .wake = true };
            count += 1;
        }
        for (self.fds.items[1..], self.tokens.items[1..]) |pfd, token| {
            if (pfd.revents == 0) continue;
            if (count >= out.len) break;
            const has_error = (pfd.revents & (net_windows.POLLERR | net_windows.POLLNVAL)) != 0;
            const hup = (pfd.revents & net_windows.POLLHUP) != 0;
            out[count] = .{
                .token = token,
                .readable = (pfd.revents & net_windows.POLLRDNORM) != 0 or hup or has_error,
                .writable = (pfd.revents & net_windows.POLLWRNORM) != 0,
                .has_error = has_error,
            };
            count += 1;
        }
        return count;
    }

    fn wake(self: *WsaPollPoller) !void {
        if (self.wake_pending.swap(true, .acq_rel)) return;
        const byte = [_]u8{1};
        _ = net_windows.sendNonblocking(self.wake_send, &byte) catch |err| switch (err) {
            error.WouldBlock => return,
            else => {
                self.wake_pending.store(false, .release);
                return error.EventLoopWakeFailed;
            },
        };
    }

    fn drainWake(self: *WsaPollPoller) void {
        var buf: [64]u8 = undefined;
        while (true) {
            const n = (net_windows.recvNonblocking(self.wake_recv, &buf) catch break) orelse break;
            if (n == 0) break;
        }
        // Clear wake_pending only after draining the loopback socket so a concurrent wake() is not lost.
        self.wake_pending.store(false, .release);
    }
};

fn wsaEvents(read: bool, write: bool) c_short {
    return (if (read) net_windows.POLLRDNORM else @as(c_short, 0)) | (if (write) net_windows.POLLWRNORM else @as(c_short, 0));
}
