// Multi-in-flight UDP benchmark engine using readiness polling and batched I/O.
const std = @import("std");
const datagram_batch = @import("../../platform/compat/datagram_batch.zig");
const io_events = @import("../../platform/compat/io_events.zig");
const net = @import("../../platform/compat/net.zig");
const random = @import("../../platform/compat/random.zig");
const compat_signal = @import("../../platform/compat/signal.zig");
const compat_atomic = @import("../../platform/compat/atomic.zig");
const bench_progress = @import("../progress.zig");
const bench_stats = @import("../stats.zig");
const pool_policy = @import("../pool_policy.zig");
const bench_transport = @import("../transport_pool.zig");
const start_gate = @import("../start_gate.zig");
const mux_worker = @import("../mux_worker.zig");
const Options = @import("../../options.zig").Options;

const BenchStats = bench_stats.Stats;
const Shared = mux_worker.Shared;
const Slot = mux_worker.Slot;
const NO_DEADLINE = mux_worker.NO_DEADLINE;

const RECV_BATCH: usize = 64;
const SEND_BATCH: usize = 64;
const MAX_DRAIN_ROUNDS: usize = 16;
const MIN_RESPONSE_BUF_LEN: usize = 4096;
/// Upper bound for a cached UDP query template (supports full 16-bit DNS/EDNS payloads).
pub const MAX_TEMPLATE_LEN: usize = std.math.maxInt(u16);
const RECV_BUFFER_BYTES: u32 = 4 << 20;

pub const Config = struct {
    io: std.Io,
    opts: *const Options,
    refs: []const bench_transport.UdpSocketRef,
    /// Wire query template; only the 2-byte transaction ID varies per query.
    template: []const u8,
    /// Per-server query budget; null switches to duration mode.
    count_per_server: ?u32,
    duration_ms: ?u64,
    server_count: usize,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress = null,
    jsonl_token_start: u64 = 0,
};

/// Returns the per-socket in-flight window for a given total concurrency.
pub fn windowFor(concurrency: usize, socket_count: usize) usize {
    if (socket_count == 0) return 0;
    const raw = (concurrency + socket_count - 1) / socket_count;
    return @max(1, @min(raw, @as(usize, pool_policy.UDP_MULTIPLEX_MAX_WINDOW)));
}

const SockState = struct {
    fd: net.Socket,
    server_index: usize,
    slots: []Slot,
    free: []u16,
    free_len: usize,
    id_mask: u16,
    table_size: u16,
    window: usize,
    outstanding: usize = 0,
    pending_slots: [SEND_BATCH]u16 = undefined,
    pending_start: usize = 0,
    pending_end: usize = 0,
    pending_deadline: u64 = NO_DEADLINE,
    write_registered: bool = false,
};

pub fn run(allocator: std.mem.Allocator, config: Config) !std.Io.Clock.Timestamp {
    if (config.refs.len == 0) return error.NoUdpSocket;
    if ((config.count_per_server == null) == (config.duration_ms == null)) return error.InvalidBenchMode;
    if (config.template.len < 12 or config.template.len > MAX_TEMPLATE_LEN) return error.InvalidDnsPacket;

    // Receive-buffer tuning is optional; non-blocking sends are required.
    for (config.refs) |ref| {
        net.setRecvBufferBytes(ref.fd, RECV_BUFFER_BYTES) catch {};
        try net.setNonblocking(ref.fd);
    }

    var budgets: []std.atomic.Value(u32) = &.{};
    defer if (budgets.len != 0) allocator.free(budgets);
    if (config.count_per_server) |count| {
        budgets = try allocator.alloc(std.atomic.Value(u32), config.server_count);
        for (budgets) |*budget| budget.* = std.atomic.Value(u32).init(count);
    }

    var shared: Shared = .{
        .budgets = budgets,
        .next_token = compat_atomic.U64.init(config.jsonl_token_start),
        .jsonl = config.jsonl,
        .progress = config.progress,
    };
    const window = windowFor(@intCast(config.opts.bench_concurrency), config.refs.len);
    return mux_worker.runWorkers(Worker, allocator, config, window, &shared);
}

const Worker = struct {
    base: mux_worker.Base,
    socks: []SockState,
    recv_storage: []u8,
    recv_items: []datagram_batch.MmsgBuf,
    send_storage: []u8,
    send_views: [][]const u8,

    const InitArgs = struct {
        io: std.Io,
        opts: *const Options,
        start_gate: *start_gate.StartGate,
        shared: *Shared,
        refs: []const bench_transport.UdpSocketRef,
        ref_offset: usize,
        total_refs: usize,
        template: []const u8,
        window: usize,
        duration_ms: ?u64,
        stats: ?*BenchStats,
    };

    pub fn init(self: *Worker, allocator: std.mem.Allocator, args: InitArgs) !void {
        const concurrency: usize = @intCast(args.opts.bench_concurrency);
        const max_table_size = std.math.ceilPowerOfTwoAssert(usize, args.window);
        const id_epoch = random.u16Value() & ~@as(u16, @intCast(max_table_size - 1));

        self.base = .{
            .io = args.io,
            .opts = args.opts,
            .start_gate = args.start_gate,
            .shared = args.shared,
            .template = args.template,
            .stats = args.stats,
            .timeout_ns = @as(u64, args.opts.timeout_ms) * std.time.ns_per_ms,
            .duration_ns = if (args.duration_ms) |ms| ms * std.time.ns_per_ms else null,
        };
        self.socks = &.{};
        self.recv_storage = &.{};
        self.recv_items = &.{};
        self.send_storage = &.{};
        self.send_views = &.{};
        errdefer self.deinit(allocator);

        const socks = try allocator.alloc(SockState, args.refs.len);
        self.socks = socks;
        for (socks) |*sock| sock.* = .{
            .fd = undefined,
            .server_index = 0,
            .slots = &.{},
            .free = &.{},
            .free_len = 0,
            .id_mask = 0,
            .table_size = 0,
            .window = 0,
        };
        for (socks, args.refs, 0..) |*sock, ref, local_index| {
            const sock_window = pool_policy.windowForIndex(concurrency, args.total_refs, args.ref_offset + local_index, pool_policy.UDP_MULTIPLEX_MAX_WINDOW);
            const table_size = std.math.ceilPowerOfTwoAssert(usize, sock_window);
            const slots = try allocator.alloc(Slot, table_size);
            sock.slots = slots;
            const free = try allocator.alloc(u16, table_size);
            sock.free = free;
            for (slots, free, 0..) |*slot, *free_index, index| {
                slot.* = .{ .expect_id = id_epoch +% @as(u16, @intCast(index)) -% @as(u16, @intCast(table_size)) };
                free_index.* = @intCast(index);
            }
            sock.fd = ref.fd;
            sock.server_index = ref.server_index;
            sock.free_len = table_size;
            sock.id_mask = @intCast(table_size - 1);
            sock.table_size = @intCast(table_size);
            sock.window = sock_window;
        }

        const response_buf_len = @max(MIN_RESPONSE_BUF_LEN, @as(usize, args.opts.udp_size));
        self.recv_storage = try allocator.alloc(u8, RECV_BATCH * response_buf_len);
        self.recv_items = try allocator.alloc(datagram_batch.MmsgBuf, RECV_BATCH);
        for (self.recv_items, 0..) |*item, index| {
            item.* = .{ .buf = self.recv_storage[index * response_buf_len ..][0..response_buf_len] };
        }

        self.send_storage = try allocator.alloc(u8, SEND_BATCH * args.template.len);
        self.send_views = try allocator.alloc([]const u8, SEND_BATCH);
        for (self.send_views, 0..) |*view, index| {
            const buf = self.send_storage[index * args.template.len ..][0..args.template.len];
            @memcpy(buf, args.template);
            view.* = buf;
        }
    }

    pub fn deinit(self: *Worker, allocator: std.mem.Allocator) void {
        for (self.socks) |*sock| {
            if (sock.slots.len != 0) allocator.free(sock.slots);
            if (sock.free.len != 0) allocator.free(sock.free);
        }
        if (self.socks.len != 0) allocator.free(self.socks);
        if (self.recv_storage.len != 0) allocator.free(self.recv_storage);
        if (self.recv_items.len != 0) allocator.free(self.recv_items);
        if (self.send_storage.len != 0) allocator.free(self.send_storage);
        if (self.send_views.len != 0) allocator.free(self.send_views);
    }

    pub fn main(self: *Worker) void {
        var loop = io_events.Poller.init(std.heap.smp_allocator) catch {
            self.base.fatal = error.EventLoopInitFailed;
            self.base.start_gate.readyFailed(self.base.io);
            return;
        };
        defer loop.deinit();
        for (self.socks, 0..) |*sock, index| {
            loop.add(sock.fd, index, true, false) catch {
                self.base.fatal = error.EventLoopAddFailed;
                self.base.start_gate.readyFailed(self.base.io);
                return;
            };
        }
        self.base.started = self.base.start_gate.readyAndWait(self.base.io) catch |err| {
            self.base.fatal = err;
            return;
        };
        defer self.base.flushProgress();

        var events: [64]io_events.Event = undefined;
        while (self.base.fatal == null) {
            if (compat_signal.isInterrupted()) return;
            const now_ns = self.base.nowNs();
            if (self.base.duration_ns) |duration_ns| {
                if (now_ns >= duration_ns) return;
            }

            if (now_ns >= self.base.nearest_deadline) {
                self.scanTimeouts(now_ns);
            } else {
                for (self.socks) |*sock| {
                    if (sock.outstanding < sock.window) self.refillSock(sock, now_ns);
                }
            }

            if (self.base.outstanding_total == 0) {
                if (self.base.duration_ns == null and self.budgetsDrained()) return;
            }

            for (self.socks, 0..) |*sock, index| {
                const want_write = sock.pending_start < sock.pending_end;
                if (want_write == sock.write_registered) continue;
                loop.mod(sock.fd, index, true, want_write) catch |err| {
                    self.base.fatal = err;
                    return;
                };
                sock.write_registered = want_write;
            }
            self.base.flushProgress();
            const n_events = loop.wait(events[0..], self.base.waitMs(now_ns)) catch {
                self.base.fatal = error.EventLoopWaitFailed;
                return;
            };
            for (events[0..n_events]) |event| {
                if (event.token >= self.socks.len) continue;
                const sock = &self.socks[event.token];
                if (event.readable) self.drainBurst(sock);
                if (event.writable) self.refillSock(sock, self.base.nowNs());
            }
        }
    }

    fn budgetsDrained(self: *const Worker) bool {
        for (self.socks) |*sock| {
            if (sock.pending_start < sock.pending_end) return false;
            if (self.base.shared.budgets[sock.server_index].load(.monotonic) != 0) return false;
        }
        return true;
    }

    fn releaseSlot(self: *Worker, sock: *SockState, slot_index: u16) void {
        self.base.releaseSlot(sock.slots, sock.free, &sock.free_len, &sock.outstanding, slot_index);
    }

    fn refillSock(self: *Worker, sock: *SockState, now_hint: u64) void {
        var now_ns = now_hint;
        if (sock.pending_start < sock.pending_end) {
            self.flushPending(sock, now_ns);
            if (sock.pending_start < sock.pending_end) return;
        }
        var remaining = sock.window - sock.outstanding;
        while (self.base.fatal == null and remaining != 0) {
            const want = @min(SEND_BATCH, remaining);
            const staged = self.base.takeTokens(sock.server_index, want, now_ns);
            if (staged == 0) return;
            const base_token = self.base.nextTokens(staged);
            for (0..staged) |i| {
                sock.free_len -= 1;
                const slot_index = sock.free[sock.free_len];
                const slot = &sock.slots[slot_index];
                const id = slot.expect_id +% sock.table_size;
                slot.expect_id = id;
                slot.token = base_token + i;
                sock.pending_slots[i] = slot_index;
            }
            remaining -= staged;
            sock.pending_start = 0;
            sock.pending_end = staged;
            now_ns = self.base.nowNs();
            sock.pending_deadline = now_ns + self.base.timeout_ns;
            self.flushPending(sock, now_ns);
            if (sock.pending_start < sock.pending_end) return;
        }
    }

    fn flushPending(self: *Worker, sock: *SockState, now_ns: u64) void {
        if (now_ns >= sock.pending_deadline) {
            while (sock.pending_start < sock.pending_end) self.failPending(sock, error.Timeout, now_ns);
            return;
        }
        // Rewrite TXIDs before sending because send_views is shared across sockets on this worker
        // and may have been overwritten by another socket while this socket was WouldBlock.
        for (sock.pending_start..sock.pending_end) |index| {
            const slot = &sock.slots[sock.pending_slots[index]];
            std.mem.writeInt(u16, @constCast(self.send_views[index][0..2]), slot.expect_id, .big);
        }
        while (sock.pending_start < sock.pending_end) {
            const sent = datagram_batch.sendmmsgConnected(sock.fd, self.send_views[sock.pending_start..sock.pending_end]) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    self.failPending(sock, err, now_ns);
                    continue;
                },
            };
            if (sent == 0) break;
            const deadline = sock.pending_deadline;
            for (sock.pending_slots[sock.pending_start..][0..sent]) |slot_index| {
                const slot = &sock.slots[slot_index];
                slot.active = true;
                slot.start_ns = deadline - self.base.timeout_ns;
                slot.deadline_ns = deadline;
            }
            sock.outstanding += sent;
            self.base.outstanding_total += sent;
            self.base.nearest_deadline = @min(self.base.nearest_deadline, deadline);
            sock.pending_start += sent;
        }
        if (sock.pending_start < sock.pending_end) self.base.nearest_deadline = @min(self.base.nearest_deadline, sock.pending_deadline);
    }

    fn failPending(self: *Worker, sock: *SockState, err: anyerror, now_ns: u64) void {
        const slot_index = sock.pending_slots[sock.pending_start];
        sock.pending_start += 1;
        sock.free[sock.free_len] = slot_index;
        sock.free_len += 1;
        const elapsed = now_ns -| (sock.pending_deadline - self.base.timeout_ns);
        self.base.recordFailure(sock.server_index, err, elapsed, sock.slots[slot_index].token);
    }

    /// Drains ready datagrams in bounded batches so kernel receive queues do not overflow on bursts.
    fn drainBurst(self: *Worker, sock: *SockState) void {
        var rounds: usize = 0;
        while (self.base.fatal == null and rounds < MAX_DRAIN_ROUNDS) : (rounds += 1) {
            const count = datagram_batch.recvmmsgConnectedNonblocking(sock.fd, self.recv_items) catch |err| switch (err) {
                error.WouldBlock => return,
                else => {
                    self.failOldest(sock, err);
                    return;
                },
            };
            if (count == 0) return;
            const recv_now = self.base.nowNs();
            for (self.recv_items[0..count]) |*item| {
                self.base.handleResponse(sock.slots, sock.free, &sock.free_len, &sock.outstanding, sock.id_mask, sock.server_index, .udp, item.buf[0..item.len], recv_now);
            }
            self.refillSock(sock, recv_now);
            if (count < RECV_BATCH) return;
        }
    }

    fn failOldest(self: *Worker, sock: *SockState, err: anyerror) void {
        var oldest: ?u16 = null;
        var oldest_start: u64 = NO_DEADLINE;
        for (sock.slots, 0..) |*slot, index| {
            if (slot.active and slot.start_ns < oldest_start) {
                oldest_start = slot.start_ns;
                oldest = @intCast(index);
            }
        }
        const slot_index = oldest orelse return;
        const token = sock.slots[slot_index].token;
        const elapsed = self.base.nowNs() -| oldest_start;
        self.releaseSlot(sock, slot_index);
        self.base.recordFailure(sock.server_index, err, elapsed, token);
    }

    fn scanTimeouts(self: *Worker, now_ns: u64) void {
        self.base.nearest_deadline = NO_DEADLINE;
        for (self.socks) |*sock| {
            if (sock.pending_start < sock.pending_end) {
                if (now_ns >= sock.pending_deadline) {
                    while (sock.pending_start < sock.pending_end) self.failPending(sock, error.Timeout, now_ns);
                } else {
                    self.base.nearest_deadline = @min(self.base.nearest_deadline, sock.pending_deadline);
                }
            }
            for (sock.slots, 0..) |*slot, index| {
                if (!slot.active) continue;
                if (now_ns >= slot.deadline_ns) {
                    const token = slot.token;
                    const elapsed = now_ns -| slot.start_ns;
                    self.releaseSlot(sock, @intCast(index));
                    self.base.recordFailure(sock.server_index, error.Timeout, elapsed, token);
                    continue;
                }
                if (slot.deadline_ns < self.base.nearest_deadline) self.base.nearest_deadline = slot.deadline_ns;
            }
            self.refillSock(sock, now_ns);
        }
    }
};
