// Windows IOCP UDP benchmark multiplexing backend with batched completions.
const std = @import("std");
const builtin = @import("builtin");
const iocp = @import("../../platform/compat/iocp.zig");
const net = @import("../../platform/compat/net.zig");
const random = @import("../../platform/compat/random.zig");
const compat_signal = @import("../../platform/compat/signal.zig");
const compat_atomic = @import("../../platform/compat/atomic.zig");
const bench_stats = @import("../stats.zig");
const pool_policy = @import("../pool_policy.zig");
const bench_transport = @import("../transport_pool.zig");
const mux_worker = @import("../mux_worker.zig");
const start_gate = @import("../start_gate.zig");
const udp_mux = @import("udp_readiness.zig");
const Options = @import("../../options.zig").Options;

const BenchStats = bench_stats.Stats;
const Shared = mux_worker.Shared;
const Slot = mux_worker.Slot;
const NO_DEADLINE = mux_worker.NO_DEADLINE;

const RECV_POSTS_PER_SOCKET: usize = 32;
const COMPLETION_BATCH: usize = 64;
const MIN_RESPONSE_BUF_LEN: usize = 4096;
const RECV_BUFFER_BYTES: u32 = 4 << 20;
const MAX_CANCEL_WAIT_ROUNDS: usize = 50;

pub const Config = udp_mux.Config;

pub fn run(allocator: std.mem.Allocator, config: Config) !std.Io.Clock.Timestamp {
    if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
    if (config.refs.len == 0) return error.NoUdpSocket;
    if ((config.count_per_server == null) == (config.duration_ms == null)) return error.InvalidBenchMode;
    if (config.template.len < 12 or config.template.len > udp_mux.MAX_TEMPLATE_LEN) return error.InvalidDnsPacket;

    for (config.refs) |ref| {
        net.setRecvBufferBytes(ref.fd, RECV_BUFFER_BYTES) catch {};
        iocp.disableUdpConnReset(ref.fd);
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
    const window = udp_mux.windowFor(@intCast(config.opts.bench_concurrency), config.refs.len);
    return mux_worker.runWorkers(Worker, allocator, config, window, &shared);
}

const OperationKind = enum {
    recv,
    send,
};

const Operation = struct {
    overlapped: iocp.Overlapped = .{},
    kind: OperationKind,
    sock_index: u32,
    index: u16,
    slot_index: u16 = 0,
    query_id: u16 = 0,
};

const RecvOp = struct {
    op: Operation,
    buf: []u8,
};

const SendOp = struct {
    op: Operation,
    buf: []u8,
};

const SockState = struct {
    fd: net.Socket,
    server_index: usize,
    slots: []Slot,
    free_slots: []u16,
    free_slot_count: usize,
    send_ops: []SendOp,
    send_storage: []u8,
    free_sends: []u16,
    free_send_count: usize,
    recv_ops: []RecvOp,
    recv_storage: []u8,
    id_mask: u16,
    table_size: u16,
    window: usize,
    outstanding: usize = 0,
};

fn emptySock() SockState {
    return .{
        .fd = 0,
        .server_index = 0,
        .slots = &.{},
        .free_slots = &.{},
        .free_slot_count = 0,
        .send_ops = &.{},
        .send_storage = &.{},
        .free_sends = &.{},
        .free_send_count = 0,
        .recv_ops = &.{},
        .recv_storage = &.{},
        .id_mask = 0,
        .table_size = 0,
        .window = 0,
    };
}

const Worker = struct {
    base: mux_worker.Base,
    socks: []SockState,
    pending_ops: usize = 0,
    abandon_pending: bool = false,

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
        self.* = .{
            .base = .{
                .io = args.io,
                .opts = args.opts,
                .start_gate = args.start_gate,
                .shared = args.shared,
                .template = args.template,
                .stats = args.stats,
                .timeout_ns = @as(u64, args.opts.timeout_ms) * std.time.ns_per_ms,
                .duration_ns = if (args.duration_ms) |ms| ms * std.time.ns_per_ms else null,
            },
            .socks = &.{},
        };
        errdefer self.deinit(allocator);

        self.socks = try allocator.alloc(SockState, args.refs.len);
        for (self.socks) |*sock| sock.* = emptySock();
        const response_buf_len = @max(MIN_RESPONSE_BUF_LEN, @as(usize, args.opts.udp_size));
        for (self.socks, args.refs, 0..) |*sock, ref, sock_index| {
            const sock_window = pool_policy.windowForIndex(concurrency, args.total_refs, args.ref_offset + sock_index, pool_policy.UDP_MULTIPLEX_MAX_WINDOW);
            const table_size = std.math.ceilPowerOfTwoAssert(usize, sock_window);
            const slots = try allocator.alloc(Slot, table_size);
            errdefer allocator.free(slots);
            const free_slots = try allocator.alloc(u16, table_size);
            errdefer allocator.free(free_slots);
            const send_ops = try allocator.alloc(SendOp, table_size);
            errdefer allocator.free(send_ops);
            const send_storage = try allocator.alloc(u8, table_size * args.template.len);
            errdefer allocator.free(send_storage);
            const free_sends = try allocator.alloc(u16, table_size);
            errdefer allocator.free(free_sends);
            const recv_count = @min(table_size, RECV_POSTS_PER_SOCKET);
            const recv_ops = try allocator.alloc(RecvOp, recv_count);
            errdefer allocator.free(recv_ops);
            const recv_storage = try allocator.alloc(u8, recv_count * response_buf_len);
            errdefer allocator.free(recv_storage);

            for (slots, free_slots, 0..) |*slot, *free_slot, index| {
                slot.* = .{ .expect_id = id_epoch +% @as(u16, @intCast(index)) -% @as(u16, @intCast(table_size)) };
                free_slot.* = @intCast(index);
            }
            for (send_ops, free_sends, 0..) |*send_op, *free_send, index| {
                const buf = send_storage[index * args.template.len ..][0..args.template.len];
                @memcpy(buf, args.template);
                send_op.* = .{
                    .op = .{ .kind = .send, .sock_index = @intCast(sock_index), .index = @intCast(index) },
                    .buf = buf,
                };
                free_send.* = @intCast(index);
            }
            for (recv_ops, 0..) |*recv_op, index| {
                recv_op.* = .{
                    .op = .{ .kind = .recv, .sock_index = @intCast(sock_index), .index = @intCast(index) },
                    .buf = recv_storage[index * response_buf_len ..][0..response_buf_len],
                };
            }

            sock.* = .{
                .fd = ref.fd,
                .server_index = ref.server_index,
                .slots = slots,
                .free_slots = free_slots,
                .free_slot_count = table_size,
                .send_ops = send_ops,
                .send_storage = send_storage,
                .free_sends = free_sends,
                .free_send_count = table_size,
                .recv_ops = recv_ops,
                .recv_storage = recv_storage,
                .id_mask = @intCast(table_size - 1),
                .table_size = @intCast(table_size),
                .window = sock_window,
            };
        }
    }

    pub fn deinit(self: *Worker, allocator: std.mem.Allocator) void {
        if (self.abandon_pending) return;
        for (self.socks) |*sock| {
            if (sock.slots.len != 0) allocator.free(sock.slots);
            if (sock.free_slots.len != 0) allocator.free(sock.free_slots);
            if (sock.send_ops.len != 0) allocator.free(sock.send_ops);
            if (sock.send_storage.len != 0) allocator.free(sock.send_storage);
            if (sock.free_sends.len != 0) allocator.free(sock.free_sends);
            if (sock.recv_ops.len != 0) allocator.free(sock.recv_ops);
            if (sock.recv_storage.len != 0) allocator.free(sock.recv_storage);
        }
        if (self.socks.len != 0) allocator.free(self.socks);
    }

    pub fn main(self: *Worker) void {
        var port = iocp.Port.init(1) catch |err| {
            self.base.fatal = err;
            self.base.start_gate.readyFailed(self.base.io);
            return;
        };
        defer port.deinit();
        defer self.cancelPending(&port);

        for (self.socks, 0..) |*sock, sock_index| {
            port.associateSocket(sock.fd, sock_index) catch |err| {
                self.base.fatal = err;
                self.base.start_gate.readyFailed(self.base.io);
                return;
            };
            for (sock.recv_ops) |*recv_op| self.postRecv(sock, recv_op) catch |err| {
                self.base.fatal = err;
                self.base.start_gate.readyFailed(self.base.io);
                return;
            };
        }
        self.base.started = self.base.start_gate.readyAndWait(self.base.io) catch |err| {
            self.base.fatal = err;
            return;
        };
        defer self.base.flushProgress();

        var completions: [COMPLETION_BATCH]iocp.Completion = undefined;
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
            if (self.base.outstanding_total == 0 and self.base.duration_ns == null and self.budgetsDrained()) return;

            self.base.flushProgress();
            const n = port.waitBatch(&completions, self.base.waitMs(now_ns)) catch |err| {
                self.base.fatal = err;
                return;
            };
            if (n == 0) continue;
            const batch_now = self.base.nowNs();
            for (completions[0..n]) |completion| {
                self.handleCompletion(completion, false, batch_now);
            }
            for (self.socks) |*sock| {
                if (sock.outstanding < sock.window and sock.free_send_count != 0) self.refillSock(sock, batch_now);
            }
        }
    }

    fn cancelPending(self: *Worker, port: *iocp.Port) void {
        if (self.pending_ops == 0) return;
        for (self.socks) |*sock| iocp.cancelSocket(sock.fd);
        var completions: [COMPLETION_BATCH]iocp.Completion = undefined;
        var empty_rounds: usize = 0;
        while (self.pending_ops != 0) {
            const n = port.waitBatch(&completions, 100) catch |err| {
                self.base.fatal = err;
                self.abandon_pending = true;
                return;
            };
            if (n == 0) {
                empty_rounds += 1;
                if (empty_rounds >= MAX_CANCEL_WAIT_ROUNDS) {
                    // Abandon overlapped buffers rather than risking UAF if the OS never drains them.
                    self.abandon_pending = true;
                    return;
                }
                continue;
            }
            empty_rounds = 0;
            for (completions[0..n]) |c| self.handleCompletion(c, true, 0);
        }
    }

    fn handleCompletion(self: *Worker, completion: iocp.Completion, shutting_down: bool, now_ns: u64) void {
        if (self.pending_ops != 0) self.pending_ops -= 1;
        const op: *Operation = @alignCast(@fieldParentPtr("overlapped", completion.overlapped));
        if (op.sock_index >= self.socks.len) return;
        const sock = &self.socks[op.sock_index];
        switch (op.kind) {
            .send => {
                sock.free_sends[sock.free_send_count] = op.index;
                sock.free_send_count += 1;
                if (!completion.ok and !shutting_down and op.slot_index < sock.slots.len and sock.slots[op.slot_index].expect_id == op.query_id) {
                    self.failSlot(sock, op.slot_index, error.NetworkFailed, now_ns);
                }
            },
            .recv => {
                if (op.index >= sock.recv_ops.len) return;
                const recv_op = &sock.recv_ops[op.index];
                if (!shutting_down and completion.ok and completion.bytes != 0) {
                    self.base.handleResponse(sock.slots, sock.free_slots, &sock.free_slot_count, &sock.outstanding, sock.id_mask, sock.server_index, .udp, recv_op.buf[0..completion.bytes], now_ns);
                } else if (!shutting_down and !completion.ok) {
                    self.failOldest(sock, error.NetworkFailed, now_ns);
                }
                if (!shutting_down) self.repostRecv(sock, recv_op, now_ns);
            },
        }
    }

    fn repostRecv(self: *Worker, sock: *SockState, recv_op: *RecvOp, now_ns: u64) void {
        for (0..64) |_| {
            self.postRecv(sock, recv_op) catch |err| switch (err) {
                error.ConnectionRefused, error.PayloadTooLarge => {
                    self.failOldest(sock, err, now_ns);
                    continue;
                },
                else => {
                    self.base.fatal = err;
                    return;
                },
            };
            return;
        }
        self.base.fatal = error.RecvFailed;
    }

    fn postRecv(self: *Worker, sock: *SockState, recv_op: *RecvOp) !void {
        try iocp.postRecv(sock.fd, recv_op.buf, &recv_op.op.overlapped);
        self.pending_ops += 1;
    }

    fn budgetsDrained(self: *const Worker) bool {
        for (self.socks) |*sock| {
            if (self.base.shared.budgets[sock.server_index].load(.monotonic) != 0) return false;
        }
        return true;
    }

    fn refillSock(self: *Worker, sock: *SockState, now_hint: u64) void {
        if (self.base.fatal != null) return;
        const max_send = @min(sock.window - sock.outstanding, @min(sock.free_send_count, sock.free_slot_count));
        if (max_send == 0) return;
        const taken = self.base.takeTokens(sock.server_index, max_send, now_hint);
        if (taken == 0) return;
        const send_now = self.base.nowNs();
        for (0..taken) |i| {
            if (self.base.fatal != null) {
                self.base.returnTokens(sock.server_index, taken - i);
                return;
            }
            sock.free_slot_count -= 1;
            const slot_index = sock.free_slots[sock.free_slot_count];
            sock.free_send_count -= 1;
            const send_index = sock.free_sends[sock.free_send_count];
            const send_op = &sock.send_ops[send_index];
            const slot = &sock.slots[slot_index];
            const id = slot.expect_id +% sock.table_size;
            slot.expect_id = id;
            send_op.buf[0] = @intCast(id >> 8);
            send_op.buf[1] = @intCast(id & 0xFF);
            send_op.op.slot_index = slot_index;
            send_op.op.query_id = id;

            slot.active = true;
            slot.token = self.base.nextToken();
            slot.start_ns = send_now;
            slot.deadline_ns = send_now + self.base.timeout_ns;
            sock.outstanding += 1;
            self.base.outstanding_total += 1;
            if (slot.deadline_ns < self.base.nearest_deadline) self.base.nearest_deadline = slot.deadline_ns;

            iocp.postSend(sock.fd, send_op.buf, &send_op.op.overlapped) catch |err| {
                self.failSlot(sock, slot_index, err, send_now);
                sock.free_sends[sock.free_send_count] = send_index;
                sock.free_send_count += 1;
                self.base.returnTokens(sock.server_index, taken - (i + 1));
                // Break instead of continuing so a persistent WSASend error does not spin on a stale send_now timestamp.
                return;
            };
            self.pending_ops += 1;
        }
    }

    fn failSlot(self: *Worker, sock: *SockState, slot_index: u16, err: anyerror, now_ns: u64) void {
        const slot = &sock.slots[slot_index];
        if (!slot.active) return;
        const token = slot.token;
        const elapsed = now_ns -| slot.start_ns;
        self.base.releaseSlot(sock.slots, sock.free_slots, &sock.free_slot_count, &sock.outstanding, slot_index);
        self.base.recordFailure(sock.server_index, err, elapsed, token);
    }

    fn failOldest(self: *Worker, sock: *SockState, err: anyerror, now_ns: u64) void {
        var oldest: ?u16 = null;
        var oldest_start: u64 = NO_DEADLINE;
        for (sock.slots, 0..) |*slot, index| {
            if (slot.active and slot.start_ns < oldest_start) {
                oldest_start = slot.start_ns;
                oldest = @intCast(index);
            }
        }
        const slot_index = oldest orelse return;
        self.failSlot(sock, slot_index, err, now_ns);
    }

    fn scanTimeouts(self: *Worker, now_ns: u64) void {
        self.base.nearest_deadline = NO_DEADLINE;
        for (self.socks) |*sock| {
            for (sock.slots, 0..) |*slot, index| {
                if (!slot.active) continue;
                if (now_ns >= slot.deadline_ns) {
                    self.failSlot(sock, @intCast(index), error.Timeout, now_ns);
                    continue;
                }
                if (slot.deadline_ns < self.base.nearest_deadline) self.base.nearest_deadline = slot.deadline_ns;
            }
            self.refillSock(sock, now_ns);
        }
    }
};
