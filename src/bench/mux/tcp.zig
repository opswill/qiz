// Multi-connection TCP/DoT bench engine with pipelined DNS query windows.
const std = @import("std");
const io_events = @import("../../platform/compat/io_events.zig");
const net = @import("../../platform/compat/net.zig");
const random = @import("../../platform/compat/random.zig");
const compat_signal = @import("../../platform/compat/signal.zig");
const compat_atomic = @import("../../platform/compat/atomic.zig");
const tls = @import("../../transport/tls.zig");
const bench_progress = @import("../progress.zig");
const bench_stats = @import("../stats.zig");
const pool_policy = @import("../pool_policy.zig");
const bench_transport = @import("../transport_pool.zig");
const start_gate = @import("../start_gate.zig");
const mux_worker = @import("../mux_worker.zig");
const Options = @import("../../options.zig").Options;
const Protocol = @import("../../options.zig").Protocol;

const BenchStats = bench_stats.Stats;
const Shared = mux_worker.Shared;
const Slot = mux_worker.Slot;
const NO_DEADLINE = mux_worker.NO_DEADLINE;

pub const MAX_WINDOW: usize = 128;
const STREAM_FRAME_MAX: usize = std.math.maxInt(u16) + 2;
const RECV_BUF_LEN: usize = STREAM_FRAME_MAX;
const SEND_BUF_LEN: usize = STREAM_FRAME_MAX;

pub const eligible = pool_policy.tcpMultiplexingEligible;

pub const Config = struct {
    io: std.Io,
    opts: *const Options,
    refs: []const bench_transport.TcpSocketRef,
    template: []const u8,
    count_per_server: ?u32,
    duration_ms: ?u64,
    server_count: usize,
    stats: ?*BenchStats,
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress = null,
    jsonl_token_start: u64 = 0,
};

pub fn windowFor(concurrency: usize, conn_count: usize) usize {
    if (conn_count == 0) return 0;
    const raw = (concurrency + conn_count - 1) / conn_count;
    return @max(1, @min(raw, MAX_WINDOW));
}

const ConnState = struct {
    fd: net.Socket,
    ssl: ?*tls.SSL,
    server_index: usize,
    slots: []Slot,
    free: []u16,
    free_len: usize,
    id_mask: u16,
    table_size: u16,
    window: usize,
    outstanding: usize = 0,
    recv_buf: []u8,
    recv_len: usize = 0,
    send_buf: []u8,
    send_off: usize = 0,
    send_len: usize = 0,
    tls_write_len: usize = 0,
    tls_write_wants_read: bool = false,
    tls_read_wants_write: bool = false,
    want_write: bool = false,
    write_registered: bool = false,
    closed: bool = false,
    read_broken: bool = false,
    retired: bool = false,
};

const Worker = struct {
    base: mux_worker.Base,
    conns: []ConnState,
    jsonl_protocol: Protocol,

    const InitArgs = struct {
        io: std.Io,
        opts: *const Options,
        start_gate: *start_gate.StartGate,
        shared: *Shared,
        refs: []const bench_transport.TcpSocketRef,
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
        self.conns = &.{};
        self.jsonl_protocol = if (args.opts.protocol == .dot) .dot else .tcp;
        errdefer self.deinit(allocator);

        const conns = try allocator.alloc(ConnState, args.refs.len);
        self.conns = conns;
        for (conns, args.refs, 0..) |*conn, ref, local_index| {
            const conn_window = pool_policy.windowForIndex(concurrency, args.total_refs, args.ref_offset + local_index, MAX_WINDOW);
            const table_size = std.math.ceilPowerOfTwoAssert(usize, conn_window);
            conn.* = .{
                .fd = ref.fd,
                .ssl = ref.ssl,
                .server_index = ref.server_index,
                .slots = &.{},
                .free = &.{},
                .free_len = 0,
                .id_mask = @intCast(table_size - 1),
                .table_size = @intCast(table_size),
                .window = conn_window,
                .recv_buf = &.{},
                .send_buf = &.{},
            };
        }
        for (conns) |*conn| {
            const table_size: usize = conn.table_size;
            conn.slots = try allocator.alloc(Slot, table_size);
            conn.free = try allocator.alloc(u16, table_size);
            conn.recv_buf = try allocator.alloc(u8, RECV_BUF_LEN);
            conn.send_buf = try allocator.alloc(u8, SEND_BUF_LEN);
            for (conn.slots, conn.free, 0..) |*slot, *free_idx, index| {
                slot.* = .{ .expect_id = id_epoch +% @as(u16, @intCast(index)) -% conn.table_size };
                free_idx.* = @intCast(index);
            }
            conn.free_len = table_size;
        }
    }

    pub fn deinit(self: *Worker, allocator: std.mem.Allocator) void {
        for (self.conns) |*conn| {
            if (conn.slots.len != 0) allocator.free(conn.slots);
            if (conn.free.len != 0) allocator.free(conn.free);
            if (conn.recv_buf.len != 0) allocator.free(conn.recv_buf);
            if (conn.send_buf.len != 0) allocator.free(conn.send_buf);
        }
        if (self.conns.len != 0) allocator.free(self.conns);
    }

    fn releaseSlot(self: *Worker, conn: *ConnState, slot_index: u16) void {
        self.base.releaseSlot(conn.slots, conn.free, &conn.free_len, &conn.outstanding, slot_index);
    }

    fn budgetsDrained(self: *const Worker) bool {
        for (self.conns) |*conn| {
            if (self.base.shared.budgets[conn.server_index].load(.monotonic) != 0) return false;
        }
        return true;
    }

    fn allConnsRetired(self: *const Worker) bool {
        for (self.conns) |*conn| {
            if (!conn.retired) return false;
        }
        return true;
    }

    pub fn main(self: *Worker) void {
        var loop = io_events.Poller.init(std.heap.smp_allocator) catch {
            self.base.fatal = error.EventLoopInitFailed;
            self.base.start_gate.readyFailed(self.base.io);
            return;
        };
        defer loop.deinit();
        for (self.conns, 0..) |*conn, index| {
            loop.add(conn.fd, index, true, false) catch {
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
                for (self.conns) |*conn| {
                    if (conn.closed) continue;
                    if (conn.outstanding < conn.window) self.refillConn(conn, now_ns);
                }
            }

            for (self.conns, 0..) |*conn, index| {
                if (conn.closed) {
                    self.retireConn(&loop, conn);
                    continue;
                }
                if (conn.want_write) self.flushConn(conn);
                if (conn.closed) {
                    self.retireConn(&loop, conn);
                    continue;
                }
                self.syncConnInterest(&loop, conn, index);
                if (self.base.fatal != null) return;
            }

            if (self.allConnsRetired()) return;
            if (self.base.outstanding_total == 0 and self.base.duration_ns == null and self.budgetsDrained()) return;

            self.base.flushProgress();
            const n_events = loop.wait(events[0..], self.base.waitMs(now_ns)) catch {
                self.base.fatal = error.EventLoopWaitFailed;
                return;
            };
            const batch_now = if (n_events != 0) self.base.nowNs() else now_ns;
            for (events[0..n_events]) |event| {
                if (event.token >= self.conns.len) continue;
                const conn = &self.conns[event.token];
                if (conn.closed) continue;
                if (event.readable and conn.tls_write_wants_read) self.flushConn(conn);
                if (!conn.closed and (event.readable or (event.writable and conn.tls_read_wants_write))) self.drainConn(conn, batch_now);
                if (conn.closed) {
                    self.retireConn(&loop, conn);
                    continue;
                }
                if (event.writable) self.flushConn(conn);
                if (conn.closed) {
                    self.retireConn(&loop, conn);
                    continue;
                }
                if (conn.outstanding < conn.window) self.refillConn(conn, batch_now);
                if (conn.want_write) self.flushConn(conn);
                if (conn.closed) {
                    self.retireConn(&loop, conn);
                    continue;
                }
                self.syncConnInterest(&loop, conn, event.token);
                if (self.base.fatal != null) return;
            }
        }
    }

    fn syncConnInterest(self: *Worker, loop: *io_events.Poller, conn: *ConnState, index: usize) void {
        if (conn.closed) return;
        const want_write = (conn.want_write and !conn.tls_write_wants_read) or conn.tls_read_wants_write;
        if (conn.write_registered == want_write) return;
        loop.mod(conn.fd, index, true, want_write) catch {
            self.base.fatal = error.EventLoopModFailed;
            return;
        };
        conn.write_registered = want_write;
    }

    fn compactSendBuf(conn: *ConnState) void {
        if (conn.send_off == 0 or conn.tls_write_len != 0) return;
        const remaining = conn.send_len - conn.send_off;
        if (remaining > 0) @memmove(conn.send_buf[0..remaining], conn.send_buf[conn.send_off..conn.send_len]);
        conn.send_off = 0;
        conn.send_len = remaining;
    }

    fn refillConn(self: *Worker, conn: *ConnState, now_hint: u64) void {
        const frame_len = self.base.template.len + 2;
        while (self.base.fatal == null and !conn.closed and conn.outstanding < conn.window) {
            if (conn.send_len + frame_len > conn.send_buf.len) {
                compactSendBuf(conn);
                if (conn.send_len + frame_len > conn.send_buf.len) {
                    self.flushConn(conn);
                    if (conn.closed) return;
                    compactSendBuf(conn);
                    if (conn.send_len + frame_len > conn.send_buf.len) return;
                }
            }
            const fits = (conn.send_buf.len - conn.send_len) / frame_len;
            const want = @min(conn.window - conn.outstanding, fits);
            const taken = self.base.takeTokens(conn.server_index, want, now_hint);
            if (taken == 0) return;
            const base_token = self.base.nextTokens(taken);
            for (0..taken) |i| {
                conn.free_len -= 1;
                const slot_index = conn.free[conn.free_len];
                const slot = &conn.slots[slot_index];
                const id = slot.expect_id +% conn.table_size;
                slot.expect_id = id;
                slot.token = base_token + i;
                slot.start_ns = now_hint;
                slot.deadline_ns = now_hint + self.base.timeout_ns;
                slot.active = true;
                conn.outstanding += 1;
                self.base.outstanding_total += 1;
                if (slot.deadline_ns < self.base.nearest_deadline) self.base.nearest_deadline = slot.deadline_ns;

                std.mem.writeInt(u16, conn.send_buf[conn.send_len..][0..2], @intCast(self.base.template.len), .big);
                @memcpy(conn.send_buf[conn.send_len + 2 ..][0..self.base.template.len], self.base.template);
                conn.send_buf[conn.send_len + 2] = @intCast(id >> 8);
                conn.send_buf[conn.send_len + 3] = @intCast(id & 0xFF);
                conn.send_len += frame_len;
            }
            conn.want_write = true;
            if (taken < want) return;
        }
    }

    fn flushConn(self: *Worker, conn: *ConnState) void {
        var wrote_tls = false;
        while (!conn.closed and conn.send_off < conn.send_len) {
            const pending = conn.send_len - conn.send_off;
            // BoringSSL requires retrying a WantRead/WantWrite SSL_write with the same slice length.
            if (conn.ssl != null and conn.tls_write_len == 0) conn.tls_write_len = pending;
            const sent = if (conn.ssl) |ssl|
                tlsWrite(conn, ssl, conn.send_buf[conn.send_off..][0..conn.tls_write_len])
            else
                tcpWrite(conn, conn.send_buf[conn.send_off..conn.send_len]);
            if (sent == 0) break;
            conn.send_off += sent;
            if (conn.ssl != null) wrote_tls = true;
        }
        if (conn.send_off >= conn.send_len) {
            conn.send_off = 0;
            conn.send_len = 0;
            conn.want_write = false;
        }
        if (wrote_tls and !conn.closed) self.drainConn(conn, null);
    }

    fn parseResponses(self: *Worker, conn: *ConnState, recv_now: u64) void {
        var offset: usize = 0;
        while (offset + 2 <= conn.recv_len) {
            const msg_len = std.mem.readInt(u16, conn.recv_buf[offset..][0..2], .big);
            if (msg_len == 0) {
                // Zero-length TCP DNS frame is malformed framing; close to avoid stream desync.
                conn.closed = true;
                conn.read_broken = true;
                return;
            }
            const frame_len = 2 + @as(usize, msg_len);
            if (offset + frame_len > conn.recv_len) break;
            const response = conn.recv_buf[offset + 2 .. offset + frame_len];
            self.base.handleResponse(conn.slots, conn.free, &conn.free_len, &conn.outstanding, conn.id_mask, conn.server_index, self.jsonl_protocol, response, recv_now);
            offset += frame_len;
        }
        if (offset > 0 and offset < conn.recv_len) {
            const remaining = conn.recv_len - offset;
            @memmove(conn.recv_buf[0..remaining], conn.recv_buf[offset..conn.recv_len]);
            conn.recv_len = remaining;
        } else if (offset >= conn.recv_len) {
            conn.recv_len = 0;
        }
    }

    fn tcpWrite(conn: *ConnState, buf: []const u8) usize {
        return net.sendNonblocking(conn.fd, buf) catch |err| {
            if (err == error.WouldBlock) return 0;
            conn.closed = true;
            return 0;
        };
    }

    fn tlsWrite(conn: *ConnState, ssl: *tls.SSL, buf: []const u8) usize {
        const sent = tls.writeNonblocking(ssl, buf) catch |err| {
            switch (err) {
                error.WantRead => conn.tls_write_wants_read = true,
                error.WantWrite => conn.tls_write_wants_read = false,
                else => {
                    conn.closed = true;
                    conn.read_broken = true;
                },
            }
            return 0;
        };
        conn.tls_write_len = 0;
        conn.tls_write_wants_read = false;
        return sent;
    }

    fn drainConn(self: *Worker, conn: *ConnState, recv_now_hint: ?u64) void {
        var recv_now = recv_now_hint;
        while (self.base.fatal == null and !conn.closed) {
            const space = conn.recv_buf.len - conn.recv_len;
            if (space == 0) {
                conn.closed = true;
                conn.read_broken = true;
                return;
            }
            const n = if (conn.ssl) |ssl|
                tlsRead(conn, ssl, conn.recv_buf[conn.recv_len..])
            else
                tcpRead(conn, conn.recv_buf[conn.recv_len..]);
            if (n == 0) return;
            if (recv_now == null) recv_now = self.base.nowNs();
            conn.recv_len += n;
            self.parseResponses(conn, recv_now.?);
        }
    }

    fn tcpRead(conn: *ConnState, buf: []u8) usize {
        const n = net.recvNonblocking(conn.fd, buf) catch {
            conn.closed = true;
            conn.read_broken = true;
            return 0;
        } orelse return 0;
        if (n == 0) conn.closed = true;
        return n;
    }

    fn tlsRead(conn: *ConnState, ssl: *tls.SSL, buf: []u8) usize {
        const n = tls.readNonblocking(ssl, buf) catch |err| {
            switch (err) {
                error.WantRead => conn.tls_read_wants_write = false,
                error.WantWrite => conn.tls_read_wants_write = true,
                else => {
                    conn.closed = true;
                    conn.read_broken = true;
                },
            }
            return 0;
        };
        conn.tls_read_wants_write = false;
        if (n == 0) conn.closed = true;
        return n;
    }

    fn drainBeforeRetire(self: *Worker, conn: *ConnState) void {
        if (conn.read_broken or conn.outstanding == 0 or self.base.fatal != null) return;
        var recv_now: ?u64 = null;
        while (!conn.read_broken and self.base.fatal == null and conn.outstanding != 0) {
            const space = conn.recv_buf.len - conn.recv_len;
            if (space == 0) return;
            const n = if (conn.ssl) |ssl|
                tls.readNonblocking(ssl, conn.recv_buf[conn.recv_len..]) catch return
            else
                (net.recvNonblocking(conn.fd, conn.recv_buf[conn.recv_len..]) catch return) orelse return;
            if (n == 0) return;
            if (recv_now == null) recv_now = self.base.nowNs();
            conn.recv_len += n;
            self.parseResponses(conn, recv_now.?);
        }
    }

    fn retireConn(self: *Worker, loop: *io_events.Poller, conn: *ConnState) void {
        if (conn.retired) return;
        self.drainBeforeRetire(conn);
        conn.retired = true;
        loop.del(conn.fd);
        conn.send_off = 0;
        conn.send_len = 0;
        conn.tls_write_len = 0;
        conn.want_write = false;
        const retire_now = self.base.nowNs();
        for (conn.slots, 0..) |*slot, index| {
            if (!slot.active) continue;
            const token = slot.token;
            const elapsed = retire_now -| slot.start_ns;
            self.releaseSlot(conn, @intCast(index));
            self.base.recordFailure(conn.server_index, error.ConnectionClosed, elapsed, token);
            if (self.base.fatal != null) return;
        }

        if (self.base.shared.active_connections[conn.server_index].fetchSub(1, .acq_rel) == 1 and self.base.duration_ns == null) {
            while (self.base.fatal == null and self.base.takeToken(conn.server_index, retire_now)) {
                self.base.recordFailure(conn.server_index, error.ConnectionClosed, 0, self.base.nextToken());
            }
        }
    }

    fn scanTimeouts(self: *Worker, now_ns: u64) void {
        self.base.nearest_deadline = NO_DEADLINE;
        for (self.conns) |*conn| {
            if (conn.closed) continue;
            for (conn.slots, 0..) |*slot, index| {
                if (!slot.active) continue;
                if (now_ns >= slot.deadline_ns) {
                    const token = slot.token;
                    const elapsed = now_ns -| slot.start_ns;
                    self.releaseSlot(conn, @intCast(index));
                    self.base.recordFailure(conn.server_index, error.Timeout, elapsed, token);
                    continue;
                }
                if (slot.deadline_ns < self.base.nearest_deadline) self.base.nearest_deadline = slot.deadline_ns;
            }
            self.refillConn(conn, now_ns);
        }
    }
};

pub fn run(allocator: std.mem.Allocator, config: Config) !std.Io.Clock.Timestamp {
    if (config.refs.len == 0) return error.NoTcpSocket;
    if ((config.count_per_server == null) == (config.duration_ms == null)) return error.InvalidBenchMode;
    if (config.template.len < 12) return error.InvalidDnsPacket;
    if (config.template.len > std.math.maxInt(u16)) return error.MessageTooLarge;

    var budgets: []std.atomic.Value(u32) = &.{};
    defer if (budgets.len != 0) allocator.free(budgets);
    if (config.count_per_server) |count| {
        budgets = try allocator.alloc(std.atomic.Value(u32), config.server_count);
        for (budgets) |*budget| budget.* = std.atomic.Value(u32).init(count);
    }

    const active_connections = try allocator.alloc(std.atomic.Value(usize), config.server_count);
    defer allocator.free(active_connections);
    for (active_connections) |*count| count.* = std.atomic.Value(usize).init(0);
    for (config.refs) |ref| _ = active_connections[ref.server_index].fetchAdd(1, .monotonic);

    var shared: Shared = .{
        .budgets = budgets,
        .active_connections = active_connections,
        .next_token = compat_atomic.U64.init(config.jsonl_token_start),
        .jsonl = config.jsonl,
        .progress = config.progress,
    };

    const window = windowFor(@intCast(config.opts.bench_concurrency), config.refs.len);
    for (config.refs) |ref| {
        net.setRecvBufferBytes(ref.fd, 4 << 20) catch {};
        net.setNonblocking(ref.fd) catch return error.SetNonblockingFailed;
    }
    return mux_worker.runWorkers(Worker, allocator, config, window, &shared);
}
