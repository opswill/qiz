// Shared worker base, response validation, and thread harness for UDP/TCP mux engines.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const tcp_compat = @import("../transport/tcp.zig");
const compat_signal = @import("../platform/compat/signal.zig");
const compat_atomic = @import("../platform/compat/atomic.zig");
const bench_progress = @import("progress.zig");
const bench_stats = @import("stats.zig");
const start_gate = @import("start_gate.zig");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;

pub const NO_DEADLINE: u64 = std.math.maxInt(u64);

/// Shared state visible to all worker threads (budgets, jsonl).
pub const Shared = struct {
    budgets: []std.atomic.Value(u32),
    active_connections: []std.atomic.Value(usize) = &.{},
    next_token: compat_atomic.U64 = compat_atomic.U64.init(0),
    jsonl: ?*std.Io.Writer,
    progress: ?*bench_progress.Progress = null,
    jsonl_mutex: std.Io.Mutex = .init,
};

/// Per-slot tracking. Slot index = transaction ID & mask; re-arming
/// advances the ID by table_size, rejecting stale replies until ID wraparound.
pub const Slot = struct {
    active: bool = false,
    expect_id: u16 = 0,
    token: u64 = 0,
    start_ns: u64 = 0,
    deadline_ns: u64 = 0,
};

/// Fields and methods shared by every mux Worker.
pub const Base = struct {
    io: std.Io,
    opts: *const Options,
    started: std.Io.Clock.Timestamp = undefined,
    start_gate: *start_gate.StartGate,
    shared: *Shared,
    template: []const u8,
    stats: ?*bench_stats.Stats,
    timeout_ns: u64,
    duration_ns: ?u64,
    nearest_deadline: u64 = NO_DEADLINE,
    outstanding_total: usize = 0,
    pending_progress_ok: u64 = 0,
    pending_progress_fail: u64 = 0,
    fatal: ?anyerror = null,

    pub fn nowNs(self: *const Base) u64 {
        const ns = self.started.durationTo(std.Io.Clock.Timestamp.now(self.io, .awake)).raw.toNanoseconds();
        return @intCast(@max(0, ns));
    }

    pub fn waitMs(self: *const Base, now_ns: u64) u32 {
        var wait_ns: u64 = 100 * std.time.ns_per_ms;
        if (self.nearest_deadline != NO_DEADLINE) wait_ns = @min(wait_ns, self.nearest_deadline -| now_ns);
        if (self.duration_ns) |duration_ns| wait_ns = @min(wait_ns, duration_ns -| now_ns);
        if (wait_ns == 0) return 0;
        return @intCast(std.math.clamp((wait_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms, 1, 100));
    }

    pub fn takeToken(self: *const Base, server_index: usize, now_hint: u64) bool {
        return self.takeTokens(server_index, 1, now_hint) != 0;
    }

    pub fn takeTokens(self: *const Base, server_index: usize, max_count: usize, now_hint: u64) usize {
        if (max_count == 0 or compat_signal.isInterrupted()) return 0;
        if (self.duration_ns) |duration_ns| return if (now_hint < duration_ns) max_count else 0;
        const budget = &self.shared.budgets[server_index];
        const want: u32 = @intCast(@min(max_count, std.math.maxInt(u32)));
        while (true) {
            const current = budget.load(.monotonic);
            if (current == 0) return 0;
            const take = @min(current, want);
            if (budget.cmpxchgWeak(current, current - take, .monotonic, .monotonic) == null) return take;
        }
    }

    pub fn returnTokens(self: *const Base, server_index: usize, count: usize) void {
        if (count == 0 or self.duration_ns != null) return;
        _ = self.shared.budgets[server_index].fetchAdd(@intCast(count), .monotonic);
    }

    pub fn nextToken(self: *const Base) u64 {
        return self.nextTokens(1);
    }

    pub fn nextTokens(self: *const Base, count: usize) u64 {
        if (self.shared.jsonl == null or count == 0) return 0;
        return self.shared.next_token.fetchAdd(@intCast(count), .monotonic);
    }

    pub fn flushProgress(self: *Base) void {
        if (self.pending_progress_ok == 0 and self.pending_progress_fail == 0) return;
        if (self.shared.progress) |progress| {
            progress.recordBatch(self.pending_progress_ok, self.pending_progress_fail);
        }
        self.pending_progress_ok = 0;
        self.pending_progress_fail = 0;
    }

    pub fn releaseSlot(self: *Base, slots: []Slot, free: []u16, free_len: *usize, outstanding: *usize, slot_index: u16) void {
        slots[slot_index].active = false;
        free[free_len.*] = slot_index;
        free_len.* += 1;
        outstanding.* -= 1;
        self.outstanding_total -= 1;
    }

    /// Validates a response matched by transaction ID, handles optional UDP->TCP
    /// truncation fallback, and records stats/JSONL.
    pub fn handleResponse(
        self: *Base,
        slots: []Slot,
        free: []u16,
        free_len: *usize,
        outstanding: *usize,
        id_mask: u16,
        server_index: usize,
        protocol: Protocol,
        response: []const u8,
        recv_now: u64,
    ) void {
        if (response.len < 2) return;
        const id = std.mem.readInt(u16, response[0..2], .big);
        const slot_index: u16 = id & id_mask;
        const slot = &slots[slot_index];
        if (!slot.active or slot.expect_id != id) return;
        const token = slot.token;
        const start_ns = slot.start_ns;
        const elapsed = recv_now -| start_ns;
        self.releaseSlot(slots, free, free_len, outstanding, slot_index);

        const validated = dns.response_validation.validateAndParse(response, self.template) catch |err| {
            self.recordFailure(server_index, err, elapsed, token);
            return;
        };
        if (protocol == .udp and self.opts.tcp_fallback and validated.header.tc == 1) {
            self.handleUdpTcpFallback(server_index, id, token, start_ns);
            return;
        }
        self.recordSuccess(server_index, protocol, validated.fullRcode(), validated.header.ancount, elapsed, response.len, token);
    }

    // TC=1 TCP fallback runs synchronously on the mux worker thread; TC=1 is rare so this avoids
    // a separate async TCP state machine at the cost of briefly pausing sibling sockets during fallback.
    fn handleUdpTcpFallback(self: *Base, server_index: usize, id: u16, token: u64, start_ns: u64) void {
        const alloc = std.heap.smp_allocator;
        const server = self.opts.servers.items[server_index];
        const ascii = idn.toAscii(alloc, server.host) catch |err| {
            self.recordFailure(server_index, err, self.nowNs() -| start_ns, token);
            return;
        };
        defer ascii.deinit(alloc);

        const query = alloc.dupe(u8, self.template) catch |err| {
            self.recordFailure(server_index, err, self.nowNs() -| start_ns, token);
            return;
        };
        defer alloc.free(query);
        std.mem.writeInt(u16, query[0..2], id, .big);

        const tcp_resp = tcp_compat.query(alloc, ascii.text, server.port, query, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port, self.opts.proxy) catch |err| {
            self.recordFailure(server_index, err, self.nowNs() -| start_ns, token);
            return;
        };
        defer alloc.free(tcp_resp);
        const total_elapsed = self.nowNs() -| start_ns;
        if (tcp_resp.len < 2 or std.mem.readInt(u16, tcp_resp[0..2], .big) != id) {
            self.recordFailure(server_index, error.TransactionIdMismatch, total_elapsed, token);
            return;
        }
        const validated = dns.response_validation.validateAndParse(tcp_resp, query) catch |err| {
            self.recordFailure(server_index, err, total_elapsed, token);
            return;
        };
        self.recordSuccess(server_index, .tcp, validated.fullRcode(), validated.header.ancount, total_elapsed, tcp_resp.len, token);
    }

    pub fn recordSuccess(
        self: *Base,
        server_index: usize,
        protocol: Protocol,
        rcode: u16,
        ancount: u16,
        elapsed_ns: u64,
        bytes: usize,
        token: u64,
    ) void {
        const stats = self.stats orelse return;
        bench_stats.recordSuccess(stats, rcode, ancount, elapsed_ns, bytes, 0);
        if (self.shared.progress != null) self.pending_progress_ok += 1;
        if (self.shared.jsonl) |writer| {
            self.shared.jsonl_mutex.lock(self.io) catch |err| {
                self.fatal = err;
                return;
            };
            defer self.shared.jsonl_mutex.unlock(self.io);
            bench_stats.writeJsonlSuccess(writer, self.opts, server_index, protocol, token, rcode, elapsed_ns, bytes, 0) catch |err| {
                self.fatal = err;
            };
        }
    }

    pub fn recordFailure(self: *Base, server_index: usize, err: anyerror, elapsed_ns: u64, token: u64) void {
        const stats = self.stats orelse return;
        bench_stats.recordFailure(stats, err);
        if (self.shared.progress != null) self.pending_progress_fail += 1;
        if (self.shared.jsonl) |writer| {
            self.shared.jsonl_mutex.lock(self.io) catch |lock_err| {
                self.fatal = lock_err;
                return;
            };
            defer self.shared.jsonl_mutex.unlock(self.io);
            bench_stats.writeJsonlFailure(writer, self.opts, server_index, token, elapsed_ns, err) catch |write_err| {
                self.fatal = write_err;
            };
        }
    }
};

/// Runs a pool of protocol-specific mux workers across shards of `config.refs`,
/// synchronizing startup via `StartGate` and merging per-worker statistics.
pub fn runWorkers(
    comptime Worker: type,
    allocator: std.mem.Allocator,
    config: anytype,
    window: usize,
    shared: *Shared,
) !std.Io.Clock.Timestamp {
    var gate: start_gate.StartGate = .{};
    const cpu2: usize = @max(1, (std.Thread.getCpuCount() catch 4) * 2);
    const thread_count = @min(config.refs.len, cpu2);
    const base_refs = config.refs.len / thread_count;
    const extra_refs = config.refs.len % thread_count;

    const worker_stats = try allocator.alloc(bench_stats.Stats, if (config.stats != null) thread_count else 0);
    defer allocator.free(worker_stats);
    for (worker_stats) |*stats| stats.* = .{};

    const workers = try allocator.alloc(Worker, thread_count);
    defer allocator.free(workers);
    var initialized: usize = 0;
    defer for (workers[0..initialized]) |*worker| worker.deinit(allocator);

    var ref_offset: usize = 0;
    for (0..thread_count) |thread_index| {
        const ref_count = base_refs + @intFromBool(thread_index < extra_refs);
        try workers[thread_index].init(allocator, .{
            .io = config.io,
            .opts = config.opts,
            .start_gate = &gate,
            .shared = shared,
            .refs = config.refs[ref_offset .. ref_offset + ref_count],
            .ref_offset = ref_offset,
            .total_refs = config.refs.len,
            .template = config.template,
            .window = window,
            .duration_ms = config.duration_ms,
            .stats = if (config.stats != null) &worker_stats[thread_index] else null,
        });
        initialized += 1;
        ref_offset += ref_count;
    }

    const threads = try allocator.alloc(std.Thread, thread_count);
    defer allocator.free(threads);
    var spawned: usize = 0;
    errdefer for (threads[0..spawned]) |thread| thread.join();
    errdefer gate.abort(config.io);
    for (0..thread_count) |thread_index| {
        threads[thread_index] = try std.Thread.spawn(.{}, Worker.main, .{&workers[thread_index]});
        spawned += 1;
    }
    const started = gate.startWhenReady(config.io, thread_count) catch |err| {
        for (threads[0..spawned]) |thread| thread.join();
        spawned = 0;
        for (workers[0..initialized]) |*worker| {
            if (worker.base.fatal) |worker_err| return worker_err;
        }
        return err;
    };
    for (threads) |thread| thread.join();
    spawned = 0;

    for (workers[0..initialized]) |*worker| {
        if (worker.base.fatal) |err| return err;
    }

    if (config.stats) |total_stats| {
        for (worker_stats) |*stats| bench_stats.merge(total_stats, stats);
    }
    return started;
}
