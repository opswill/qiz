// Benchmark progress counters and stderr reporting.
const std = @import("std");
const compat_atomic = @import("../platform/compat/atomic.zig");
const Style = @import("../output/style.zig").Style;

pub const Progress = struct {
    io: std.Io,
    writer: *std.Io.Writer,
    started: std.Io.Clock.Timestamp,
    total: ?u64,
    duration_ms: ?u64,
    terminal_width: ?u16,
    color_enabled: bool = false,
    done: bool = false,
    completed: compat_atomic.U64 = compat_atomic.U64.init(0),
    failed: compat_atomic.U64 = compat_atomic.U64.init(0),
    last_completed: u64 = 0,
    last_elapsed_ms: u64 = 0,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    err: ?anyerror = null,

    pub fn init(io: std.Io, writer: *std.Io.Writer, total: ?u64, duration_ms: ?u64, terminal_width: ?u16) Progress {
        return initStyled(io, writer, total, duration_ms, terminal_width, false);
    }

    pub fn initStyled(io: std.Io, writer: *std.Io.Writer, total: ?u64, duration_ms: ?u64, terminal_width: ?u16, color_enabled: bool) Progress {
        return .{
            .io = io,
            .writer = writer,
            .started = std.Io.Clock.Timestamp.now(io, .awake),
            .total = total,
            .duration_ms = duration_ms,
            .terminal_width = terminal_width,
            .color_enabled = color_enabled,
        };
    }

    pub fn recordSuccess(self: *Progress) void {
        _ = self.completed.fetchAdd(1, .monotonic);
    }

    pub fn recordFailure(self: *Progress) void {
        _ = self.completed.fetchAdd(1, .monotonic);
        _ = self.failed.fetchAdd(1, .monotonic);
    }

    pub fn recordBatch(self: *Progress, ok_delta: u64, fail_delta: u64) void {
        const total_delta = ok_delta + fail_delta;
        if (total_delta != 0) _ = self.completed.fetchAdd(total_delta, .monotonic);
        if (fail_delta != 0) _ = self.failed.fetchAdd(fail_delta, .monotonic);
    }

    pub fn stop(self: *Progress) void {
        self.mutex.lockUncancelable(self.io);
        self.done = true;
        self.cond.signal(self.io);
        self.mutex.unlock(self.io);
    }

    pub fn monitor(self: *Progress) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        self.writeLocked(false, false) catch |err| {
            self.err = err;
            return;
        };
        while (!self.done) {
            self.cond.waitTimeout(self.io, &self.mutex, .{ .duration = .{
                .raw = .fromNanoseconds(500 * std.time.ns_per_ms),
                .clock = .awake,
            } }) catch |err| switch (err) {
                error.Timeout => {},
                else => {
                    self.err = err;
                    return;
                },
            };
            if (self.done) break;
            self.writeLocked(false, false) catch |err| {
                self.err = err;
                return;
            };
        }
    }

    pub fn finish(self: *Progress, interrupted: bool) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.writeLocked(true, interrupted);
        try self.writer.writeByte('\n');
        try self.writer.flush();
    }

    fn elapsedMilliseconds(self: *const Progress) u64 {
        const ns = self.started.durationTo(std.Io.Clock.Timestamp.now(self.io, .awake)).raw.toNanoseconds();
        return @intCast(@max(0, ns) / std.time.ns_per_ms);
    }

    fn writeLocked(self: *Progress, final: bool, interrupted: bool) !void {
        const completed = self.completed.load(.monotonic);
        const failed = self.failed.load(.monotonic);
        const elapsed_ms = self.elapsedMilliseconds();
        const elapsed_s = elapsed_ms / 1000;
        const qps: u64 = if (!final and self.last_elapsed_ms != 0 and elapsed_ms > self.last_elapsed_ms)
            @intCast((@as(u128, completed -| self.last_completed) * 1000) / (elapsed_ms - self.last_elapsed_ms))
        else if (elapsed_ms == 0)
            0
        else
            @intCast((@as(u128, completed) * 1000) / elapsed_ms);
        if (!final) {
            self.last_completed = completed;
            self.last_elapsed_ms = elapsed_ms;
        }
        const pct = self.percent(completed, elapsed_ms, final and !interrupted);
        const bar_width = self.barWidth(pct, completed, elapsed_ms, elapsed_s, qps, failed);

        const s = Style.init(self.color_enabled);
        try self.writer.writeByte('\r');
        if (bar_width == 0) {
            try s.write(self.writer, .label, "Bench");
            try self.writer.writeByte(' ');
            try s.print(self.writer, .primary, "{d: >3}%", .{pct});
            try self.writer.writeByte(' ');
        } else {
            try s.write(self.writer, .label, "Bench");
            try self.writer.writeAll(" [");
            try self.writeBar(s, pct, bar_width);
            try self.writer.writeAll("] ");
            try s.print(self.writer, .primary, "{d: >3}%", .{pct});
            try self.writer.writeByte(' ');
        }
        if (self.total) |total| {
            try self.writer.print("{d}/{d}", .{ completed, total });
        } else if (self.duration_ms) |duration_ms| {
            if (duration_ms < 1000 or duration_ms % 1000 != 0) {
                try self.writer.print("{d}/{d}ms {d}", .{ elapsed_ms, duration_ms, completed });
            } else {
                try self.writer.print("{d}/{d}s {d}", .{ elapsed_s, duration_ms / 1000, completed });
            }
        } else {
            try self.writer.print("{d}s {d}", .{ elapsed_s, completed });
        }
        try self.writer.print(" {d} qps, ", .{qps});
        if (failed != 0) {
            try s.print(self.writer, .err, "{d} failed", .{failed});
        } else {
            try s.print(self.writer, .muted, "{d} failed", .{failed});
        }
        try self.writer.writeAll("\x1b[K");
        try self.writer.flush();
    }

    fn percent(self: *const Progress, completed: u64, elapsed_ms: u64, force_full: bool) u64 {
        if (force_full) return 100;
        if (self.total) |total| {
            if (total == 0) return 100;
            return @intCast(@min((@as(u128, completed) * 100) / total, 100));
        }
        if (self.duration_ms) |duration_ms| {
            if (duration_ms == 0) return 100;
            return @intCast(@min((@as(u128, elapsed_ms) * 100) / duration_ms, 100));
        }
        return 0;
    }

    fn barWidth(self: *const Progress, pct: u64, completed: u64, elapsed_ms: u64, elapsed_s: u64, qps: u64, failed: u64) usize {
        const terminal_width = self.terminal_width orelse return 12;
        const fixed = if (self.total) |total|
            std.fmt.count("Bench [] {d: >3}% {d}/{d} {d} qps, {d} failed", .{ pct, completed, total, qps, failed })
        else if (self.duration_ms) |duration_ms|
            if (duration_ms < 1000 or duration_ms % 1000 != 0)
                std.fmt.count("Bench [] {d: >3}% {d}/{d}ms {d} {d} qps, {d} failed", .{ pct, elapsed_ms, duration_ms, completed, qps, failed })
            else
                std.fmt.count("Bench [] {d: >3}% {d}/{d}s {d} {d} qps, {d} failed", .{ pct, elapsed_s, duration_ms / 1000, completed, qps, failed })
        else
            std.fmt.count("Bench [] {d: >3}% {d}s {d} {d} qps, {d} failed", .{ pct, elapsed_s, completed, qps, failed });
        const columns: usize = terminal_width;
        if (columns <= fixed + 1) return 0;
        const available = columns - fixed - 1;
        if (available < 8) return 0;
        return @min(available, 40);
    }

    fn writeBar(self: *Progress, s: Style, pct: u64, width: usize) !void {
        const filled: usize = @intCast(@min(@as(u64, width), (pct * width) / 100));
        if (filled != 0) {
            try s.begin(self.writer, .info);
            for (0..filled) |_| try self.writer.writeByte('#');
            try s.end(self.writer, .info);
        }
        if (filled < width) {
            try s.begin(self.writer, .muted);
            for (filled..width) |_| try self.writer.writeByte('.');
            try s.end(self.writer, .muted);
        }
    }
};
