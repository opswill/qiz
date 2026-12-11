// Supervised test runner with single-line PASS/SKIP/FAIL output, stderr capture, and deadline enforcement.
const std = @import("std");
const builtin = @import("builtin");
const options = @import("test_limits");
const process_scope = @import("process_scope");
const ProcessScope = process_scope.ProcessScope;

pub const Elapsed = struct {
    ms: u64,

    pub fn format(self: Elapsed, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.ms >= 3_600_000) try writer.print("{d}h ", .{self.ms / 3_600_000});
        if (self.ms >= 60_000) try writer.print("{d}m ", .{self.ms / 60_000 % 60});
        if (self.ms >= 1_000) try writer.print("{d}s ", .{self.ms / 1_000 % 60});
        try writer.print("{d}ms", .{self.ms % 1_000});
    }
};

pub const std_options: std.Options = .{
    .logFn = log,
};

var log_err_count: std.atomic.Value(usize) = .init(0);

const FailureRecord = struct {
    index: usize,
    name: []const u8,
    reason: []u8,
};

pub fn log(
    comptime message_level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    @disableInstrumentation();
    if (@backingInt(message_level) <= @backingInt(std.log.Level.err)) {
        _ = log_err_count.fetchAdd(1, .monotonic);
    }
    if (@backingInt(message_level) <= @backingInt(std.testing.log_level)) {
        std.debug.print(
            "[" ++ @tagName(scope) ++ "] (" ++ @tagName(message_level) ++ "): " ++ format ++ "\n",
            args,
        );
    }
}

pub fn main(init: std.process.Init.Minimal) void {
    var threaded: std.Io.Threaded = .init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const io = threaded.io();
    const allocator = arena.allocator();

    const executable = std.process.executablePathAlloc(io, allocator) catch |err|
        std.debug.panic("test executable resolution failed: {t}", .{err});
    const owner = init.environ.getAlloc(allocator, "QIZ_TEST_RUNNER_CHILD") catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => std.debug.panic("test runner identity unavailable: {t}", .{err}),
    };
    if (owner) |path| {
        if (std.mem.eql(u8, path, executable)) {
            const exit_code = runBody(init, io, allocator) catch |err|
                std.debug.panic("test runner body failed: {t}", .{err});
            std.process.exit(exit_code);
        }
    }

    const status = supervise(init, io, allocator, executable) catch |err|
        std.debug.panic("test supervisor failed: {t}", .{err});
    std.process.exit(status);
}

fn runBody(init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator) !u8 {
    var body_init = init;
    const reader: ?std.Io.File = if (builtin.os.tag == .windows)
        null
    else
        try process_scope.adoptOwnerReader(try init.environ.getAlloc(allocator, "QIZ_TEST_RUNNER_OWNER_FD"));
    defer if (reader) |file| file.close(io);

    const capture_handle = init.environ.getAlloc(allocator, "QIZ_TEST_RUNNER_CAPTURE") catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => return err,
    };
    var capture: ?process_scope.StderrCapture = if (capture_handle) |value| try process_scope.StderrCapture.adopt(io, value) else null;
    defer if (capture) |*c| c.deinit(io);

    body_init.environ = try process_scope.withoutInheritedEnvironmentVariables(
        allocator,
        init.environ,
        &.{ "QIZ_TEST_RUNNER_CHILD", "QIZ_TEST_RUNNER_OWNER_FD", "QIZ_TEST_RUNNER_CAPTURE" },
    );

    const capture_ptr: ?*process_scope.StderrCapture = if (capture) |*c| c else null;
    if (reader == null) return executeTests(body_init, io, allocator, capture_ptr);
    var monitor = try std.Io.concurrent(io, ownerClosed, .{ io, reader.? });
    defer monitor.cancel(io);
    return executeTests(body_init, io, allocator, capture_ptr);
}

fn executeTests(
    body_init: std.process.Init.Minimal,
    io: std.Io,
    allocator: std.mem.Allocator,
    capture: ?*process_scope.StderrCapture,
) !u8 {
    const args = try body_init.args.toSlice(allocator);
    var cli_filters: std.ArrayList([]const u8) = .empty;
    defer cli_filters.deinit(allocator);

    for (args[1..]) |arg| {
        if (std.mem.startsWith(u8, arg, "--filter=")) {
            try cli_filters.append(allocator, arg["--filter=".len..]);
        } else if (std.mem.startsWith(u8, arg, "--seed=")) {
            std.testing.random_seed = try std.fmt.parseUnsigned(u32, arg["--seed=".len..], 0);
        } else {
            std.debug.print("unrecognized test runner argument: {s}\n", .{arg});
            return 2;
        }
    }

    const suite_name = if (@hasDecl(options, "suite_name")) options.suite_name else "tests";
    const test_fns = builtin.test_functions;
    var selected: std.ArrayList(usize) = .empty;
    defer selected.deinit(allocator);
    for (test_fns, 0..) |test_fn, i| {
        if (matchesFilters(test_fn.name, cli_filters.items)) {
            try selected.append(allocator, i);
        }
    }

    if (selected.items.len == 0) {
        std.debug.print("=== {s}: 0 tests matched ===\n", .{suite_name});
        return 0;
    }

    std.debug.print("=== {s} ({d} {s}) ===\n", .{
        suite_name,
        selected.items.len,
        if (selected.items.len == 1) "test" else "tests",
    });
    const suite_start = nowNs(io);

    var pass_count: usize = 0;
    var skip_count: usize = 0;
    var fail_count: usize = 0;
    var failures: std.ArrayList(FailureRecord) = .empty;
    defer failures.deinit(allocator);

    for (selected.items, 0..) |fn_idx, pos| {
        const test_fn = test_fns[fn_idx];
        const ord = pos + 1;

        std.testing.allocator_instance = .init(std.heap.page_allocator, .{
            .canary = 0xc3a701ba,
            .check_write_after_free = true,
        });
        std.testing.io_instance = .init(std.testing.allocator, .{
            .argv0 = .init(body_init.args),
            .environ = body_init.environ,
        });
        std.testing.log_level = .warn;
        std.testing.environ = body_init.environ;
        log_err_count.store(0, .release);

        std.debug.print("{d}/{d} {s} ... ", .{ ord, selected.items.len, test_fn.name });
        const start_ns = nowNs(io);
        if (capture) |c| c.begin(io);
        const result = test_fn.func();
        const elapsed_ms = elapsedMs(start_ns, nowNs(io));

        std.testing.io_instance.deinit();
        const logged_errors = log_err_count.load(.acquire);
        const leak_count = std.testing.allocator_instance.deinit();
        if (capture) |c| c.end();

        var err_val: ?anyerror = null;
        var skipped = false;
        if (result) |_| {} else |err| {
            if (err == error.SkipZigTest) {
                skipped = true;
            } else {
                err_val = err;
            }
        }

        const failed = (err_val != null) or (leak_count != 0) or (logged_errors != 0);
        if (!failed and !skipped) {
            pass_count += 1;
            std.debug.print("ok ({f})\n", .{Elapsed{ .ms = elapsed_ms }});
            if (capture) |c| c.reset(io);
        } else if (!failed and skipped) {
            skip_count += 1;
            std.debug.print("SKIP\n", .{});
            if (capture) |c| c.reset(io);
        } else {
            fail_count += 1;
            const reason = try formatFailureReason(allocator, err_val, leak_count, logged_errors);
            std.debug.print("FAIL ({s}, {f})\n", .{ reason, Elapsed{ .ms = elapsed_ms } });
            if (err_val != null) {
                if (@errorReturnTrace()) |trace| {
                    std.debug.dumpErrorReturnTrace(trace);
                }
            }
            if (leak_count != 0) {
                std.debug.print("  memory leak: {d} leaked allocation(s)\n", .{leak_count});
            }
            if (logged_errors != 0) {
                std.debug.print("  error logs: {d} std.log.err call(s)\n", .{logged_errors});
            }
            if (capture) |c| {
                c.dumpCaptured(io);
                c.reset(io);
            }
            try failures.append(allocator, .{
                .index = ord,
                .name = test_fn.name,
                .reason = reason,
            });
        }
    }

    const suite_ms = elapsedMs(suite_start, nowNs(io));
    std.debug.print(
        "=== {s}: {d} passed, {d} skipped, {d} failed ({d} total, {f}) ===\n",
        .{ suite_name, pass_count, skip_count, fail_count, selected.items.len, Elapsed{ .ms = suite_ms } },
    );

    if (failures.items.len != 0) {
        std.debug.print("Failed tests in {s}:\n", .{suite_name});
        for (failures.items) |item| {
            std.debug.print("  [FAIL] {d}/{d} {s}: {s}\n", .{
                item.index,
                selected.items.len,
                item.name,
                item.reason,
            });
        }
        return 1;
    }
    return 0;
}

fn matchesFilters(name: []const u8, filters: []const []const u8) bool {
    if (filters.len == 0) return true;
    for (filters) |filter| {
        if (std.mem.indexOf(u8, name, filter) != null) return true;
    }
    return false;
}

fn formatFailureReason(
    allocator: std.mem.Allocator,
    err_val: ?anyerror,
    leak_count: usize,
    logged_errors: usize,
) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);
    if (err_val) |err| try parts.append(allocator, try allocator.print("error.{t}", .{err}));
    if (leak_count != 0) try parts.append(allocator, try allocator.print("leaked {d}", .{leak_count}));
    if (logged_errors != 0) try parts.append(allocator, try allocator.print("{d} logged errors", .{logged_errors}));
    return std.mem.join(allocator, ", ", parts.items);
}

fn nowNs(io: std.Io) i96 {
    return std.Io.Clock.awake.now(io).toNanoseconds();
}

fn elapsedMs(start_ns: i96, end_ns: i96) u64 {
    if (end_ns <= start_ns) return 0;
    return @intCast(@divTrunc(end_ns - start_ns, std.time.ns_per_ms));
}

fn ownerClosed(io: std.Io, reader: std.Io.File) void {
    var byte: [1]u8 = undefined;
    _ = reader.readStreaming(io, &.{&byte}) catch |err| switch (err) {
        error.Canceled => return,
        error.EndOfStream => {},
        else => std.debug.print("test owner pipe failed: {t}\n", .{err}),
    };
    process_scope.terminateCurrentGroup() catch |err| std.debug.panic("test owner cleanup failed: {t}", .{err});
}

fn supervise(init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator, executable: []const u8) !u8 {
    var environment = try init.environ.createMap(allocator);
    try environment.put("QIZ_TEST_RUNNER_CHILD", executable);

    const args = try init.args.toSlice(allocator);
    const argv = try allocator.dupe([]const u8, args);
    argv[0] = executable;

    var capture = try process_scope.CaptureFile.create(io, allocator, resolveTempBase(allocator, init.environ));
    defer capture.deinit(io, allocator);
    try environment.put("QIZ_TEST_RUNNER_CAPTURE", try capture.handleText(allocator));

    const owner_pipe: ?process_scope.OwnerPipe = if (builtin.os.tag == .windows) null else try .init(io);
    defer if (owner_pipe) |pipe| pipe.deinit(io);
    if (owner_pipe) |pipe| {
        try environment.put("QIZ_TEST_RUNNER_OWNER_FD", try allocator.print("{d}", .{pipe.reader.handle}));
    }

    var inherited: [2]std.Io.File = undefined;
    var inherited_len: usize = 0;
    if (owner_pipe) |pipe| {
        inherited[inherited_len] = pipe.reader;
        inherited_len += 1;
    }
    inherited[inherited_len] = capture.file;
    inherited_len += 1;

    var expired = std.atomic.Value(bool).init(false);
    const term = blk: {
        var scope = try ProcessScope.spawn(io, .{
            .argv = argv,
            .environ_map = &environment,
            .inherit_files = inherited[0..inherited_len],
        });
        defer scope.deinit(io) catch |err| std.debug.panic("test process scope cleanup failed: {t}", .{err});

        var deadline = try std.Io.concurrent(io, expire, .{ io, &scope, &expired });
        defer deadline.cancel(io);
        break :blk try scope.child.wait(io);
    };

    if (expired.load(.acquire) or term != .exited or term.exited != 0) {
        process_scope.dumpFileTail(io, capture.file, "captured stderr");
    }

    if (expired.load(.acquire)) return 1;
    return switch (term) {
        .exited => |code| code,
        .signal => |signal| blk: {
            std.debug.print("test runner terminated by signal {t}\n", .{signal});
            break :blk std.math.cast(u8, 128 + @as(u32, @backingInt(signal))) orelse 1;
        },
        else => 1,
    };
}

fn resolveTempBase(allocator: std.mem.Allocator, environment: std.process.Environ) []const u8 {
    if (builtin.os.tag == .windows) {
        for ([_][]const u8{ "TEMP", "TMP" }) |key| {
            if (environment.getAlloc(allocator, key) catch null) |val| {
                if (val.len != 0) return val;
            }
        }
        return ".";
    }
    if (environment.getAlloc(allocator, "TMPDIR") catch null) |val| {
        if (val.len != 0) return val;
    }
    return "/tmp";
}

fn expire(io: std.Io, scope: *const ProcessScope, expired: *std.atomic.Value(bool)) void {
    std.Io.sleep(io, .fromSeconds(options.timeout_seconds), .awake) catch return;
    expired.store(true, .release);
    std.debug.print("\ntest suite exceeded {d}s deadline\n", .{options.timeout_seconds});
    scope.terminate() catch |err| std.debug.panic("test deadline cleanup failed: {t}", .{err});
}
