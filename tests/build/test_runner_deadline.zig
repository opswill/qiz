// Verifies the supervised test runner enforces deadlines and reclaims descendant processes.
const std = @import("std");
const builtin = @import("builtin");
const build_tools = @import("build_tools");
const host = build_tools.host_io;
const paths = @import("build_test_paths");

const a = std.testing.allocator;
const io = std.testing.io;

fn runIn(allocator: std.mem.Allocator, cwd_path: []const u8, env: *std.process.Environ.Map, argv: []const []const u8) !std.process.RunResult {
    return host.capture(allocator, io, .{
        .argv = argv,
        .cwd = .{ .path = cwd_path },
        .environ_map = env,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } },
        .stdout_limit = .limited(2 * 1024 * 1024),
        .stderr_limit = .limited(2 * 1024 * 1024),
    });
}

fn copyRepoFile(allocator: std.mem.Allocator, dest: std.Io.Dir, rel: []const u8) !void {
    const src_abs = try std.Io.Dir.path.join(allocator, &.{ paths.root, rel });
    if (std.Io.Dir.path.dirname(rel)) |parent| {
        try dest.createDirPath(io, parent);
    }
    _ = try std.Io.Dir.cwd().updateFile(io, src_abs, dest, rel, .{});
}

fn expectLockReleased(dir: std.Io.Dir) !void {
    const lock = try dir.createFile(io, "peer.lock", .{ .read = true, .truncate = false });
    defer lock.close(io);
    var acquired = false;
    for (0..200) |_| {
        if (try lock.tryLock(io, .exclusive)) {
            lock.unlock(io);
            acquired = true;
            break;
        }
        try std.Io.sleep(io, .fromMilliseconds(10), .awake);
    }
    try std.testing.expect(acquired);
    try std.testing.expectError(error.FileNotFound, dir.access(io, "peer-completed", .{}));
}

test "supervised test runner completes normally and kills stalled tests at deadline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);

    try copyRepoFile(allocator, tmp.dir, "tests/support/runner.zig");
    try copyRepoFile(allocator, tmp.dir, "tests/support/process_scope.zig");
    try tmp.dir.writeFile(io, .{
        .sub_path = "build.zig",
        .data =
        \\// Exercises qiz's supervised test runner deadline enforcement.
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const mod = b.createModule(.{
        \\        .root_source_file = b.path("sample.zig"),
        \\        .target = b.graph.host,
        \\        .optimize = .debug,
        \\        .link_libc = true,
        \\    });
        \\    const limits = b.addOptions();
        \\    limits.addOption([]const u8, "suite_name", "deadline-fixture");
        \\    limits.addOption(u32, "timeout_seconds", 3);
        \\    mod.addOptions("test_limits", limits);
        \\    mod.addAnonymousImport("process_scope", .{
        \\        .root_source_file = b.path("tests/support/process_scope.zig"),
        \\        .link_libc = true,
        \\    });
        \\    const tests = b.addTest(.{
        \\        .root_module = mod,
        \\        .test_runner = .{ .path = b.path("tests/support/runner.zig"), .mode = .simple },
        \\    });
        \\    const run = b.addRunArtifact(tests);
        \\    run.stdio = .inherit;
        \\    run.has_side_effects = true;
        \\    b.step("test", "Run fixture").dependOn(&run.step);
        \\}
        \\
        ,
    });

    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ root, ".zig-cache" }));

    try tmp.dir.writeFile(io, .{ .sub_path = "sample.zig", .data = "test \"normal pass\" {}\n" });
    const pass = try runIn(allocator, root, &env, &.{ paths.zig, "build", "test" });
    try std.testing.expect(host.succeeded(pass.term));
    try std.testing.expect(std.mem.find(u8, pass.stderr, "=== deadline-fixture: 1 passed") != null);

    try tmp.dir.writeFile(io, .{
        .sub_path = "sample.zig",
        .data =
        \\const std = @import("std");
        \\test "stalled test" {
        \\    try std.Io.sleep(std.testing.io, .fromSeconds(10), .awake);
        \\}
        \\
        ,
    });
    const stalled = try runIn(allocator, root, &env, &.{ paths.zig, "build", "test" });
    try std.testing.expect(!host.succeeded(stalled.term));
    try std.testing.expect(std.mem.find(u8, stalled.stderr, "test suite exceeded 3s deadline") != null);
    try std.testing.expect(std.mem.find(u8, stalled.stderr, "stalled test") != null);
}

test "supervised test runner reclaims live descendant processes on exit, error, and deadline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);

    try copyRepoFile(allocator, tmp.dir, "tests/support/runner.zig");
    try copyRepoFile(allocator, tmp.dir, "tests/support/process_scope.zig");
    try tmp.dir.writeFile(io, .{
        .sub_path = "peer.zig",
        .data =
        \\const std = @import("std");
        \\pub fn main(init: std.process.Init) !void {
        \\    const lock = try std.Io.Dir.cwd().createFile(init.io, "peer.lock", .{ .read = true, .truncate = false });
        \\    defer lock.close(init.io);
        \\    try lock.lock(init.io, .exclusive);
        \\    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = "peer-ready", .data = "ready" });
        \\    try std.Io.sleep(init.io, .fromSeconds(30), .awake);
        \\    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = "peer-completed", .data = "done" });
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "sample.zig",
        .data =
        \\const std = @import("std");
        \\const opts = @import("fixture_opts");
        \\test "spawn descendant peer" {
        \\    const mode = try std.testing.environ.getAlloc(std.testing.allocator, "QIZ_SCOPE_MODE");
        \\    defer std.testing.allocator.free(mode);
        \\    var child = try std.process.spawn(std.testing.io, .{
        \\        .argv = &.{opts.peer},
        \\        .stdin = .ignore,
        \\        .stdout = .ignore,
        \\        .stderr = .ignore,
        \\    });
        \\    _ = &child;
        \\    var ready = false;
        \\    for (0..300) |_| {
        \\        if (std.Io.Dir.cwd().access(std.testing.io, "peer-ready", .{})) |_| {
        \\            ready = true;
        \\            break;
        \\        } else |_| {}
        \\        try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
        \\    }
        \\    if (!ready) return error.PeerNotReady;
        \\    if (std.mem.eql(u8, mode, "error")) return error.FixtureFailure;
        \\    if (std.mem.eql(u8, mode, "deadline")) try std.Io.sleep(std.testing.io, .fromSeconds(15), .awake);
        \\}
        \\
        ,
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "build.zig",
        .data =
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const peer = b.addExecutable(.{
        \\        .name = "scope-peer",
        \\        .root_module = b.createModule(.{
        \\            .root_source_file = b.path("peer.zig"),
        \\            .target = b.graph.host,
        \\            .optimize = .debug,
        \\        }),
        \\    });
        \\    const mod = b.createModule(.{
        \\        .root_source_file = b.path("sample.zig"),
        \\        .target = b.graph.host,
        \\        .optimize = .debug,
        \\        .link_libc = true,
        \\    });
        \\    const fixture_opts = b.addOptions();
        \\    fixture_opts.addOptionPath("peer", peer.getEmittedBin());
        \\    mod.addOptions("fixture_opts", fixture_opts);
        \\    const limits = b.addOptions();
        \\    limits.addOption([]const u8, "suite_name", "scope-fixture");
        \\    limits.addOption(u32, "timeout_seconds", 4);
        \\    mod.addOptions("test_limits", limits);
        \\    mod.addAnonymousImport("process_scope", .{
        \\        .root_source_file = b.path("tests/support/process_scope.zig"),
        \\        .link_libc = true,
        \\    });
        \\    const tests = b.addTest(.{
        \\        .root_module = mod,
        \\        .test_runner = .{ .path = b.path("tests/support/runner.zig"), .mode = .simple },
        \\    });
        \\    b.getInstallStep().dependOn(&b.addInstallFile(tests.getEmittedBin(), b.fmt("scope{s}", .{b.graph.host.result.exeFileExt()})).step);
        \\}
        \\
        ,
    });

    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ root, ".zig-cache" }));
    const built = try runIn(allocator, root, &env, &.{ paths.zig, "build" });
    try std.testing.expect(host.succeeded(built.term));

    const scope_bin = try std.Io.Dir.path.join(allocator, &.{ root, "zig-out", comptime "scope" ++ builtin.target.exeFileExt() });
    for ([_][]const u8{ "normal", "error", "deadline" }) |mode| {
        try env.put("QIZ_SCOPE_MODE", mode);
        const res = try runIn(allocator, root, &env, &.{scope_bin});
        if (std.mem.eql(u8, mode, "normal")) {
            try std.testing.expect(host.succeeded(res.term));
        } else {
            try std.testing.expect(!host.succeeded(res.term));
            if (std.mem.eql(u8, mode, "error")) {
                try std.testing.expect(std.mem.find(u8, res.stderr, "error.FixtureFailure") != null);
            } else {
                try std.testing.expect(std.mem.find(u8, res.stderr, "test suite exceeded 4s deadline") != null);
            }
        }
        try tmp.dir.access(io, "peer-ready", .{});
        try expectLockReleased(tmp.dir);
        try tmp.dir.deleteFile(io, "peer-ready");
    }
}
