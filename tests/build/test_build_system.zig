// End-to-end build graph, format check, doctor diagnostics, and safe cleanup regressions.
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

fn copyDirFromRepo(allocator: std.mem.Allocator, dest_root: std.Io.Dir, rel: []const u8) !void {
    const src_abs = try std.Io.Dir.path.join(allocator, &.{ paths.root, rel });
    var src_dir = try std.Io.Dir.cwd().openDir(io, src_abs, .{ .iterate = true });
    defer src_dir.close(io);
    try dest_root.createDirPath(io, rel);
    var walker = try src_dir.walk(allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        const dst_rel = try std.Io.Dir.path.join(allocator, &.{ rel, entry.path });
        switch (entry.kind) {
            .directory => try dest_root.createDirPath(io, dst_rel),
            .file => _ = try src_dir.updateFile(io, entry.path, dest_root, dst_rel, .{}),
            else => {},
        }
    }
}

fn copyFileFromRepo(allocator: std.mem.Allocator, dest_root: std.Io.Dir, rel: []const u8) !void {
    const src_abs = try std.Io.Dir.path.join(allocator, &.{ paths.root, rel });
    _ = try std.Io.Dir.cwd().updateFile(io, src_abs, dest_root, rel, .{});
}

test "build help is focused without install/uninstall or per-target step sprawl" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const cache_root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ cache_root, ".zig-cache" }));
    _ = env.swapRemove("ZIG_SYSROOT");

    const result = try runIn(allocator, paths.root, &env, &.{ paths.zig, "build", "--help" });
    try std.testing.expect(host.succeeded(result.term));

    const start = (std.mem.indexOf(u8, result.stdout, "Steps:\n") orelse return error.MissingSteps) + "Steps:\n".len;
    const end = std.mem.indexOfPos(u8, result.stdout, start, "\n\n") orelse return error.MissingStepsEnd;
    var lines = std.mem.tokenizeScalar(u8, result.stdout[start..end], '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        const entry = std.mem.trim(u8, line, " ");
        const sep = std.mem.indexOfScalar(u8, entry, ' ') orelse return error.MissingStepDescription;
        const name = entry[0..sep];
        try std.testing.expect(!std.mem.startsWith(u8, name, "install"));
        try std.testing.expect(!std.mem.startsWith(u8, name, "uninstall"));
        try std.testing.expect(!std.mem.eql(u8, name, "test-offline"));
        try std.testing.expect(!std.mem.eql(u8, name, "test-compile"));
        for ([_][]const u8{ "linux", "windows", "macos", "x86_64", "aarch64" }) |plat| {
            try std.testing.expect(std.mem.indexOf(u8, name, plat) == null);
        }
        count += 1;
    }
    try std.testing.expect(count >= 15);
    for ([_][]const u8{ "-Dtest-filter=", "-Dtest-timeout=", "-Dfmt-check=", "-Dversion=", "-Dstrip=", "-Ddeps-path=", "-Ddeps-lock=", "-Dsysroot=" }) |opt| {
        try std.testing.expect(std.mem.find(u8, result.stdout, opt) != null);
    }
    try std.testing.expect(std.mem.find(u8, result.stdout, "-Dlto=") == null);
    try std.testing.expect(std.mem.find(u8, result.stdout, "-Ddeps-root=") == null);
}

test "build graph accepts repeatable test filters and rejects foreign test runs clearly" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const cache_root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ cache_root, ".zig-cache" }));
    _ = env.swapRemove("ZIG_SYSROOT");

    const filtered = try runIn(allocator, paths.root, &env, &.{
        paths.zig, "build", "--help", "-Dtest-filter=cli", "-Dtest-filter=bench",
    });
    try std.testing.expect(host.succeeded(filtered.term));

    const foreign_target = if (std.mem.find(u8, paths.host_triple, "windows") != null) "aarch64-linux-gnu" else "aarch64-windows-gnu";
    const foreign = try runIn(allocator, paths.root, &env, &.{
        paths.zig, "build", "test", try allocator.print("-Dtarget={s}", .{foreign_target}),
    });
    try std.testing.expect(!host.succeeded(foreign.term));
    try std.testing.expect(std.mem.find(u8, foreign.stderr, "Cannot run tests for target") != null);
    try std.testing.expect(std.mem.find(u8, foreign.stderr, foreign_target) != null);
}

test "format check detects unformatted files and configuration cache tracks test discovery" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);

    try copyFileFromRepo(allocator, tmp.dir, "build.zig");
    try copyFileFromRepo(allocator, tmp.dir, "build.zig.zon");
    try copyDirFromRepo(allocator, tmp.dir, "build_support");
    try copyDirFromRepo(allocator, tmp.dir, "src");
    try copyDirFromRepo(allocator, tmp.dir, "tests");

    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ root, ".zig-cache" }));
    _ = env.swapRemove("ZIG_SYSROOT");

    // Unformatted file must fail -Dfmt-check=true without modifying it, then pass after `format`.
    try tmp.dir.writeFile(io, .{ .sub_path = "tests/modules/cli/unformatted_fixture.zig", .data = "const x=1;\n" });
    const bad_fmt = try runIn(allocator, root, &env, &.{ paths.zig, "build", "format", "-Dfmt-check=true" });
    try std.testing.expect(!host.succeeded(bad_fmt.term));
    const untouched = try tmp.dir.readFileAlloc(io, "tests/modules/cli/unformatted_fixture.zig", allocator, .limited(64));
    try std.testing.expectEqualStrings("const x=1;\n", untouched);

    const fix_fmt = try runIn(allocator, root, &env, &.{ paths.zig, "build", "format" });
    try std.testing.expect(host.succeeded(fix_fmt.term));
    const ok_fmt = try runIn(allocator, root, &env, &.{ paths.zig, "build", "format", "-Dfmt-check=true" });
    try std.testing.expect(host.succeeded(ok_fmt.term));
    try tmp.dir.deleteFile(io, "tests/modules/cli/unformatted_fixture.zig");

    // Configuration cache must invalidate when a test file is added or removed.
    const cfg_args = &.{ paths.zig, "build", "--print-configuration-path", "--cache-poison=disallowed" };
    const before = try runIn(allocator, root, &env, cfg_args);
    try std.testing.expect(host.succeeded(before.term));

    try tmp.dir.writeFile(io, .{ .sub_path = "tests/modules/test_cache_probe.zig", .data = "test \"probe\" {}\n" });
    const added = try runIn(allocator, root, &env, cfg_args);
    try std.testing.expect(host.succeeded(added.term));
    try std.testing.expect(!std.mem.eql(u8, before.stdout, added.stdout));

    try tmp.dir.deleteFile(io, "tests/modules/test_cache_probe.zig");
    const restored = try runIn(allocator, root, &env, cfg_args);
    try std.testing.expect(host.succeeded(restored.term));
    try std.testing.expectEqualStrings(before.stdout, restored.stdout);
}

test "doctor reports diagnostics and ignores invalid PATH entries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);

    try tmp.dir.writeFile(io, .{ .sub_path = "not-a-dir", .data = "file entry in PATH\n" });
    try tmp.dir.createDirPath(io, "tools/zig");
    const exe_name = comptime "tools/git" ++ builtin.target.exeFileExt();
    try tmp.dir.writeFile(io, .{ .sub_path = exe_name, .data = "stub" });
    if (std.Io.File.Permissions.has_executable_bit) {
        var f = try tmp.dir.openFile(io, exe_name, .{ .mode = .read_write });
        defer f.close(io);
        try f.setPermissions(io, .fromMode(0o755));
    }

    var env = try std.testing.environ.createMap(allocator);
    try env.put("PATH", try allocator.print("{s}{c}{s}", .{
        try std.Io.Dir.path.join(allocator, &.{ root, "not-a-dir" }),
        std.Io.Dir.path.delimiter,
        try std.Io.Dir.path.join(allocator, &.{ root, "tools" }),
    }));
    const doctor_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.doctor_tool, allocator);
    const result = try runIn(allocator, root, &env, &.{
        doctor_abs,
        "x86_64-linux-gnu",
        "baseline",
        "0.1.0",
        "debug",
        "static",
        "false",
        "deps/install/x86_64-linux-gnu",
        "",
    });
    try std.testing.expect(host.succeeded(result.term));
    try std.testing.expect(std.mem.find(u8, result.stdout, "tool zig: missing") != null);
    try std.testing.expect(std.mem.find(u8, result.stdout, "tool git: present (") != null);
    try std.testing.expect(std.mem.find(u8, result.stdout, "deps artifacts: incomplete") != null);
}

test "clean steps delete expected directories and reject unsafe ancestor paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);

    try copyDirFromRepo(allocator, tmp.dir, "build_support");
    try tmp.dir.writeFile(io, .{ .sub_path = "build.zig", .data =
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    @import("build_support/clean.zig").register(b);
        \\}
        \\
    });

    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG_LOCAL_CACHE_DIR", try std.Io.Dir.path.join(allocator, &.{ root, ".zig-cache" }));
    _ = env.swapRemove("ZIG_SYSROOT");

    try tmp.dir.writeFile(io, .{ .sub_path = "keep-source.txt", .data = "source" });
    try tmp.dir.createDirPath(io, "zig-out/bin");
    try tmp.dir.writeFile(io, .{ .sub_path = "zig-out/bin/qiz", .data = "bin" });
    try tmp.dir.createDirPath(io, "deps/install/x");
    try tmp.dir.writeFile(io, .{ .sub_path = "deps.lock", .data = "lock" });
    try tmp.dir.writeFile(io, .{ .sub_path = "deps/install/x/lib.a", .data = "lib" });
    try tmp.dir.createDirPath(io, "deps/src/boringssl");
    try tmp.dir.writeFile(io, .{ .sub_path = "deps/src/boringssl/file", .data = "src" });
    try tmp.dir.createDirPath(io, "releases");
    try tmp.dir.writeFile(io, .{ .sub_path = "releases/out.tar.gz", .data = "pkg" });

    // `clean` deletes zig-out and .zig-cache, keeps deps and releases.
    const clean_res = try runIn(allocator, root, &env, &.{ paths.zig, "build", "clean" });
    try std.testing.expect(host.succeeded(clean_res.term));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "zig-out", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, ".zig-cache", .{}));
    try tmp.dir.access(io, "deps/install/x/lib.a", .{});
    try tmp.dir.access(io, "releases/out.tar.gz", .{});

    // `clean-deps` deletes deps/build and deps/install, keeps deps/src.
    const clean_deps_res = try runIn(allocator, root, &env, &.{ paths.zig, "build", "clean-deps" });
    try std.testing.expect(host.succeeded(clean_deps_res.term));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "deps/install", .{}));
    try tmp.dir.access(io, "deps/src/boringssl/file", .{});

    // `clean-all` deletes generated dependency sources but keeps the dependency lock.
    const clean_all_res = try runIn(allocator, root, &env, &.{ paths.zig, "build", "clean-all" });
    try std.testing.expect(host.succeeded(clean_all_res.term));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "deps/src", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "releases", .{}));
    try tmp.dir.access(io, "keep-source.txt", .{});
    try tmp.dir.access(io, "deps.lock", .{});

    // Direct clean_tool invocation must reject checkout root, parent traversal, drive-relative, and absolute paths before deleting anything.
    try tmp.dir.createDirPath(io, "zig-out");
    for ([_][]const u8{ ".", "..", "/tmp", "C:zig-out", root }) |bad_path| {
        const unsafe = try runIn(allocator, root, &env, &.{
            paths.zig, "run", "build_support/clean_tool.zig", "--", "zig-out", bad_path,
        });
        try std.testing.expect(!host.succeeded(unsafe.term));
        try std.testing.expect(std.mem.find(u8, unsafe.stderr, "UnsafeCleanupPath") != null);
        try tmp.dir.access(io, "zig-out", .{});
    }
}
