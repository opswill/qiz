// Host build-tool contract tests for targets, dependency fetch/fingerprint, and Zig CMake wrappers.
const std = @import("std");
const builtin = @import("builtin");
const build_tools = @import("build_tools");
const deps = build_tools.deps;
const deps_tool = build_tools.deps_tool;
const host = build_tools.host_io;
const targets = build_tools.targets;
const paths = @import("build_test_paths");

const a = std.testing.allocator;
const io = std.testing.io;

test "target host-execution predicates accept compatible ABIs and reject foreign targets" {
    const linux_x86_gnu = try std.zig.system.resolveTargetQuery(io, .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu });
    const linux_x86_musl = try std.zig.system.resolveTargetQuery(io, .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl });
    const linux_arm_gnu = try std.zig.system.resolveTargetQuery(io, .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu });
    const win_x86_gnu = try std.zig.system.resolveTargetQuery(io, .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu });
    const mac_arm = try std.zig.system.resolveTargetQuery(io, .{ .cpu_arch = .aarch64, .os_tag = .macos });

    try std.testing.expect(targets.canExecuteOnHost(linux_x86_gnu, linux_x86_gnu));
    try std.testing.expect(targets.canExecuteOnHost(linux_x86_musl, linux_x86_gnu));
    try std.testing.expect(!targets.canExecuteOnHost(linux_arm_gnu, linux_x86_gnu));
    try std.testing.expect(!targets.canExecuteOnHost(win_x86_gnu, linux_x86_gnu));
    try std.testing.expect(!targets.canExecuteOnHost(mac_arm, linux_x86_gnu));
}

test "stable dependency tags exclude prereleases and selectRemoteTag resolves peeled tags" {
    for ([_][]const u8{ "v1.0", "v2.13.4", "v1_2_3", "0.20261105.0" }) |tag| try std.testing.expect(deps_tool.stableTag(tag));
    for ([_][]const u8{ "v2.0-rc1", "v2.0.RC2", "v2.0_alpha", "v2.0-beta", "pre1" }) |tag| try std.testing.expect(!deps_tool.stableTag(tag));

    const sample_refs =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/tags/v2.0-rc1\n" ++
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\trefs/tags/v1.9.0\n" ++
        "cccccccccccccccccccccccccccccccccccccccc\trefs/tags/v1.9.0^{}\n" ++
        "dddddddddddddddddddddddddddddddddddddddd\trefs/tags/v1.8.0\n";
    const selected = try deps_tool.selectRemoteTag(sample_refs, "v*");
    try std.testing.expectEqualStrings("refs/tags/v1.9.0", selected.ref);
    try std.testing.expectEqualStrings("cccccccccccccccccccccccccccccccccccccccc", selected.commit);
    try std.testing.expectError(error.MissingStableTag, deps_tool.selectRemoteTag(sample_refs, "0.*"));
}

test "dependency fingerprint outputs a deterministic 64-hex SHA-256 digest ignoring version labels" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    var env = try std.testing.environ.createMap(allocator);
    _ = env.swapRemove("ZIG_SYSROOT");
    const driver = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.deps_tool, allocator);
    const first = std.mem.trim(u8, try host.output(allocator, io, .{
        .argv = &.{ driver, "fingerprint", "deps.lock", "x86_64-linux-musl", "" },
        .cwd = .{ .path = paths.root },
        .environ_map = &env,
    }), " \r\n\t");
    const lock_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    const lock_file = try std.Io.Dir.path.join(allocator, &.{ lock_path, "custom.lock" });
    const contents = try std.Io.Dir.cwd().readFileAlloc(io, try std.Io.Dir.path.join(allocator, &.{ paths.root, "deps.lock" }), allocator, .limited(4096));
    const first_hex = std.mem.indexOfScalar(u8, contents, ' ').? + 1;
    const first_label = first_hex + 40;
    const first_line_end = std.mem.indexOfScalar(u8, contents, '\n').?;
    const relabeled = try std.mem.concat(allocator, u8, &.{ contents[0..first_label], " fixture-tag", contents[first_line_end..] });
    try tmp.dir.writeFile(io, .{ .sub_path = "custom.lock", .data = relabeled });
    try env.put("QIZ_BORINGSSL_REF", "HEAD");
    const args = &.{ driver, "fingerprint", lock_file, "x86_64-linux-musl", "" };
    const second = std.mem.trim(u8, try host.output(allocator, io, .{
        .argv = args,
        .cwd = .{ .path = paths.root },
        .environ_map = &env,
    }), " \r\n\t");
    try std.testing.expectEqual(@as(usize, 64), first.len);
    for (first) |c| try std.testing.expect(std.ascii.isHex(c));
    try std.testing.expectEqualStrings(first, second);

    const changed = try allocator.dupe(u8, contents);
    changed[first_hex] = if (changed[first_hex] == '0') '1' else '0';
    try tmp.dir.writeFile(io, .{ .sub_path = "custom.lock", .data = changed });
    const different = try host.output(allocator, io, .{ .argv = args, .cwd = .{ .path = paths.root }, .environ_map = &env });
    try std.testing.expect(!std.mem.eql(u8, first, std.mem.trim(u8, different, " \r\n\t")));

    for ([_][]const u8{
        try std.mem.concat(allocator, u8, &.{ "boringssl HEAD", contents[first_line_end..] }),
        try std.mem.concat(allocator, u8, &.{ relabeled[0 .. first_label + " fixture-tag".len], " extra", contents[first_line_end..] }),
    }) |malformed| {
        try tmp.dir.writeFile(io, .{ .sub_path = "custom.lock", .data = malformed });
        const invalid = try host.capture(allocator, io, .{ .argv = args, .cwd = .{ .path = paths.root }, .environ_map = &env });
        try std.testing.expect(!host.succeeded(invalid.term));
        try std.testing.expect(std.mem.find(u8, invalid.stderr, "Invalid dependency lock") != null);
    }
}

test "CMake paths normalize drive, extended and UNC Windows paths" {
    for ([_][2][]const u8{
        .{ "C:\\deps with spaces\\install", "C:/deps with spaces/install" },
        .{ "\\\\?\\C:\\deps\\install", "C:/deps/install" },
        .{ "\\\\?\\UNC\\server\\share\\deps", "//server/share/deps" },
        .{ "/tmp/deps with spaces", "/tmp/deps with spaces" },
    }) |pair| {
        const path = try host.cmakePath(a, pair[0]);
        defer a.free(path);
        try std.testing.expectEqualStrings(pair[1], path);
    }
}

test "dependency verification requires complete artifacts and a matching build fingerprint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    const driver = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.deps_tool, allocator);

    const cwd: std.process.Child.Cwd = .{ .path = paths.root };
    const args = &.{ driver, "verify", "deps.lock", "x86_64-linux-gnu", "", root };
    const missing = try host.capture(allocator, io, .{ .argv = args, .cwd = cwd });
    try std.testing.expect(!host.succeeded(missing.term));
    try std.testing.expect(std.mem.find(u8, missing.stderr, "zig build deps -Dtarget=x86_64-linux-gnu") != null);

    try tmp.dir.createDirPath(io, "lib");
    for (deps.libraries) |file| {
        const path = try allocator.print("lib/{s}", .{file});
        try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "stub\n" });
    }
    for (deps.headers) |file| {
        const path = try allocator.print("include/{s}", .{file});
        if (std.Io.Dir.path.dirname(path)) |dir| try tmp.dir.createDirPath(io, dir);
        try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "// stub\n" });
    }

    const no_stamp = try host.capture(allocator, io, .{ .argv = args, .cwd = cwd });
    try std.testing.expect(!host.succeeded(no_stamp.term));
    try std.testing.expect(std.mem.find(u8, no_stamp.stderr, "dependency fingerprint") != null);

    const digest = std.mem.trim(u8, try host.output(allocator, io, .{
        .argv = &.{ driver, "fingerprint", "deps.lock", "x86_64-linux-gnu", "" },
        .cwd = cwd,
    }), " \r\n\t");
    try tmp.dir.writeFile(io, .{ .sub_path = ".qiz-deps-meta", .data = try allocator.print(
        "triple=x86_64-linux-gnu\nzig={s}\nfingerprint={s}\n",
        .{ builtin.zig_version_string, digest },
    ) });
    const ok = try host.capture(allocator, io, .{ .argv = args, .cwd = cwd });
    try std.testing.expect(host.succeeded(ok.term));

    var env = try std.testing.environ.createMap(allocator);
    try env.put("CFLAGS", if (std.mem.eql(u8, env.get("CFLAGS") orelse "", "-O0")) "-O1" else "-O0");
    const stale = try host.capture(allocator, io, .{ .argv = args, .cwd = cwd, .environ_map = &env });
    try std.testing.expect(!host.succeeded(stale.term));
    try std.testing.expect(std.mem.find(u8, stale.stderr, "stale dependency fingerprint") != null);

    const required_header = "ngtcp2/ngtcp2_crypto_boringssl.h";
    try tmp.dir.deleteFile(io, "include/" ++ required_header);
    const incomplete = try host.capture(allocator, io, .{ .argv = args, .cwd = cwd });
    try std.testing.expect(!host.succeeded(incomplete.term));
    try std.testing.expect(std.mem.find(u8, incomplete.stderr, required_header) != null);
}

test "dependency resolve updates the lock atomically and fetch ignores moving refs and preserves dirty trees" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    const driver = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.deps_tool, allocator);
    const repo = try std.Io.Dir.path.join(allocator, &.{ root, "mirror with spaces" });
    var env = try std.testing.environ.createMap(allocator);
    try env.put("GIT_CONFIG_NOSYSTEM", "1");
    try env.put("GIT_CONFIG_GLOBAL", if (builtin.os.tag == .windows) "NUL" else "/dev/null");
    const cwd: std.process.Child.Cwd = .{ .path = root };

    _ = try host.output(allocator, io, .{ .argv = &.{ "git", "init", "--quiet", repo }, .environ_map = &env });
    try tmp.dir.writeFile(io, .{ .sub_path = "mirror with spaces/source.txt", .data = "stable\n" });
    _ = try host.output(allocator, io, .{ .argv = &.{ "git", "-C", repo, "add", "source.txt" }, .environ_map = &env });
    _ = try host.output(allocator, io, .{
        .argv = &.{ "git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "test fixture" },
        .environ_map = &env,
    });
    _ = try host.output(allocator, io, .{
        .argv = &.{ "git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "tag", "--annotate", "v1.0", "-m", "stable" },
        .environ_map = &env,
    });
    try tmp.dir.writeFile(io, .{ .sub_path = "mirror with spaces/source.txt", .data = "prerelease\n" });
    _ = try host.output(allocator, io, .{
        .argv = &.{ "git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-am", "prerelease fixture" },
        .environ_map = &env,
    });
    _ = try host.output(allocator, io, .{ .argv = &.{ "git", "-C", repo, "tag", "v2.0-rc1" }, .environ_map = &env });

    for ([_][]const u8{ "BORINGSSL", "NGHTTP2", "NGHTTP3", "NGTCP2" }) |name| {
        _ = env.swapRemove(try allocator.print("QIZ_{s}_REF", .{name}));
        _ = env.swapRemove(try allocator.print("QIZ_{s}_TAG_PATTERN", .{name}));
        try env.put(try allocator.print("QIZ_{s}_URL", .{name}), repo);
    }
    for ([_][]const u8{ "NGHTTP2", "NGHTTP3", "NGTCP2" }) |name|
        try env.put(try allocator.print("QIZ_{s}_TAG_PATTERN", .{name}), "v*");
    try env.put("QIZ_BORINGSSL_REF", "v1.0");

    const lock = "deps.lock";
    const resolve_args = &.{ driver, "resolve", lock };
    const fetch_args = &.{ driver, "fetch", lock };
    _ = try host.output(allocator, io, .{ .argv = resolve_args, .cwd = cwd, .environ_map = &env });
    const locked = try tmp.dir.readFileAlloc(io, lock, allocator, .limited(4096));
    const stable = try fixtureGit(allocator, &env, repo, &.{ "rev-parse", "HEAD^" });
    try std.testing.expectEqualStrings(try allocator.print(
        "boringssl {0s} v1.0\nnghttp2 {0s} v1.0\nnghttp3 {0s} v1.0\nngtcp2 {0s} v1.0\n",
        .{stable},
    ), locked);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "deps/src", .{}));
    try env.put("QIZ_NGTCP2_REF", "missing-ref");
    const unresolved = try host.capture(allocator, io, .{ .argv = resolve_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expect(!host.succeeded(unresolved.term));
    try std.testing.expectEqualStrings(locked, try tmp.dir.readFileAlloc(io, lock, allocator, .limited(4096)));

    _ = try host.output(allocator, io, .{ .argv = &.{ "git", "-C", repo, "tag", "--force", "v1.0" }, .environ_map = &env });
    try env.put("QIZ_BORINGSSL_REF", "HEAD");
    for (0..2) |_| _ = try host.output(allocator, io, .{ .argv = fetch_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expectEqualStrings(locked, try tmp.dir.readFileAlloc(io, lock, allocator, .limited(4096)));
    for ([_][]const u8{ "boringssl", "nghttp2", "nghttp3", "ngtcp2" }) |name| {
        const path = try allocator.print("deps/src/{s}/source.txt", .{name});
        const content = try tmp.dir.readFileAlloc(io, path, allocator, .limited(1024));
        try std.testing.expectEqualStrings("stable\n", content);
        const tags = std.mem.trim(u8, try host.output(allocator, io, .{
            .argv = &.{ "git", "-C", try allocator.print("deps/src/{s}", .{name}), "tag", "--list" },
            .cwd = cwd,
            .environ_map = &env,
        }), " \r\n\t");
        try std.testing.expectEqual(@as(usize, 0), tags.len);
        const branches = std.mem.trim(u8, try host.output(allocator, io, .{
            .argv = &.{ "git", "-C", try allocator.print("deps/src/{s}", .{name}), "branch", "-r" },
            .cwd = cwd,
            .environ_map = &env,
        }), " \r\n\t");
        try std.testing.expectEqual(@as(usize, 0), branches.len);
    }

    try env.put("GIT_ALLOW_PROTOCOL", "file");
    for ([_][]const u8{ "QIZ_BORINGSSL_REF", "QIZ_NGHTTP2_REF", "QIZ_NGTCP2_REF" }) |key| try env.put(key, stable);
    _ = try fixtureGit(allocator, &env, repo, &.{ "submodule", "add", "--quiet", "--", repo, "lib/sfparse" });
    _ = try fixtureGit(allocator, &env, repo, &.{ "submodule", "add", "--quiet", "--", repo, "tests/munit" });
    _ = try fixtureGit(allocator, &env, repo, &.{ "commit", "--quiet", "-m", "add submodules" });
    const old = try fixtureGit(allocator, &env, repo, &.{ "rev-parse", "HEAD" });
    try env.put("QIZ_NGHTTP3_REF", old);
    _ = try host.output(allocator, io, .{ .argv = resolve_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expectEqualStrings(try allocator.print(
        "boringssl {0s}\nnghttp2 {0s}\nnghttp3 {1s}\nngtcp2 {0s}\n",
        .{ stable, old },
    ), try tmp.dir.readFileAlloc(io, lock, allocator, .limited(4096)));
    _ = try host.output(allocator, io, .{ .argv = fetch_args, .cwd = cwd, .environ_map = &env });
    // Non-required submodules (tests/munit) must remain uninitialized.
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "deps/src/nghttp3/tests/munit/source.txt", .{}));

    const mirror_child = try std.Io.Dir.path.join(allocator, &.{ repo, "lib/sfparse" });
    _ = try fixtureGit(allocator, &env, mirror_child, &.{ "checkout", "--quiet", "--detach", stable });
    _ = try fixtureGit(allocator, &env, repo, &.{ "commit", "--quiet", "-am", "update submodule" });
    const updated = try fixtureGit(allocator, &env, repo, &.{ "rev-parse", "HEAD" });
    try env.put("QIZ_NGHTTP3_REF", updated);
    _ = try host.output(allocator, io, .{ .argv = resolve_args, .cwd = cwd, .environ_map = &env });

    const checkout = try std.Io.Dir.path.join(allocator, &.{ root, "deps/src/nghttp3" });
    const child = try std.Io.Dir.path.join(allocator, &.{ checkout, "lib/sfparse" });
    _ = try fixtureGit(allocator, &env, checkout, &.{ "fetch", "--quiet", "origin", updated });
    _ = try fixtureGit(allocator, &env, checkout, &.{ "checkout", "--quiet", "--detach", updated });
    try std.testing.expect(!std.mem.eql(u8, stable, try fixtureGit(allocator, &env, child, &.{ "rev-parse", "HEAD" })));

    const child_file = "deps/src/nghttp3/lib/sfparse/source.txt";
    try tmp.dir.writeFile(io, .{ .sub_path = child_file, .data = "local submodule edit\n" });
    const dirty_child = try host.capture(allocator, io, .{ .argv = fetch_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expect(!host.succeeded(dirty_child.term));
    try std.testing.expectEqualStrings("local submodule edit\n", try tmp.dir.readFileAlloc(io, child_file, allocator, .limited(1024)));
    _ = try fixtureGit(allocator, &env, child, &.{ "restore", "--", "source.txt" });
    _ = try host.output(allocator, io, .{ .argv = fetch_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expectEqualStrings(stable, try fixtureGit(allocator, &env, child, &.{ "rev-parse", "HEAD" }));

    try tmp.dir.writeFile(io, .{ .sub_path = "deps/src/boringssl/source.txt", .data = "local edits\n" });
    const result = try host.capture(allocator, io, .{ .argv = fetch_args, .cwd = cwd, .environ_map = &env });
    try std.testing.expect(!host.succeeded(result.term));
    try std.testing.expect(std.mem.find(u8, result.stderr, "local changes") != null);
    const content = try tmp.dir.readFileAlloc(io, "deps/src/boringssl/source.txt", allocator, .limited(1024));
    try std.testing.expectEqualStrings("local edits\n", content);
}

fn fixtureGit(allocator: std.mem.Allocator, env: *const std.process.Environ.Map, dir: []const u8, args: []const []const u8) ![]const u8 {
    const argv = try std.mem.concat(allocator, []const u8, &.{
        &.{ "git", "-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false" },
        args,
    });
    return std.mem.trim(u8, try host.output(allocator, io, .{ .argv = argv, .environ_map = env }), "\r\n");
}

test "dependency headers preserve timestamps and update changed files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    const source = try std.Io.Dir.path.join(allocator, &.{ root, "source" });
    const destination = try std.Io.Dir.path.join(allocator, &.{ root, "install" });
    try tmp.dir.createDirPath(io, "source/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "source/nested/header.h", .data = "initial\n" });
    try deps_tool.copyTree(io, allocator, source, destination);
    const first = try tmp.dir.statFile(io, "install/nested/header.h", .{});
    const original = try tmp.dir.statFile(io, "source/nested/header.h", .{});
    try std.testing.expectEqual(original.mtime, first.mtime);
    try deps_tool.copyTree(io, allocator, source, destination);
    const second = try tmp.dir.statFile(io, "install/nested/header.h", .{});
    try std.testing.expectEqual(first.mtime, second.mtime);
    try tmp.dir.writeFile(io, .{ .sub_path = "source/nested/header.h", .data = "updated header\n" });
    try deps_tool.copyTree(io, allocator, source, destination);
    const updated = try tmp.dir.readFileAlloc(io, "install/nested/header.h", allocator, .limited(1024));
    try std.testing.expectEqualStrings("updated header\n", updated);
}

test "single Zig tool launcher builds C and C++ libraries and Windows resources" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const allocator = arena.allocator();
    try tmp.dir.createDirPath(io, "source with spaces");
    try tmp.dir.writeFile(io, .{ .sub_path = "source with spaces/hello.c", .data = "int hello(void) { return 42; }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "source with spaces/hello.cpp", .data = "int hello_cpp() { return 43; }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "source with spaces/hello.rc", .data = "1 RCDATA { 1, 2, 3 }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "source with spaces/CMakeLists.txt", .data =
        \\cmake_minimum_required(VERSION 3.16)
        \\project(wrapper_test LANGUAGES C CXX)
        \\add_library(hello STATIC hello.c hello.cpp)
        \\
    });

    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    const tool_dir = try std.Io.Dir.path.join(allocator, &.{ root, "zig tools" });
    const zig_tool_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.zig_tool, allocator);
    try deps_tool.prepareToolDir(io, allocator, zig_tool_abs, tool_dir);

    var env = try std.testing.environ.createMap(allocator);
    try env.put("ZIG", try std.Io.Dir.cwd().realPathFileAlloc(io, paths.zig, allocator));
    try env.put("ZIG_TOOL_DIR", try host.cmakePath(allocator, tool_dir));
    const suffix = comptime builtin.target.exeFileExt();
    try env.put("ZIG_TOOL_SUFFIX", suffix);

    const toolchain = try std.Io.Dir.cwd().realPathFileAlloc(io, paths.toolchain, allocator);
    const cwd: std.process.Child.Cwd = .{ .path = root };
    const secondary_triple = if (std.mem.eql(u8, paths.native_target_triple, "x86_64-windows-gnu"))
        "x86_64-linux-musl"
    else
        "x86_64-windows-gnu";
    const native_macos_sysroot: ?[]const u8 = if (builtin.os.tag == .macos and std.mem.endsWith(u8, paths.native_target_triple, "-macos")) blk: {
        if (env.get("ZIG_SYSROOT")) |v| {
            if (v.len != 0) break :blk try host.cmakePath(allocator, v);
        }
        const detected = try deps_tool.detectNativeMacOSSysroot(allocator, io, &env);
        break :blk if (detected.len != 0) try host.cmakePath(allocator, detected) else null;
    } else null;
    for ([_][]const u8{ paths.native_target_triple, secondary_triple }) |triple| {
        try env.put("ZIG_TARGET", triple);
        if (std.mem.endsWith(u8, triple, "-macos")) {
            if (native_macos_sysroot) |sdk| try env.put("ZIG_SYSROOT", sdk);
        } else {
            _ = env.swapRemove("ZIG_SYSROOT");
        }
        const build_dir = try allocator.print("build with spaces/{s}", .{triple});
        _ = try host.output(allocator, io, .{
            .argv = &.{
                "cmake",
                "-G",
                deps_tool.generator,
                "-S",
                "source with spaces",
                "-B",
                build_dir,
                try allocator.print("-DCMAKE_TOOLCHAIN_FILE={s}", .{try host.cmakePath(allocator, toolchain)}),
            },
            .cwd = cwd,
            .environ_map = &env,
        });
        _ = try host.output(allocator, io, .{ .argv = &.{ "cmake", "--build", build_dir, "--parallel", "2" }, .cwd = cwd, .environ_map = &env });
        try tmp.dir.access(io, try allocator.print("{s}/libhello.a", .{build_dir}), .{});
    }

    const zigrc = try std.Io.Dir.path.join(allocator, &.{ tool_dir, "zigrc" ++ suffix });
    const zigcc = try std.Io.Dir.path.join(allocator, &.{ tool_dir, "zigcc" ++ suffix });
    _ = try host.output(allocator, io, .{ .argv = &.{ zigrc, "/fo", "hello.res", "source with spaces/hello.rc" }, .cwd = cwd, .environ_map = &env });
    const resource = try tmp.dir.readFileAlloc(io, "hello.res", allocator, .limited(1024));
    try std.testing.expect(resource.len > 32);

    const failed = try host.capture(allocator, io, .{ .argv = &.{ zigcc, "-c", "missing.c" }, .cwd = cwd, .environ_map = &env });
    try std.testing.expect(!host.succeeded(failed.term));
    try std.testing.expect(failed.stderr.len > 0);
}
