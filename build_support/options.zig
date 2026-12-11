// Parses qiz build, dependency, sysroot, formatting, and test options.
const std = @import("std");
const targets = @import("targets.zig");

pub const Options = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    version: []const u8,
    strip: bool,
    deps_path: ?[]const u8,
    deps_lock: []const u8,
    sysroot: ?[]const u8,
    fmt_check: bool,
    test_filters: []const []const u8,
    test_timeout: u32,

    pub fn depsPathFor(self: Options, b: *std.Build, target: std.Target) []const u8 {
        if (self.deps_path) |explicit| {
            if (targets.sameTarget(target, self.target.result)) return explicit;
        }
        return b.pathJoin(&.{ "deps/install", targets.targetTriple(b, target) });
    }
};

pub fn parse(b: *std.Build, default_version: []const u8) Options {
    const target = b.standardTargetOptions(.{ .default_target = targets.defaultQuery(b) });
    const optimize = b.standardOptimizeOption(.{});
    const version = b.option([]const u8, "version", "Version reported by qiz --version (default: build.zig.zon)") orelse default_version;
    const strip = b.option(bool, "strip", "Strip binary symbols (default: false for debug, true otherwise)") orelse (optimize != .debug);
    const deps_path = b.option([]const u8, "deps-path", "Override C dependency install directory for the selected target (default: deps/install/<triple>)");
    const deps_lock = b.option([]const u8, "deps-lock", "Override the C dependency lock file (default: deps.lock)") orelse "deps.lock";
    if (deps_lock.len == 0) std.process.fatal("deps-lock must not be empty", .{});

    const sysroot_opt = b.option([]const u8, "sysroot", "External SDK/sysroot path for cross-compilation (overrides ZIG_SYSROOT)");
    const raw_sysroot: ?[]const u8 = if (sysroot_opt) |v|
        (if (v.len != 0) v else null)
    else if (b.graph.environ_map.get("ZIG_SYSROOT")) |v|
        (if (v.len != 0) v else null)
    else
        null;
    const sysroot: ?[]const u8 = if (raw_sysroot) |raw| blk: {
        const path = rootPath(b, raw);
        b.dependOnDirectoryMetadata(b.graph.cwdRelativePath(path));
        if (!dirExists(b.graph.io, path)) std.process.fatal("Invalid sysroot directory: {s}", .{path});
        break :blk path;
    } else null;

    const fmt_check = b.option(bool, "fmt-check", "Check formatting without modifying files (default: false)") orelse false;
    const test_filters = b.option([]const []const u8, "test-filter", "Run only tests whose full name contains this substring (repeatable)") orelse &.{};
    const test_timeout = b.option(u32, "test-timeout", "Maximum seconds per test suite process (default: 300)") orelse 300;
    if (test_timeout == 0) std.process.fatal("test-timeout must be positive", .{});

    return .{
        .target = target,
        .optimize = optimize,
        .version = version,
        .strip = strip,
        .deps_path = deps_path,
        .deps_lock = deps_lock,
        .sysroot = sysroot,
        .fmt_check = fmt_check,
        .test_filters = test_filters,
        .test_timeout = test_timeout,
    };
}

pub fn rootPath(b: *std.Build, path: []const u8) []const u8 {
    if (std.Io.Dir.path.isAbsolute(path)) return path;
    return b.root.joinString(b.allocator, path) catch @panic("OOM");
}

fn dirExists(io: std.Io, path: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return false;
    dir.close(io);
    return true;
}
