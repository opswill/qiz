// Host driver for locking, fetching, building, fingerprinting, and verifying C dependencies.
const std = @import("std");
const builtin = @import("builtin");
const deps = @import("deps.zig");
pub const host = @import("host_io.zig");

pub const generator = "Ninja";

pub const tool_names = [_][]const u8{
    "zigcc",
    "zigcxx",
    "zigar",
    "zigranlib",
    "zigrc",
};

const Source = struct {
    name: []const u8,
    url: []const u8,
    env: []const u8,
    default_tag_pattern: []const u8,
    fallback_head: bool,
    // Explicit submodules required for ENABLE_LIB_ONLY=ON builds; avoids fetching
    // unrelated test/app submodules (e.g., nghttp2's mruby/prism) and their symlinks.
    submodules: []const []const u8,
};

const sources = [_]Source{
    .{
        .name = "boringssl",
        .url = "https://boringssl.googlesource.com/boringssl",
        .env = "BORINGSSL",
        .default_tag_pattern = "0.*",
        .fallback_head = true,
        .submodules = &.{},
    },
    .{
        .name = "nghttp2",
        .url = "https://github.com/nghttp2/nghttp2.git",
        .env = "NGHTTP2",
        .default_tag_pattern = "v*",
        .fallback_head = false,
        .submodules = &.{},
    },
    .{
        .name = "nghttp3",
        .url = "https://github.com/ngtcp2/nghttp3.git",
        .env = "NGHTTP3",
        .default_tag_pattern = "v*",
        .fallback_head = false,
        .submodules = &.{"lib/sfparse"},
    },
    .{
        .name = "ngtcp2",
        .url = "https://github.com/ngtcp2/ngtcp2.git",
        .env = "NGTCP2",
        .default_tag_pattern = "v*",
        .fallback_head = false,
        .submodules = &.{},
    },
};

pub const RemoteSelection = struct {
    ref: []const u8,
    commit: []const u8,
};

const Lock = [sources.len][40]u8;
const meta_name = ".qiz-deps-meta";

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 3 and std.mem.eql(u8, args[1], "resolve")) return resolve(init, args[2]);
    if (args.len == 3 and std.mem.eql(u8, args[1], "fetch")) return fetch(init, args[2]);
    if (args.len == 6 and std.mem.eql(u8, args[1], "verify")) return verify(init, args[2], args[3], args[4], args[5]);
    if (args.len == 5 and std.mem.eql(u8, args[1], "fingerprint")) return printFingerprint(init, args[2], args[3], args[4]);
    if (args.len == 9 and std.mem.eql(u8, args[1], "build")) return build(init, args);
    std.debug.print(
        "usage: qiz-deps resolve|fetch <lock> | fingerprint <lock> <triple> <sysroot> | verify <lock> <triple> <sysroot> <install-dir> | build <lock> <triple> <sysroot> <install-dir> <toolchain.cmake> <zig-tool> <zig>\n",
        .{},
    );
    return error.InvalidArguments;
}

fn nonEmptyEnv(env: *const std.process.Environ.Map, key: []const u8) ?[]const u8 {
    const value = env.get(key) orelse return null;
    return if (value.len == 0) null else value;
}

pub fn detectNativeMacOSSysroot(allocator: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) ![]const u8 {
    if (nonEmptyEnv(env, "SDKROOT")) |sdkroot| return sdkroot;
    const sdk = try host.output(allocator, io, .{
        .argv = &.{ "xcrun", "--sdk", "macosx", "--show-sdk-path" },
        .environ_map = env,
    });
    return std.mem.trim(u8, sdk, " \r\n\t");
}

fn exists(io: std.Io, path: []const u8) !bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

fn verify(init: std.process.Init, lock_path: []const u8, triple: []const u8, sysroot_arg: []const u8, install_dir: []const u8) !void {
    const allocator = init.arena.allocator();
    const io = init.io;
    if (try firstMissingArtifact(io, allocator, install_dir)) |missing| {
        std.debug.print("Missing dependency artifact {s}\n", .{missing});
    } else {
        const digest = try lockedFingerprint(init, lock_path, triple, sysroot_arg);
        const meta_path = try std.Io.Dir.path.join(allocator, &.{ install_dir, meta_name });
        const meta = std.Io.Dir.cwd().readFileAlloc(io, meta_path, allocator, .limited(4096)) catch |err| switch (err) {
            error.FileNotFound, error.StreamTooLong => "",
            else => return err,
        };
        const expected = try depsMeta(allocator, triple, digest);
        if (std.mem.eql(u8, meta, expected)) return;
        std.debug.print("Missing, invalid, or stale dependency fingerprint in {s}\n", .{meta_path});
    }
    std.debug.print("run: zig build deps -Dtarget={s} (with the same dependency options)\n", .{triple});
    return error.InvalidDependencyInstall;
}

fn printFingerprint(init: std.process.Init, lock_path: []const u8, triple: []const u8, sysroot_arg: []const u8) !void {
    const io = init.io;
    const digest = try lockedFingerprint(init, lock_path, triple, sysroot_arg);
    const hex = std.fmt.bytesToHex(digest, .lower);
    var out_buf: [128]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &out_buf);
    try stdout.interface.print("{s}\n", .{&hex});
    try stdout.interface.flush();
}

fn lockedFingerprint(init: std.process.Init, lock_path: []const u8, triple: []const u8, sysroot_arg: []const u8) ![32]u8 {
    const allocator = init.arena.allocator();
    const lock = try readLock(init, lock_path);
    const sysroot = try resolveSysroot(allocator, init.io, init.environ_map, triple, sysroot_arg);
    return computeFingerprint(allocator, init.io, init.environ_map, &lock, triple, sysroot);
}

fn computeFingerprint(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    lock: *const Lock,
    triple: []const u8,
    sysroot: []const u8,
) ![32]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();

    try out.writer.print("triple={s}\nzig={s}\nsysroot={d}:{s}\n", .{ triple, builtin.zig_version_string, sysroot.len, sysroot });
    for (sources, lock) |source, commit| try out.writer.print("{s}={s}\n", .{ source.name, &commit });
    for ([_][]const u8{
        "MACOSX_DEPLOYMENT_TARGET",
        "CFLAGS",
        "CXXFLAGS",
        "ASMFLAGS",
        "ASM_NASMFLAGS",
        "ASM_NASM",
        "LDFLAGS",
    }) |key| {
        const val = nonEmptyEnv(env, key) orelse "";
        try out.writer.print("{s}={d}:{s}\n", .{ key, val.len, val });
    }
    if (sysroot.len != 0) {
        const sdk_settings = try std.Io.Dir.path.join(allocator, &.{ sysroot, "SDKSettings.json" });
        const data = std.Io.Dir.cwd().readFileAlloc(io, sdk_settings, allocator, .limited(256 * 1024)) catch |err| switch (err) {
            error.FileNotFound => "",
            else => return err,
        };
        const hex = std.fmt.bytesToHex(host.sha256Bytes(data), .lower);
        try out.writer.print("sdk-settings={s}\n", .{&hex});
    }
    for ([_][]const u8{
        "build_support/deps.zig",
        "build_support/deps_tool.zig",
        "build_support/zig_tool.zig",
        "build_support/zig-toolchain.cmake",
    }) |recipe_path| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, recipe_path, allocator, .limited(512 * 1024));
        const hex = std.fmt.bytesToHex(host.sha256Bytes(data), .lower);
        try out.writer.print("recipe:{s}={s}\n", .{ recipe_path, &hex });
    }
    return host.sha256Bytes(out.written());
}

fn resolveSysroot(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    triple: []const u8,
    sysroot_arg: []const u8,
) ![]const u8 {
    const raw_sysroot = if (sysroot_arg.len != 0)
        sysroot_arg
    else if (nonEmptyEnv(env, "ZIG_SYSROOT")) |v|
        v
    else if (builtin.os.tag == .macos and std.mem.endsWith(u8, triple, "-macos"))
        try detectNativeMacOSSysroot(allocator, io, env)
    else
        "";
    if (raw_sysroot.len == 0) return "";
    return host.cmakePath(allocator, try std.Io.Dir.cwd().realPathFileAlloc(io, raw_sysroot, allocator));
}

pub fn firstMissingArtifact(io: std.Io, allocator: std.mem.Allocator, install_dir: []const u8) !?[]const u8 {
    for (deps.libraries) |file| {
        const path = try std.Io.Dir.path.join(allocator, &.{ install_dir, "lib", file });
        if (!try isRegularFile(io, path)) return path;
    }
    for (deps.headers) |file| {
        const path = try std.Io.Dir.path.join(allocator, &.{ install_dir, "include", file });
        if (!try isRegularFile(io, path)) return path;
    }
    return null;
}

fn isRegularFile(io: std.Io, path: []const u8) !bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    return stat.kind == .file and stat.size > 0;
}

fn readLock(init: std.process.Init, path: []const u8) !Lock {
    const data = std.Io.Dir.cwd().readFileAlloc(init.io, path, init.arena.allocator(), .limited(4096)) catch |err| {
        std.debug.print("Cannot read dependency lock {s}: {t}\n", .{ path, err });
        return err;
    };
    return parseLock(data) catch |err| {
        std.debug.print("Invalid dependency lock {s}: expected one '<name> <full Git commit> [version]' line for each C dependency\n", .{path});
        return err;
    };
}

fn parseLock(data: []const u8) !Lock {
    var lock: Lock = undefined;
    var seen: [sources.len]bool = undefined;
    @memset(&seen, false);
    var lines = std.mem.tokenizeAny(u8, data, "\r\n");
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const name = fields.next() orelse continue;
        const commit = fields.next() orelse return error.InvalidDependencyLock;
        if (!isFullCommitHex(commit)) return error.InvalidDependencyLock;
        _ = fields.next(); // The version label is for display, not locking.
        if (fields.next() != null) return error.InvalidDependencyLock;
        for (sources, 0..) |source, i| {
            if (!std.mem.eql(u8, name, source.name)) continue;
            if (seen[i]) return error.InvalidDependencyLock;
            seen[i] = true;
            _ = std.ascii.lowerString(&lock[i], commit);
            break;
        } else return error.InvalidDependencyLock;
    }
    for (seen) |found| {
        if (!found) return error.InvalidDependencyLock;
    }
    return lock;
}

fn sourceUrl(allocator: std.mem.Allocator, env: *const std.process.Environ.Map, source: Source) ![]const u8 {
    return nonEmptyEnv(env, try allocator.print("QIZ_{s}_URL", .{source.env})) orelse source.url;
}

fn resolve(init: std.process.Init, path: []const u8) !void {
    const allocator = init.arena.allocator();
    const io = init.io;
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    for (sources) |source| {
        const url = try sourceUrl(allocator, init.environ_map, source);
        const selection = try resolveRemoteSelection(allocator, io, init.environ_map, source, url);
        if (!isFullCommitHex(selection.commit)) {
            std.debug.print("Invalid Git commit for {s} ({s})\n", .{ source.name, selection.ref });
            return error.InvalidDependencyCommit;
        }
        var lower: [40]u8 = undefined;
        try out.writer.print("{s} {s}", .{ source.name, std.ascii.lowerString(&lower, selection.commit) });
        const tag_prefix = "refs/tags/";
        if (std.mem.startsWith(u8, selection.ref, tag_prefix)) {
            try out.writer.print(" {s}", .{selection.ref[tag_prefix.len..]});
        }
        try out.writer.writeByte('\n');
    }
    const cwd = std.Io.Dir.cwd();
    if (std.Io.Dir.path.dirname(path)) |parent| try cwd.createDirPath(io, parent);
    var file = try cwd.createFileAtomic(io, path, .{ .replace = true });
    defer file.deinit(io);
    var writer = file.file.writer(io, &.{});
    try writer.interface.writeAll(out.written());
    try file.replace(io);
}

fn lockDependencyWorkspace(init: std.process.Init) !std.Io.File {
    const allocator = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    const root = try cwd.realPathFileAlloc(init.io, ".", allocator);
    const hash = host.sha256Bytes(root);
    const name = try allocator.print("qiz-deps-workspace-{s}.lock", .{std.fmt.bytesToHex(hash[0..12], .lower)});
    const path = try std.Io.Dir.path.join(allocator, &.{ try host.tempDir(init.environ_map), name });
    const file = try cwd.createFile(init.io, path, .{ .read = true, .truncate = false });
    errdefer file.close(init.io);
    try file.lock(init.io, .exclusive);
    return file;
}

fn ensureCleanSource(init: std.process.Init, dir: []const u8, allow_submodule_sync: bool) !void {
    const allocator = init.arena.allocator();
    const status = try host.output(allocator, init.io, .{
        .argv = &.{ "git", "-C", dir, "status", "--porcelain=v2", "-z", "--untracked-files=normal", "--ignore-submodules=none" },
        .environ_map = init.environ_map,
    });
    var entries = std.mem.tokenizeScalar(u8, status, 0);
    while (entries.next()) |entry| {
        if (allow_submodule_sync and std.mem.startsWith(u8, entry, "1 .M S")) {
            // An unstaged submodule change can be gitlink drift; check its own worktree.
            var fields = std.mem.splitScalar(u8, entry, ' ');
            for (0..8) |_| _ = fields.next() orelse return error.InvalidGitStatus;
            const child = try std.Io.Dir.path.join(allocator, &.{ dir, fields.rest() });
            try ensureCleanSource(init, child, true);
        } else {
            std.debug.print("{s} has local changes; refusing to use or discard them:\n{s}\n", .{ dir, entry });
            return error.DirtyDependencySource;
        }
    }
}

fn fetch(init: std.process.Init, lock_path: []const u8) !void {
    const allocator = init.arena.allocator();
    const io = init.io;
    const workspace = try lockDependencyWorkspace(init);
    defer workspace.close(io);
    defer workspace.unlock(io);
    const lock = try readLock(init, lock_path);
    try std.Io.Dir.cwd().createDirPath(io, "deps/src");

    for (sources, lock) |source, commit| {
        const dir = try allocator.print("deps/src/{s}", .{source.name});
        const url = try sourceUrl(allocator, init.environ_map, source);

        if (try exists(io, try allocator.print("{s}/.git", .{dir}))) {
            try ensureCleanSource(init, dir, true);
            const current_url = std.mem.trim(u8, try host.output(allocator, io, .{
                .argv = &.{ "git", "-C", dir, "config", "--get", "remote.origin.url" },
                .environ_map = init.environ_map,
            }), " \r\n\t");
            if (!std.mem.eql(u8, current_url, url)) {
                try host.run(io, .{ .argv = &.{ "git", "-C", dir, "remote", "set-url", "origin", url }, .environ_map = init.environ_map });
            }
        } else {
            try host.run(io, .{ .argv = &.{ "git", "init", "--quiet", dir }, .environ_map = init.environ_map });
            try host.run(io, .{ .argv = &.{ "git", "-C", dir, "remote", "add", "origin", url }, .environ_map = init.environ_map });
        }

        const probe = try host.capture(allocator, io, .{
            .argv = &.{ "git", "-C", dir, "cat-file", "-t", &commit },
            .environ_map = init.environ_map,
        });
        if (!host.succeeded(probe.term)) {
            host.run(io, .{
                .argv = &.{ "git", "-C", dir, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", &commit },
                .environ_map = init.environ_map,
            }) catch |err| {
                std.debug.print("failed to fetch {s} ({s}); set QIZ_{s}_URL to an accessible mirror\n", .{ source.name, &commit, source.env });
                return err;
            };
        }
        try host.run(io, .{
            .argv = &.{ "git", "-C", dir, "checkout", "--detach", "--quiet", try allocator.print("{s}^{{commit}}", .{&commit}) },
            .environ_map = init.environ_map,
        });
        try ensureLockedHead(init, dir, &commit);

        if (source.submodules.len != 0 and try exists(io, try allocator.print("{s}/.gitmodules", .{dir}))) {
            const sync_argv = try std.mem.concat(allocator, []const u8, &.{
                &.{ "git", "-C", dir, "submodule", "sync", "--quiet", "--" },
                source.submodules,
            });
            try host.run(io, .{ .argv = sync_argv, .environ_map = init.environ_map });

            const update_argv = try std.mem.concat(allocator, []const u8, &.{
                &.{ "git", "-C", dir, "submodule", "update", "--quiet", "--init", "--checkout", "--depth", "1", "--" },
                source.submodules,
            });
            try host.run(io, .{ .argv = update_argv, .environ_map = init.environ_map });
        }
    }
}

fn ensureLockedHead(init: std.process.Init, dir: []const u8, commit: []const u8) !void {
    const head = std.mem.trim(u8, try host.output(init.arena.allocator(), init.io, .{
        .argv = &.{ "git", "-C", dir, "rev-parse", "HEAD" },
        .environ_map = init.environ_map,
    }), "\r\n");
    if (std.mem.eql(u8, head, commit)) return;
    std.debug.print("{s} is at {s}, expected {s}; run: zig build deps-fetch (with the same lock)\n", .{ dir, head, commit });
    return error.DependencyCommitMismatch;
}

fn resolveRemoteSelection(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    source: Source,
    url: []const u8,
) !RemoteSelection {
    if (nonEmptyEnv(env, try allocator.print("QIZ_{s}_REF", .{source.env}))) |explicit| {
        const ref = if (std.mem.eql(u8, explicit, "origin/HEAD")) "HEAD" else explicit;
        if (isFullCommitHex(ref)) {
            return .{ .ref = ref, .commit = ref };
        }
        const refs = host.output(allocator, io, .{
            .argv = &.{ "git", "ls-remote", "--", url, ref, try allocator.print("{s}^{{}}", .{ref}) },
            .environ_map = env,
        }) catch |err| {
            std.debug.print("failed to query {s}; set QIZ_{s}_URL to an accessible mirror\n", .{ source.name, source.env });
            return err;
        };
        if (selectExplicitRef(refs, ref)) |sel| return sel;
        std.debug.print("No matching ref for {s}: {s}\n", .{ source.name, ref });
        return error.MissingDependencyRef;
    }

    const refs = host.output(allocator, io, .{
        .argv = &.{ "git", "ls-remote", "--sort=-v:refname", "--", url },
        .environ_map = env,
    }) catch |err| {
        std.debug.print("failed to query {s}; set QIZ_{s}_URL to an accessible mirror\n", .{ source.name, source.env });
        return err;
    };
    const pattern = nonEmptyEnv(env, try allocator.print("QIZ_{s}_TAG_PATTERN", .{source.env})) orelse source.default_tag_pattern;
    return selectRemoteTag(refs, pattern) catch {
        if (source.fallback_head) {
            if (selectHead(refs)) |head_sel| return head_sel;
        }
        std.debug.print("no stable tag for {s} matching {s}\n", .{ source.name, pattern });
        return error.MissingStableTag;
    };
}

pub fn selectRemoteTag(refs: []const u8, pattern: []const u8) !RemoteSelection {
    var lines = std.mem.tokenizeAny(u8, refs, "\r\n");
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const direct_sha = fields.next() orelse continue;
        const ref = fields.next() orelse continue;
        if (!std.mem.startsWith(u8, ref, "refs/tags/") or std.mem.endsWith(u8, ref, "^{}")) continue;
        const tag = ref["refs/tags/".len..];
        if (!matchTagPattern(tag, pattern) or !stableTag(tag)) continue;
        const commit = findPeeledCommit(refs, ref) orelse direct_sha;
        return .{ .ref = ref, .commit = commit };
    }
    return error.MissingStableTag;
}

fn selectExplicitRef(refs: []const u8, requested: []const u8) ?RemoteSelection {
    var lines = std.mem.tokenizeAny(u8, refs, "\r\n");
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const direct_sha = fields.next() orelse continue;
        const ref = fields.next() orelse continue;
        if (std.mem.endsWith(u8, ref, "^{}")) continue;
        const exact = std.mem.eql(u8, ref, requested);
        const tag_match = std.mem.startsWith(u8, ref, "refs/tags/") and std.mem.eql(u8, ref["refs/tags/".len..], requested);
        const head_match = std.mem.startsWith(u8, ref, "refs/heads/") and std.mem.eql(u8, ref["refs/heads/".len..], requested);
        if (exact or tag_match or head_match) {
            const commit = findPeeledCommit(refs, ref) orelse direct_sha;
            return .{ .ref = ref, .commit = commit };
        }
    }
    return null;
}

fn selectHead(refs: []const u8) ?RemoteSelection {
    var lines = std.mem.tokenizeAny(u8, refs, "\r\n");
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const sha = fields.next() orelse continue;
        const ref = fields.next() orelse continue;
        if (std.mem.eql(u8, ref, "HEAD")) return .{ .ref = "HEAD", .commit = sha };
    }
    return null;
}

fn findPeeledCommit(refs: []const u8, target_ref: []const u8) ?[]const u8 {
    var lines = std.mem.tokenizeAny(u8, refs, "\r\n");
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const sha = fields.next() orelse continue;
        const ref = fields.next() orelse continue;
        if (ref.len == target_ref.len + 3 and std.mem.startsWith(u8, ref, target_ref) and std.mem.endsWith(u8, ref, "^{}")) {
            return sha;
        }
    }
    return null;
}

fn isFullCommitHex(text: []const u8) bool {
    if (text.len != 40) return false;
    for (text) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn matchTagPattern(tag: []const u8, pattern: []const u8) bool {
    if (std.mem.indexOfScalar(u8, pattern, '*')) |star| {
        const prefix = pattern[0..star];
        const suffix = pattern[star + 1 ..];
        return tag.len >= prefix.len + suffix.len and
            std.mem.startsWith(u8, tag, prefix) and
            std.mem.endsWith(u8, tag, suffix);
    }
    return std.mem.eql(u8, tag, pattern);
}

pub fn stableTag(tag: []const u8) bool {
    var parts = std.mem.tokenizeAny(u8, tag, "-_.");
    while (parts.next()) |part| {
        for ([_][]const u8{ "rc", "alpha", "beta", "pre" }) |prefix| {
            if (std.ascii.startsWithIgnoreCase(part, prefix)) return false;
        }
    }
    return true;
}

pub fn prepareToolDir(io: std.Io, allocator: std.mem.Allocator, zig_tool_bin: []const u8, tool_dir: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, tool_dir);
    const suffix = comptime builtin.target.exeFileExt();
    for (tool_names) |name| {
        const dest = try std.Io.Dir.path.join(allocator, &.{ tool_dir, try allocator.print("{s}{s}", .{ name, suffix }) });
        _ = try cwd.updateFile(io, zig_tool_bin, cwd, dest, .{});
        if (std.Io.File.Permissions.has_executable_bit) {
            var file = try cwd.openFile(io, dest, .{ .mode = .read_write });
            defer file.close(io);
            try file.setPermissions(io, .fromMode(0o755));
        }
    }
}

fn build(init: std.process.Init, args: []const []const u8) !void {
    const allocator = init.arena.allocator();
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const workspace = try lockDependencyWorkspace(init);
    defer workspace.close(io);
    defer workspace.unlock(io);
    const locked_commits = try readLock(init, args[2]);
    const triple = args[3];
    const sysroot = try resolveSysroot(allocator, io, init.environ_map, triple, args[4]);
    const install_arg = args[5];
    const toolchain_arg = args[6];
    const zig_tool_arg = args[7];
    const zig_exe_arg = args[8];
    const digest = try computeFingerprint(allocator, io, init.environ_map, &locked_commits, triple, sysroot);

    for (sources, locked_commits) |source, commit| {
        const src_dir = try allocator.print("deps/src/{s}", .{source.name});
        if (!try exists(io, try allocator.print("{s}/.git", .{src_dir}))) {
            std.debug.print("Missing dependency checkout {s}; run: zig build deps-fetch (with the same lock)\n", .{src_dir});
            return error.MissingDependencySources;
        }
        try ensureLockedHead(init, src_dir, &commit);
        try ensureCleanSource(init, src_dir, false);
        if (source.submodules.len != 0) {
            const status_argv = try std.mem.concat(allocator, []const u8, &.{
                &.{ "git", "-C", src_dir, "submodule", "status", "--" },
                source.submodules,
            });
            const status = try host.output(allocator, io, .{
                .argv = status_argv,
                .environ_map = init.environ_map,
            });
            var lines = std.mem.tokenizeAny(u8, status, "\r\n");
            while (lines.next()) |line| {
                if (line[0] == ' ') continue;
                std.debug.print("{s} has a missing or mismatched submodule: {s}\nrun: zig build deps-fetch (with the same lock)\n", .{ src_dir, line });
                return error.DependencySubmoduleMismatch;
            }
        }
    }

    const parent_dir = std.Io.Dir.path.dirname(install_arg) orelse ".";
    const install_base = std.Io.Dir.path.basename(install_arg);
    try cwd.createDirPath(io, parent_dir);

    var nonce: [8]u8 = undefined;
    io.random(&nonce);
    const nonce_hex = std.fmt.bytesToHex(nonce, .lower);
    const stage_rel = try std.Io.Dir.path.join(allocator, &.{ parent_dir, try allocator.print(".stage-{s}-{s}", .{ install_base, nonce_hex }) });
    const backup_rel = try std.Io.Dir.path.join(allocator, &.{ parent_dir, try allocator.print(".backup-{s}-{s}", .{ install_base, nonce_hex }) });
    try cwd.createDirPath(io, stage_rel);
    var keep_backup = false;
    defer cwd.deleteTree(io, stage_rel) catch {};
    defer if (!keep_backup) cwd.deleteTree(io, backup_rel) catch {};

    const stage_abs = try host.cmakePath(allocator, try cwd.realPathFileAlloc(io, stage_rel, allocator));
    const build_rel = try allocator.print("deps/build/{s}/ninja", .{triple});
    try cwd.createDirPath(io, build_rel);
    const build_root = try host.cmakePath(allocator, try cwd.realPathFileAlloc(io, build_rel, allocator));
    const toolchain_path = try host.cmakePath(allocator, try cwd.realPathFileAlloc(io, toolchain_arg, allocator));

    const tool_dir_rel = try allocator.print("deps/build/{s}/tools", .{triple});
    try prepareToolDir(io, allocator, zig_tool_arg, tool_dir_rel);
    const tool_dir_abs = try host.cmakePath(allocator, try cwd.realPathFileAlloc(io, tool_dir_rel, allocator));

    var env = try init.environ_map.clone(allocator);
    try env.put("ZIG", zig_exe_arg);
    try env.put("ZIG_TARGET", triple);
    try env.put("ZIG_TOOL_DIR", tool_dir_abs);
    try env.put("ZIG_TOOL_SUFFIX", comptime builtin.target.exeFileExt());

    if (sysroot.len == 0) {
        _ = env.swapRemove("ZIG_SYSROOT");
    } else {
        try env.put("ZIG_SYSROOT", sysroot);
    }

    const jobs = nonEmptyEnv(&env, "QIZ_DEPS_JOBS");
    if (jobs) |value| {
        const n = std.fmt.parseInt(u32, value, 10) catch return error.InvalidJobCount;
        if (n == 0) return error.InvalidJobCount;
    }

    for (sources) |source| {
        const build_dir = try allocator.print("{s}/{s}", .{ build_root, source.name });
        const build_dir_rel = try std.Io.Dir.path.join(allocator, &.{ build_rel, source.name });
        var configure: std.ArrayList([]const u8) = .empty;
        try configure.appendSlice(allocator, &.{
            "cmake",
            "--fresh",
            "-G",
            generator,
            "-S",
            try allocator.print("deps/src/{s}", .{source.name}),
            "-B",
            build_dir,
            try allocator.print("-DCMAKE_TOOLCHAIN_FILE={s}", .{toolchain_path}),
            try allocator.print("-DCMAKE_INSTALL_PREFIX={s}", .{stage_abs}),
            "-DCMAKE_INSTALL_LIBDIR=lib",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_TESTING=OFF",
            "-DBUILD_SHARED_LIBS=OFF",
        });
        if (sysroot.len != 0) {
            try configure.append(allocator, try allocator.print("-DCMAKE_SYSROOT={s}", .{sysroot}));
            if (std.mem.endsWith(u8, triple, "-macos")) {
                try configure.append(allocator, try allocator.print("-DCMAKE_OSX_SYSROOT={s}", .{sysroot}));
            }
        } else {
            try configure.appendSlice(allocator, &.{ "-U", "CMAKE_SYSROOT", "-U", "CMAKE_OSX_SYSROOT" });
        }
        if (std.mem.eql(u8, source.name, "boringssl")) {
            try configure.append(allocator, "-DCMAKE_POSITION_INDEPENDENT_CODE=ON");
        } else {
            try configure.append(allocator, "-DENABLE_LIB_ONLY=ON");
            if (std.mem.eql(u8, source.name, "nghttp2")) {
                try configure.append(allocator, "-DBUILD_STATIC_LIBS=ON");
            } else {
                try configure.appendSlice(allocator, &.{ "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF" });
            }
            if (std.mem.eql(u8, source.name, "ngtcp2")) {
                try configure.appendSlice(allocator, &.{
                    "-DENABLE_OPENSSL=OFF",
                    "-DENABLE_BORINGSSL=ON",
                    try allocator.print("-DBORINGSSL_INCLUDE_DIR:PATH={s}/include", .{stage_abs}),
                    try allocator.print("-DBORINGSSL_LIBRARIES:STRING={s}/lib/libssl.a;{s}/lib/libcrypto.a", .{ stage_abs, stage_abs }),
                });
            }
        }
        try host.run(io, .{ .argv = configure.items, .environ_map = &env });

        var compile: std.ArrayList([]const u8) = .empty;
        try compile.appendSlice(allocator, &.{ "cmake", "--build", build_dir, "--parallel" });
        if (jobs) |value| try compile.append(allocator, value);
        if (std.mem.eql(u8, source.name, "boringssl")) {
            try compile.appendSlice(allocator, &.{ "--target", "ssl", "crypto" });
        }
        try host.run(io, .{ .argv = compile.items, .environ_map = &env });

        if (std.mem.eql(u8, source.name, "boringssl")) {
            const stage_lib_rel = try std.Io.Dir.path.join(allocator, &.{ stage_rel, "lib" });
            const stage_inc_rel = try std.Io.Dir.path.join(allocator, &.{ stage_rel, "include" });
            try cwd.createDirPath(io, stage_lib_rel);
            for ([_][]const u8{ "libssl.a", "libcrypto.a" }) |file| {
                _ = try cwd.updateFile(
                    io,
                    try std.Io.Dir.path.join(allocator, &.{ build_dir_rel, file }),
                    cwd,
                    try std.Io.Dir.path.join(allocator, &.{ stage_lib_rel, file }),
                    .{},
                );
            }
            try copyTree(io, allocator, "deps/src/boringssl/include", stage_inc_rel);
        } else {
            try host.run(io, .{ .argv = &.{ "cmake", "--install", build_dir }, .environ_map = &env });
        }
    }

    if (try firstMissingArtifact(io, allocator, stage_rel)) |missing| {
        std.debug.print("Staged dependency build is missing {s}\n", .{missing});
        return error.IncompleteDependencyArtifacts;
    }
    const meta_path = try std.Io.Dir.path.join(allocator, &.{ stage_rel, meta_name });
    try cwd.writeFile(io, .{ .sub_path = meta_path, .data = try depsMeta(allocator, triple, digest) });

    const had_existing = try exists(io, install_arg);
    if (had_existing) try cwd.rename(install_arg, cwd, backup_rel, io);
    cwd.rename(stage_rel, cwd, install_arg, io) catch |err| {
        if (had_existing) {
            cwd.rename(backup_rel, cwd, install_arg, io) catch {
                keep_backup = true;
                std.debug.print("Unable to restore previous dependencies; retained at {s}\n", .{backup_rel});
            };
        }
        return err;
    };
}

fn depsMeta(allocator: std.mem.Allocator, triple: []const u8, digest: [32]u8) ![]const u8 {
    return allocator.print("triple={s}\nzig={s}\nfingerprint={s}\n", .{
        triple, builtin.zig_version_string, &std.fmt.bytesToHex(digest, .lower),
    });
}

pub fn copyTree(io: std.Io, allocator: std.mem.Allocator, source: []const u8, destination: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    var dir = try cwd.openDir(io, source, .{ .iterate = true });
    defer dir.close(io);
    try cwd.createDirPath(io, destination);
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        const dest = try std.Io.Dir.path.join(allocator, &.{ destination, entry.path });
        defer allocator.free(dest);
        switch (entry.kind) {
            .directory => try cwd.createDirPath(io, dest),
            .file => _ = try dir.updateFile(io, entry.path, cwd, dest, .{}),
            else => return error.UnsupportedSourceEntry,
        }
    }
}
