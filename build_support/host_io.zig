// Shared host-side process execution, hashing, PATH lookup, and path helpers.
const std = @import("std");
const builtin = @import("builtin");

pub fn succeeded(term: std.process.Child.Term) bool {
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

pub fn check(term: std.process.Child.Term, argv: []const []const u8) !void {
    if (!succeeded(term)) {
        std.debug.print("command failed ({any}): {s}\n", .{ term, argv[0] });
        return error.CommandFailed;
    }
}

pub fn run(io: std.Io, options: std.process.SpawnOptions) !void {
    var child = std.process.spawn(io, options) catch |err| {
        std.debug.print("cannot start {s}: {s}\n", .{ options.argv[0], @errorName(err) });
        return err;
    };
    defer child.kill(io);
    try check(try child.wait(io), options.argv);
}

pub fn capture(allocator: std.mem.Allocator, io: std.Io, options: std.process.RunOptions) !std.process.RunResult {
    var bounded = options;
    bounded.timeout = options.timeout.toDeadline(io);
    return std.process.run(allocator, io, bounded) catch |err| {
        std.debug.print("cannot run {s}: {s}\n", .{ options.argv[0], @errorName(err) });
        return err;
    };
}

pub fn output(allocator: std.mem.Allocator, io: std.Io, options: std.process.RunOptions) ![]u8 {
    const result = try capture(allocator, io, options);
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);
    if (!succeeded(result.term)) std.debug.print("{s}{s}", .{ result.stdout, result.stderr });
    try check(result.term, options.argv);
    return result.stdout;
}

pub fn cmakePath(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const prefix = "\\\\?\\";
    const result = if (std.mem.startsWith(u8, path, prefix ++ "UNC\\"))
        try allocator.print("//{s}", .{path[(prefix ++ "UNC\\").len..]})
    else
        try allocator.dupe(u8, if (std.mem.startsWith(u8, path, prefix)) path[prefix.len..] else path);
    std.mem.replaceScalar(u8, result, '\\', '/');
    return result;
}

pub fn tempDir(env: *const std.process.Environ.Map) ![]const u8 {
    if (builtin.os.tag == .windows) {
        if (env.get("TEMP")) |v| if (v.len != 0) return v;
        if (env.get("TMP")) |v| if (v.len != 0) return v;
        return error.MissingTemporaryDirectory;
    }
    if (env.get("TMPDIR")) |v| if (v.len != 0) return v;
    return "/tmp";
}

pub fn findExecutableOnPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    name: []const u8,
) !?[]u8 {
    var paths = std.mem.tokenizeScalar(u8, env.get("PATH") orelse return null, std.Io.Dir.path.delimiter);
    while (paths.next()) |dir| {
        const path = try std.Io.Dir.path.join(allocator, &.{ dir, name });
        const found_direct = isExecutable(io, path) catch |err| {
            allocator.free(path);
            return err;
        };
        if (found_direct) return path;
        defer allocator.free(path);
        if (builtin.os.tag == .windows) {
            const pathext = if (env.get("PATHEXT")) |v| (if (v.len != 0) v else ".COM;.EXE;.BAT;.CMD") else ".COM;.EXE;.BAT;.CMD";
            var extensions = std.mem.tokenizeScalar(u8, pathext, ';');
            while (extensions.next()) |ext| {
                const supported = inline for (@typeInfo(std.process.WindowsExtension).@"enum".field_names) |field_name| {
                    if (std.ascii.eqlIgnoreCase(ext, "." ++ field_name)) break true;
                } else false;
                if (!supported) continue;
                const extended = try allocator.print("{s}{s}", .{ path, ext });
                const found_ext = isExecutable(io, extended) catch |err| {
                    allocator.free(extended);
                    return err;
                };
                if (found_ext) return extended;
                allocator.free(extended);
            }
        }
    }
    return null;
}

fn isExecutable(io: std.Io, path: []const u8) !bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.AccessDenied, error.PermissionDenied, error.NameTooLong, error.BadPathName => return false,
        else => return err,
    };
    if (stat.kind != .file) return false;
    std.Io.Dir.cwd().access(io, path, .{ .execute = true }) catch |err| switch (err) {
        error.FileNotFound, error.AccessDenied, error.PermissionDenied, error.NameTooLong, error.BadPathName => return false,
        else => return err,
    };
    return true;
}

pub fn sha256File(io: std.Io, dir: std.Io.Dir, path: []const u8) ![32]u8 {
    var file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buffer, offset);
        if (n == 0) break;
        hasher.update(buffer[0..n]);
        offset += n;
    }
    return hasher.finalResult();
}

pub fn sha256Bytes(data: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return digest;
}
