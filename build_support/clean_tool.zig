// Safely deletes build, cache, dependency, and release directories after validating boundaries.
const std = @import("std");
const builtin = @import("builtin");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len < 2) return error.InvalidArguments;
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const root = try cwd.realPathFileAlloc(io, ".", allocator);

    // Validate every path is strictly inside the checkout root before deleting anything.
    for (args[1..]) |path| {
        if (path.len == 0 or isUnsafeRelativeInput(path) or hasParentTraversal(path)) {
            std.debug.print("Refusing unsafe cleanup path outside checkout root: {s}\n", .{path});
            return error.UnsafeCleanupPath;
        }
        const lstat = cwd.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => continue,
            else => return err,
        };
        if (lstat.kind == .sym_link) {
            std.debug.print("Refusing to traverse symlink during cleanup: {s}\n", .{path});
            return error.UnsafeCleanupPath;
        }
        const resolved = cwd.realPathFileAlloc(io, path, allocator) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => continue,
            else => return err,
        };
        if (!isStrictChild(resolved, root)) {
            std.debug.print("Refusing to delete checkout root, ancestor, or external path: {s}\n", .{path});
            return error.UnsafeCleanupPath;
        }
    }

    for (args[1..]) |path| {
        try cwd.deleteTree(io, path);
    }
}

fn isUnsafeRelativeInput(path: []const u8) bool {
    if (std.Io.Dir.path.isAbsolute(path)) return true;
    if (path[0] == '/' or path[0] == '\\') return true;
    // Reject Windows drive-prefixed paths such as `C:foo` on every host.
    if (path.len >= 2 and std.ascii.isAlphabetic(path[0]) and path[1] == ':') return true;
    return false;
}

fn hasParentTraversal(path: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, path, "/\\");
    while (it.next()) |segment| {
        if (std.mem.eql(u8, segment, "..") or std.mem.eql(u8, segment, ".")) return true;
    }
    return false;
}

fn isStrictChild(resolved: []const u8, root: []const u8) bool {
    const trimmed_root = std.mem.trimEnd(u8, root, "/\\");
    if (resolved.len <= trimmed_root.len) return false;
    const prefix_matches = if (builtin.os.tag == .windows)
        std.ascii.eqlIgnoreCase(resolved[0..trimmed_root.len], trimmed_root)
    else
        std.mem.eql(u8, resolved[0..trimmed_root.len], trimmed_root);
    if (!prefix_matches) return false;
    const sep = resolved[trimmed_root.len];
    return sep == '/' or sep == '\\';
}
