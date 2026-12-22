// Invokes Zig as a native CMake compiler, archiver, ranlib, or Windows resource compiler.
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len == 0) return error.UnknownTool;
    const stem = std.Io.Dir.path.stem(args[0]);
    const tool = if (std.ascii.eqlIgnoreCase(stem, "zigcc"))
        "cc"
    else if (std.ascii.eqlIgnoreCase(stem, "zigcxx"))
        "c++"
    else if (std.ascii.eqlIgnoreCase(stem, "zigar"))
        "ar"
    else if (std.ascii.eqlIgnoreCase(stem, "zigranlib"))
        "ranlib"
    else if (std.ascii.eqlIgnoreCase(stem, "zigrc"))
        "rc"
    else
        return error.UnknownTool;

    const zig_env = init.environ_map.get("ZIG");
    const zig_bin = if (zig_env) |v| (if (v.len != 0) v else "zig") else "zig";
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(allocator, &.{ zig_bin, tool });
    if (std.mem.eql(u8, tool, "cc") or std.mem.eql(u8, tool, "c++")) {
        const target = init.environ_map.get("ZIG_TARGET") orelse {
            std.debug.print("ZIG_TARGET is required\n", .{});
            return error.MissingTarget;
        };
        if (target.len == 0) {
            std.debug.print("ZIG_TARGET is required\n", .{});
            return error.MissingTarget;
        }
        try argv.appendSlice(allocator, &.{ "-target", target });
        if (init.environ_map.get("ZIG_SYSROOT")) |sysroot| {
            if (sysroot.len != 0) try argv.appendSlice(allocator, &.{ "--sysroot", sysroot });
        }
    }
    try argv.appendSlice(allocator, args[1..]);

    var child = try std.process.spawn(init.io, .{ .argv = argv.items });
    defer child.kill(init.io);
    const term = try child.wait(init.io);
    std.process.exit(if (term == .exited) term.exited else 1);
}
