// Prints live target, toolchain, dependency, and environment diagnostics for `zig build doctor`.
const std = @import("std");
const builtin = @import("builtin");
const deps = @import("deps.zig");
const host = @import("host_io.zig");
const options = @import("options.zig");
const project = @import("project.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

pub fn register(b: *std.Build, tools: HostTools, opts: options.Options, deps_dir: []const u8) void {
    const target = opts.target.result;
    const run = b.addRunArtifact(tools.doctor);
    run.has_side_effects = true;
    run.setCwd(b.path("."));
    run.addArgs(&.{
        targets.targetTriple(b, target),
        target.cpu.model.name,
        opts.version,
        @tagName(opts.optimize),
        project.linkModeName(target),
        if (opts.strip) "true" else "false",
        deps_dir,
        opts.sysroot orelse "",
    });
    b.step("doctor", "Print target, toolchain, dependency, and environment diagnostics").dependOn(&run.step);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 9) return error.InvalidArguments;

    const target_triple = args[1];
    const cpu_model = args[2];
    const version = args[3];
    const optimize = args[4];
    const link_mode = args[5];
    const strip = args[6];
    const deps_dir = args[7];
    const sysroot = args[8];

    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &out_buf);
    const w = &stdout.interface;

    try w.print("host triple: {s}\ntarget triple: {s}\ncpu model: {s}\nzig version: {s}\n", .{
        try allocator.print("{s}-{s}{s}", .{
            @tagName(builtin.cpu.arch),
            @tagName(builtin.os.tag),
            if (builtin.abi == .none) "" else "-" ++ @tagName(builtin.abi),
        }),
        target_triple,
        cpu_model,
        builtin.zig_version_string,
    });
    try w.print("qiz version: {s}\noptimize: {s}\nstrip: {s}\nlink: {s}\n", .{
        version, optimize, strip, link_mode,
    });
    if (sysroot.len != 0) {
        try printDirStatus(init.io, w, "sysroot", sysroot);
    } else if (init.environ_map.get("ZIG_SYSROOT")) |env_sysroot| {
        if (env_sysroot.len != 0) {
            try printDirStatus(init.io, w, "sysroot (ZIG_SYSROOT)", env_sysroot);
        } else {
            try w.writeAll("sysroot: platform default\n");
        }
    } else {
        try w.writeAll("sysroot: platform default\n");
    }

    for ([_][]const u8{ "zig", "git", "cmake", "ninja" }) |name| {
        try printToolStatus(init, w, name, false);
    }
    for ([_][]const u8{ "go", "perl" }) |name| {
        try printToolStatus(init, w, name, true);
    }
    if (std.mem.startsWith(u8, target_triple, "x86_64-")) {
        try printToolStatus(init, w, "nasm", !std.mem.startsWith(u8, target_triple, "x86_64-windows-"));
    }
    if (builtin.os.tag == .macos) {
        try printToolStatus(init, w, "xcrun", true);
    }

    try printDirStatus(init.io, w, "target deps", deps_dir);
    var missing: usize = 0;
    for (deps.libraries) |file| {
        const path = try std.Io.Dir.path.join(allocator, &.{ deps_dir, "lib", file });
        if (!fileExists(init.io, path)) {
            try w.print("  missing lib: {s}\n", .{path});
            missing += 1;
        }
    }
    for (deps.headers) |file| {
        const path = try std.Io.Dir.path.join(allocator, &.{ deps_dir, "include", file });
        if (!fileExists(init.io, path)) {
            try w.print("  missing header: {s}\n", .{path});
            missing += 1;
        }
    }
    if (missing == 0) {
        try w.print("deps artifacts: ok ({d} libs, {d} headers)\n", .{ deps.libraries.len, deps.headers.len });
    } else {
        try w.print("deps artifacts: incomplete ({d} missing; run: zig build deps -Dtarget={s})\n", .{ missing, target_triple });
    }
    const meta_path = try std.Io.Dir.path.join(allocator, &.{ deps_dir, ".qiz-deps-meta" });
    if (std.Io.Dir.cwd().readFileAlloc(init.io, meta_path, allocator, .limited(8 * 1024))) |meta| {
        var lines = std.mem.tokenizeAny(u8, meta, "\r\n");
        while (lines.next()) |line| {
            if (line.len != 0) try w.print("deps meta: {s}\n", .{line});
        }
    } else |_| {}
    try w.flush();
}

fn printToolStatus(init: std.process.Init, w: *std.Io.Writer, name: []const u8, optional: bool) !void {
    const allocator = init.arena.allocator();
    if (try host.findExecutableOnPath(init.io, allocator, init.environ_map, name)) |path| {
        try w.print("tool {s}: present ({s})\n", .{ name, path });
    } else if (optional) {
        try w.print("tool {s}: missing (optional)\n", .{name});
    } else {
        try w.print("tool {s}: missing\n", .{name});
    }
}

fn printDirStatus(io: std.Io, w: *std.Io.Writer, label: []const u8, path: []const u8) !void {
    const dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch {
        try w.print("{s}: missing ({s})\n", .{ label, path });
        return;
    };
    dir.close(io);
    try w.print("{s}: present ({s})\n", .{ label, path });
}

fn fileExists(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .file and stat.size > 0;
}
