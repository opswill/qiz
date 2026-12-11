// Registers clean, clean-deps, and clean-all steps using an isolated global-cache cleanup tool.
const std = @import("std");

pub fn register(b: *std.Build) void {
    cleanStep(
        b,
        "clean",
        "Delete zig-out/ and .zig-cache/ (keeps deps/ and releases/)",
        &.{ "zig-out", ".zig-cache" },
    );
    cleanStep(
        b,
        "clean-deps",
        "Delete deps/build/ and deps/install/ (keeps deps/src/)",
        &.{ "deps/build", "deps/install" },
    );
    cleanStep(
        b,
        "clean-all",
        "Delete zig-out/, .zig-cache/, deps/{build,install,src}/, and releases/",
        &.{ "zig-out", ".zig-cache", "deps/build", "deps/install", "deps/src", "releases" },
    );
}

fn cleanStep(b: *std.Build, name: []const u8, description: []const u8, paths: []const []const u8) void {
    const step = b.step(name, description);
    // Run from global cache so deleting .zig-cache never locks the running helper binary on Windows.
    const remove = b.addRunFile(.zig_exe);
    remove.addArg("run");
    remove.addFileArg(b.path("build_support/clean_tool.zig"));
    remove.addArg("--zig-lib-dir");
    remove.addDirectoryArg(std.Build.LazyPath.zig_lib);
    for ([_][]const u8{ "--cache-dir", "--global-cache-dir" }) |flag| {
        remove.addArg(flag);
        remove.addDirectoryArg(b.graph.path(.global_cache, ""));
    }
    remove.addArg("--");
    remove.addArgs(paths);
    remove.has_side_effects = true;
    remove.setName(name);
    remove.setCwd(b.path("."));
    step.dependOn(&remove.step);
}
