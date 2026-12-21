// Configures qiz library module, executable compilation, C bindings, linkage, and sysroot paths.
const std = @import("std");
const deps = @import("deps.zig");
const options = @import("options.zig");

pub const Product = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    root: *std.Build.Module,
    exe: *std.Build.Step.Compile,
    deps_path: []const u8,
    verify: *std.Build.Step,
    sysroot: ?[]const u8,
    version: []const u8,
};

pub fn isFullyStatic(target: std.Target) bool {
    return target.os.tag == .linux and target.abi.isMusl();
}

pub fn linkModeName(target: std.Target) []const u8 {
    if (isFullyStatic(target)) return "fully static (including musl libc)";
    return "static C dependencies (target default libc)";
}

pub fn create(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    opts: options.Options,
    deps_path: []const u8,
    verify: *std.Build.Step,
    apply_release_flags: bool,
) Product {
    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", opts.version);

    const root = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    root.addOptions("build_options", build_options);
    addMacOSSysroot(b, root, target.result, opts.sysroot);
    link(b, root, target.result, deps_path, &deps.libraries);

    const translate = addTranslateC(b, "src/platform/bindings/translate_c/quic.h", target, optimize, deps_path, verify, opts.sysroot);
    translate.defineCMacro("NGTCP2_STATICLIB", "1");
    translate.defineCMacro("NGHTTP3_STATICLIB", "1");
    root.addImport("c_quic", translate.createModule());
    if (target.result.os.tag == .windows) {
        const win_events = b.addTranslateC(.{
            .root_source_file = b.path("src/platform/bindings/translate_c/windows_events.h"),
            .target = target,
            .optimize = optimize,
        });
        root.addImport("c_windows_events", win_events.createModule());
    }

    const main_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    main_mod.addImport("qiz", root);
    if (apply_release_flags) main_mod.strip = opts.strip;

    const exe = b.addExecutable(.{
        .name = "qiz",
        .root_module = main_mod,
    });
    configureStaticLinkage(exe, target.result);
    exe.step.dependOn(verify);

    return .{
        .target = target,
        .optimize = optimize,
        .root = root,
        .exe = exe,
        .deps_path = deps_path,
        .verify = verify,
        .sysroot = opts.sysroot,
        .version = opts.version,
    };
}

pub fn addTranslateC(
    b: *std.Build,
    header_path: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    deps_path: []const u8,
    verify: *std.Build.Step,
    sysroot: ?[]const u8,
) *std.Build.Step.TranslateC {
    const translate = b.addTranslateC(.{
        .root_source_file = b.path(header_path),
        .target = target,
        .optimize = optimize,
    });
    translate.step.dependOn(verify);
    translate.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ deps_path, "include" }) });
    translate.addIncludePath(b.path("src/platform/bindings/shims"));
    if (target.result.os.tag == .macos) {
        if (sysroot) |root| {
            translate.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include", .{root})));
            translate.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include/c++/v1", .{root})));
        }
    }
    return translate;
}

pub fn configureStaticLinkage(artifact: *std.Build.Step.Compile, target: std.Target) void {
    if (isFullyStatic(target)) {
        artifact.linkage = .static;
        artifact.pie = false;
    }
}

pub fn addMacOSSysroot(b: *std.Build, module: *std.Build.Module, target: std.Target, sysroot: ?[]const u8) void {
    if (target.os.tag != .macos) return;
    const root = sysroot orelse return;
    module.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include", .{root})));
    module.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include/c++/v1", .{root})));
    module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/usr/lib", .{root})));
    module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/usr/lib/system", .{root})));
    module.addFrameworkPath(b.graph.cwdRelativePath(b.fmt("{s}/System/Library/Frameworks", .{root})));
}

pub fn link(b: *std.Build, module: *std.Build.Module, target: std.Target, path: []const u8, libraries: []const []const u8) void {
    module.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ path, "include" }) });
    for (libraries) |file| module.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ path, "lib", file }) });
    module.linkSystemLibrary("c++", .{ .use_pkg_config = .no });
    if (target.os.tag == .windows) {
        for ([_][]const u8{ "ws2_32", "crypt32", "iphlpapi", "advapi32" }) |lib| module.linkSystemLibrary(lib, .{ .use_pkg_config = .no });
    }
}
