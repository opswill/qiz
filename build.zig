// Build graph for qiz binary, dependencies, packaging, diagnostics, and test suites.
const std = @import("std");
const builtin = @import("builtin");
const manifest = @import("build.zig.zon");
const clean = @import("build_support/clean.zig");
const deps = @import("build_support/deps.zig");
const doctor = @import("build_support/doctor.zig");
const options = @import("build_support/options.zig");
const package = @import("build_support/package.zig");
const project = @import("build_support/project.zig");
const targets = @import("build_support/targets.zig");
const tests = @import("build_support/tests.zig");
const HostTools = @import("build_support/tools.zig").HostTools;

comptime {
    if (builtin.zig_version.order(.{ .major = 0, .minor = 17, .patch = 1 }) == .lt)
        @compileError("qiz requires Zig 0.17.1 or newer");
}

pub fn build(b: *std.Build) void {
    const opts = options.parse(b, manifest.version);

    // Keep `zig build --help` focused on qiz entry points.
    _ = b.top_level_steps.swapRemove("install");
    _ = b.top_level_steps.swapRemove("uninstall");

    const host_tools = HostTools.init(b);
    const deps_reg = deps.register(b, host_tools, opts);
    const product = project.create(b, opts.target, opts.optimize, opts, deps_reg.install_dir, deps_reg.verify_step, true);

    const install_exe = b.addInstallArtifact(product.exe, .{});
    const build_step = b.step("build", "Build and install qiz for the selected target (-Dtarget; default: native, debug)");
    build_step.dependOn(&install_exe.step);
    b.default_step = build_step;

    const run_exe = b.addRunArtifact(product.exe);
    run_exe.addPassthruArgs();
    b.step("run", "Build and run qiz for the selected target (pass arguments after --)").dependOn(&run_exe.step);

    package.register(b, host_tools, targets.platformName(b, opts.target.result), product.exe);

    tests.register(b, product, host_tools, opts, build_step);

    const format_step = b.step("format", "Format Zig sources (-Dfmt-check=true to check only)");
    const format_cmd = b.addFmt(.{
        .paths = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("build_support"), b.path("src"), b.path("tests") },
        .check = opts.fmt_check,
    });
    format_step.dependOn(&format_cmd.step);

    doctor.register(b, host_tools, opts, deps_reg.install_dir);
    clean.register(b);
}
