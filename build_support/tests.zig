// Auto-discovers and registers qiz module, integration, build-system, and network test suites.
const std = @import("std");
const deps = @import("deps.zig");
const options = @import("options.zig");
const project = @import("project.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

const ScanRoot = struct {
    dir_path: []const u8,
    recursive: bool,
};

const SuiteSpec = struct {
    name: []const u8,
    scan_roots: []const ScanRoot,
};

const modules_suite = SuiteSpec{
    .name = "modules",
    .scan_roots = &.{
        .{ .dir_path = "tests/modules", .recursive = true },
        .{ .dir_path = "tests/checks", .recursive = false },
    },
};

const integration_suite = SuiteSpec{
    .name = "integration",
    .scan_roots = &.{
        .{ .dir_path = "tests/integration", .recursive = false },
    },
};

const build_suite = SuiteSpec{
    .name = "build",
    .scan_roots = &.{
        .{ .dir_path = "tests/build", .recursive = false },
    },
};

const network_suite = SuiteSpec{
    .name = "network",
    .scan_roots = &.{
        .{ .dir_path = "tests/network", .recursive = false },
    },
};

pub fn register(
    b: *std.Build,
    product: project.Product,
    tools: HostTools,
    opts: options.Options,
    build_step: *std.Build.Step,
) void {
    const modules_runner = generateSuiteRunner(b, modules_suite);
    const integration_runner = generateSuiteRunner(b, integration_suite);
    const build_runner = generateSuiteRunner(b, build_suite);
    const network_runner = generateSuiteRunner(b, network_suite);

    const target_triple = targets.targetTriple(b, opts.target.result);
    const host_triple = targets.targetTriple(b, b.graph.host.result);
    const foreign_reason: ?[]const u8 = if (targets.canExecuteOnHost(opts.target.result, b.graph.host.result))
        null
    else
        b.fmt(
            "Cannot run tests for target {s} on host {s}; use 'zig build -Dtarget={s}' to cross-compile qiz",
            .{ target_triple, host_triple, target_triple },
        );

    // 1. Module tests + source-boundary checks (`zig build test`)
    const test_net_selected = createNetModule(b, product.target, product.optimize);
    const fake_dns = b.createModule(.{
        .root_source_file = b.path("tests/modules/support/fake_dns.zig"),
        .target = product.target,
        .optimize = product.optimize,
    });
    fake_dns.addImport("qiz", product.root);
    fake_dns.addImport("test_net", test_net_selected);

    const modules_mod = b.createModule(.{
        .root_source_file = modules_runner,
        .target = product.target,
        .optimize = product.optimize,
        .link_libc = true,
    });
    modules_mod.addImport("qiz", product.root);
    modules_mod.addImport("test_support", fake_dns);
    const modules_exe = b.addTest(.{
        .name = "test-modules",
        .root_module = modules_mod,
        .filters = opts.test_filters,
        .test_runner = configureTestRunner(b, modules_mod, "test", opts.test_timeout),
    });
    project.configureStaticLinkage(modules_exe, product.target.result);
    modules_exe.step.dependOn(product.verify);

    const test_step = b.step("test", "Run module tests and source-boundary checks (offline)");
    test_step.dependOn(addSuiteRun(b, modules_exe, "run test", foreign_reason, null));

    // 2. Local binary CLI & TLS integration tests (`zig build test-integration`)
    const selected_bin_path = b.graph.path(.install_bin, product.exe.out_filename);
    const process_paths = b.addOptions();
    process_paths.addOptionPathUntracked("binary", selected_bin_path);
    process_paths.addOption([]const u8, "version", opts.version);

    const host_io_selected = b.createModule(.{
        .root_source_file = b.path("build_support/host_io.zig"),
        .target = product.target,
        .optimize = .debug,
    });
    const test_net_debug = createNetModule(b, product.target, .debug);

    const integration_mod = b.createModule(.{
        .root_source_file = integration_runner,
        .target = product.target,
        .optimize = .debug,
        .link_libc = true,
    });
    integration_mod.addOptions("test_paths", process_paths);
    integration_mod.addImport("host_io", host_io_selected);
    integration_mod.addImport("test_net", test_net_debug);
    integration_mod.addImport("win_rwlock", b.createModule(.{
        .root_source_file = b.path("src/platform/compat/win_rwlock.zig"),
        .target = product.target,
        .optimize = .debug,
    }));
    project.addMacOSSysroot(b, integration_mod, product.target.result, opts.sysroot);
    project.link(b, integration_mod, product.target.result, product.deps_path, &deps.libraries);

    const translate_tls = project.addTranslateC(b, "tests/integration/tls.h", product.target, .debug, product.deps_path, product.verify, opts.sysroot);
    translate_tls.defineCMacro("NGHTTP2_STATICLIB", "1");
    translate_tls.defineCMacro("NGTCP2_STATICLIB", "1");
    translate_tls.defineCMacro("NGHTTP3_STATICLIB", "1");
    integration_mod.addImport("c_tls", translate_tls.createModule());

    const integration_exe = b.addTest(.{
        .name = "test-integration",
        .root_module = integration_mod,
        .filters = opts.test_filters,
        .test_runner = configureTestRunner(b, integration_mod, "test-integration", opts.test_timeout),
    });
    project.configureStaticLinkage(integration_exe, product.target.result);
    integration_exe.step.dependOn(product.verify);

    const integration_step = b.step("test-integration", "Build qiz and run local CLI and TLS integration tests (offline)");
    integration_step.dependOn(addSuiteRun(b, integration_exe, "run test-integration", foreign_reason, build_step));

    // 3. Host build-system regressions (`zig build test-build`)
    const build_mod = b.createModule(.{
        .root_source_file = build_runner,
        .target = b.graph.host,
        .optimize = .debug,
        .link_libc = true,
    });
    build_mod.addImport("build_tools", b.createModule(.{
        .root_source_file = b.path("build_support/api.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    }));

    const build_paths = b.addOptions();
    build_paths.addOption([]const u8, "root", options.rootPath(b, "."));
    build_paths.addOptionPath("zig", .zig_exe);
    build_paths.addOptionPath("deps_tool", tools.deps.getEmittedBin());
    build_paths.addOptionPath("zig_tool", tools.zig_tool.getEmittedBin());
    build_paths.addOptionPath("doctor_tool", tools.doctor.getEmittedBin());
    build_paths.addOptionPath("toolchain", b.path("build_support/zig-toolchain.cmake"));
    build_paths.addOption([]const u8, "host_triple", host_triple);
    build_paths.addOption([]const u8, "native_target_triple", targets.targetTriple(b, targets.native(b).result));
    build_mod.addOptions("build_test_paths", build_paths);

    const build_exe = b.addTest(.{
        .name = "test-build",
        .root_module = build_mod,
        .filters = opts.test_filters,
        .test_runner = configureTestRunner(b, build_mod, "test-build", opts.test_timeout),
    });
    const build_test_step = b.step("test-build", "Run host build-system regressions: deps, package, toolchain (offline)");
    build_test_step.dependOn(addSuiteRun(b, build_exe, "run test-build", null, null));

    // 4. Public network canaries (`zig build test-network`)
    const network_mod = b.createModule(.{
        .root_source_file = network_runner,
        .target = product.target,
        .optimize = .debug,
        .link_libc = true,
    });
    network_mod.addOptions("test_paths", process_paths);
    network_mod.addImport("host_io", host_io_selected);
    const network_exe = b.addTest(.{
        .name = "test-network",
        .root_module = network_mod,
        .filters = opts.test_filters,
        .test_runner = configureTestRunner(b, network_mod, "test-network", opts.test_timeout),
    });
    project.configureStaticLinkage(network_exe, product.target.result);

    const network_step = b.step("test-network", "Build qiz and run public DNS/QUIC/HTTPS/RDAP canaries (requires internet)");
    network_step.dependOn(addSuiteRun(b, network_exe, "run test-network", foreign_reason, build_step));

    // 5. Full aggregate (`zig build test-all`)
    const all_step = b.step("test-all", "Run all test suites (test, test-integration, test-build, test-network; requires internet)");
    all_step.dependOn(test_step);
    all_step.dependOn(integration_step);
    all_step.dependOn(build_test_step);
    all_step.dependOn(network_step);
}

fn configureTestRunner(
    b: *std.Build,
    root: *std.Build.Module,
    suite_name: []const u8,
    timeout: u32,
) std.Build.Step.Compile.TestRunner {
    const limits = b.addOptions();
    limits.addOption([]const u8, "suite_name", suite_name);
    limits.addOption(u32, "timeout_seconds", timeout);
    root.addOptions("test_limits", limits);
    root.addAnonymousImport("process_scope", .{
        .root_source_file = b.path("tests/support/process_scope.zig"),
        .link_libc = true,
    });
    return .{ .path = b.path("tests/support/runner.zig"), .mode = .simple };
}

fn addSuiteRun(
    b: *std.Build,
    compile: *std.Build.Step.Compile,
    run_name: []const u8,
    foreign_reason: ?[]const u8,
    extra_dep: ?*std.Build.Step,
) *std.Build.Step {
    if (foreign_reason) |reason| return &b.addFail(reason).step;
    const run = b.addRunArtifact(compile);
    run.setCwd(b.path("."));
    run.setName(run_name);
    run.stdio = .inherit;
    run.has_side_effects = true;
    if (extra_dep) |dep| run.step.dependOn(dep);
    return &run.step;
}

fn createNetModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("tests/support/net.zig"),
        .target = target,
        .optimize = optimize,
    });
}

/// Generates an isolated suite runner copying only that suite's test files so
/// edits in one suite do not invalidate caches for unrelated suites.
fn generateSuiteRunner(b: *std.Build, suite: SuiteSpec) std.Build.LazyPath {
    var test_files: std.ArrayList([]const u8) = .empty;
    defer test_files.deinit(b.allocator);

    for (suite.scan_roots) |scan_root| {
        collectTestFiles(b, &test_files, scan_root.dir_path, scan_root.recursive);
    }
    if (test_files.items.len == 0) {
        std.debug.panic("No test files found for suite {s}", .{suite.name});
    }
    std.mem.sort([]const u8, test_files.items, {}, lessThanString);

    const write_files = b.addWriteFiles();
    for (suite.scan_roots) |scan_root| {
        _ = write_files.addCopyDirectory(b.path(scan_root.dir_path), scan_root.dir_path, .{});
    }
    var out: std.Io.Writer.Allocating = .init(b.allocator);
    out.writer.print("// Auto-generated test suite entry for {s}.\ncomptime {{\n", .{suite.name}) catch @panic("OOM");
    for (test_files.items) |rel_path| {
        const import_path = runnerImportPath(rel_path);
        out.writer.print("    _ = @import(\"{f}\");\n", .{std.zig.fmtString(import_path)}) catch @panic("OOM");
    }
    out.writer.writeAll("}\n") catch @panic("OOM");
    const content = out.toOwnedSlice() catch @panic("OOM");
    return write_files.add(b.fmt("tests/runner_{s}.zig", .{suite.name}), content);
}

fn collectTestFiles(
    b: *std.Build,
    test_files: *std.ArrayList([]const u8),
    dir_path: []const u8,
    recursive: bool,
) void {
    b.dependOnDirectoryContents(b.path(dir_path));
    var dir = b.root.openDir(b.graph.io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => std.debug.panic("Missing test directory: {s}", .{dir_path}),
        else => std.debug.panic("Open test directory {s}: {s}", .{ dir_path, @errorName(err) }),
    };
    defer dir.close(b.graph.io);

    var iter = dir.iterate();
    while (iter.next(b.graph.io) catch |err| std.debug.panic("Scan test directory {s}: {s}", .{ dir_path, @errorName(err) })) |entry| {
        switch (entry.kind) {
            .file => {
                if (!std.mem.startsWith(u8, entry.name, "test_") or !std.mem.endsWith(u8, entry.name, ".zig")) continue;
                test_files.append(b.allocator, b.fmt("{s}/{s}", .{ dir_path, entry.name })) catch @panic("OOM");
            },
            .directory => {
                if (!recursive) continue;
                collectTestFiles(b, test_files, b.fmt("{s}/{s}", .{ dir_path, entry.name }), true);
            },
            else => continue,
        }
    }
}

fn runnerImportPath(rel_path: []const u8) []const u8 {
    const prefix = "tests/";
    if (!std.mem.startsWith(u8, rel_path, prefix)) {
        std.debug.panic("Test file path is outside tests/: {s}", .{rel_path});
    }
    return rel_path[prefix.len..];
}

fn lessThanString(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}
