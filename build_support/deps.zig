// Dependency artifact manifest and dependency build-step registration.
const std = @import("std");
const options = @import("options.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

pub const libraries = [_][]const u8{
    "libssl.a",
    "libcrypto.a",
    "libnghttp2.a",
    "libngtcp2.a",
    "libngtcp2_crypto_boringssl.a",
    "libnghttp3.a",
};

pub const headers = [_][]const u8{
    "openssl/base.h",
    "openssl/evp.h",
    "openssl/pem.h",
    "openssl/ssl.h",
    "openssl/x509v3.h",
    "nghttp2/nghttp2.h",
    "ngtcp2/ngtcp2.h",
    "ngtcp2/ngtcp2_crypto.h",
    "ngtcp2/ngtcp2_crypto_boringssl.h",
    "nghttp3/nghttp3.h",
};

pub const Registration = struct {
    install_dir: []const u8,
    verify_step: *std.Build.Step,
};

pub fn register(b: *std.Build, tools: HostTools, opts: options.Options) Registration {
    const target = opts.target.result;
    const triple = targets.targetTriple(b, target);
    const install_dir = opts.depsPathFor(b, target);

    const lock_path = opts.deps_lock;
    const sysroot = opts.sysroot orelse "";
    const resolve = dependencyRun(b, tools, &.{ "resolve", lock_path });
    b.step("deps-resolve", "Resolve upstream C dependency revisions and atomically update the lock file").dependOn(&resolve.step);

    const fetch = dependencyRun(b, tools, &.{ "fetch", lock_path });
    b.step("deps-fetch", "Shallow-fetch locked C dependency commits into deps/src").dependOn(&fetch.step);

    const verify_args = &.{ "verify", lock_path, triple, sysroot, install_dir };
    const verify = dependencyRun(b, tools, verify_args);
    verify.setName(b.fmt("verify-deps-{s}", .{triple}));
    b.step("deps-verify", "Verify selected-target C artifacts and locked build fingerprint (does not build)").dependOn(&verify.step);

    const fingerprint = dependencyRun(b, tools, &.{ "fingerprint", lock_path, triple, sysroot });
    b.step("deps-fingerprint", "Print selected-target SHA-256 dependency cache fingerprint (does not build)").dependOn(&fingerprint.step);

    const build_run = dependencyRun(b, tools, &.{ "build", lock_path, triple, sysroot, install_dir });
    build_run.addFileArg(b.path("build_support/zig-toolchain.cmake"));
    build_run.addFileArg(tools.zig_tool.getEmittedBin());
    build_run.addFileArg(.zig_exe);
    b.step("deps", "Build selected-target static C dependencies from locked sources in deps/src").dependOn(&build_run.step);

    return .{
        .install_dir = install_dir,
        .verify_step = &verify.step,
    };
}

fn dependencyRun(b: *std.Build, tools: HostTools, args: []const []const u8) *std.Build.Step.Run {
    const run = b.addRunArtifact(tools.deps);
    run.setCwd(b.path("."));
    run.addArgs(args);
    run.has_side_effects = true;
    return run;
}
