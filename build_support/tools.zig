// Compiles each host-side build helper once per build graph so steps and tests share artifacts.
const std = @import("std");

pub const HostTools = struct {
    deps: *std.Build.Step.Compile,
    zig_tool: *std.Build.Step.Compile,
    package: *std.Build.Step.Compile,
    doctor: *std.Build.Step.Compile,

    pub fn init(b: *std.Build) HostTools {
        return .{
            .deps = hostExe(b, "qiz-deps", "build_support/deps_tool.zig", .debug),
            .zig_tool = hostExe(b, "qiz-zig-tool", "build_support/zig_tool.zig", .debug),
            .package = hostExe(b, "qiz-package", "build_support/package.zig", .safe),
            .doctor = hostExe(b, "qiz-doctor", "build_support/doctor.zig", .debug),
        };
    }

    fn hostExe(
        b: *std.Build,
        name: []const u8,
        source: []const u8,
        optimize: std.lang.Optimize,
    ) *std.Build.Step.Compile {
        return b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(source),
                .target = b.graph.host,
                .optimize = optimize,
            }),
        });
    }
};
