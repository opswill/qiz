// Target triples, package platform names, default host ABI, and host execution predicates.
const std = @import("std");

pub fn defaultQuery(b: *std.Build) std.Target.Query {
    // Windows builds default to GNU ABI to match repository C dependencies.
    return if (b.graph.host.result.os.tag == .windows) .{ .abi = .gnu } else .{};
}

pub fn native(b: *std.Build) std.Build.ResolvedTarget {
    return b.resolveTargetQuery(defaultQuery(b));
}

pub fn targetTriple(b: *std.Build, target: std.Target) []const u8 {
    if (target.abi == .none) {
        return b.fmt("{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.os.tag) });
    }
    return b.fmt("{s}-{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.os.tag), @tagName(target.abi) });
}

pub fn platformName(b: *std.Build, target: std.Target) []const u8 {
    return switch (target.os.tag) {
        .linux => b.fmt("linux-{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.abi) }),
        .macos => b.fmt("macos-{s}", .{@tagName(target.cpu.arch)}),
        .windows => b.fmt("windows-{s}", .{@tagName(target.cpu.arch)}),
        .freebsd => b.fmt("freebsd-{s}", .{@tagName(target.cpu.arch)}),
        else => targetTriple(b, target),
    };
}

pub fn sameTarget(a: std.Target, b_target: std.Target) bool {
    return a.os.tag == b_target.os.tag and a.cpu.arch == b_target.cpu.arch and a.abi == b_target.abi;
}

pub fn canExecuteOnHost(target: std.Target, host: std.Target) bool {
    if (target.os.tag != host.os.tag or target.cpu.arch != host.cpu.arch) return false;
    return switch (target.os.tag) {
        .linux => target.abi == host.abi or target.abi.isMusl(),
        .windows => true,
        .macos => true,
        else => target.abi == host.abi,
    };
}
