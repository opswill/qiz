// Re-exports host build-support modules for offline build-system tests.
pub const host_io = @import("host_io.zig");
pub const targets = @import("targets.zig");
pub const deps = @import("deps.zig");
pub const deps_tool = @import("deps_tool.zig");
pub const package = @import("package.zig");
