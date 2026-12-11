// Binary entrypoint that delegates process execution to the qiz app module.
const std = @import("std");
const qiz = @import("qiz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var stdout_buf: [8192]u8 = undefined;
    var stderr_buf: [2048]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buf);
    var stderr_writer = std.Io.File.stderr().writer(init.io, &stderr_buf);
    const stdout = &stdout_writer.interface;
    const stderr = &stderr_writer.interface;
    defer stdout.flush() catch {};
    defer stderr.flush() catch {};

    const code = qiz.app.run(init.io, allocator, args[@min(1, args.len)..], stdout, stderr) catch |err| switch (err) {
        error.InvalidArguments, error.UnsupportedFeature => 2,
        else => blk: {
            try stderr.print("qiz: {s}\n", .{@errorName(err)});
            break :blk 1;
        },
    };
    try stdout.flush();
    try stderr.flush();
    if (code != 0) std.process.exit(@intCast(code));
}
