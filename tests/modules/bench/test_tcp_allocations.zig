// Allocation-failure coverage for TCP mux worker initialization across all stream-poller platforms.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

test "TCP mux initialization releases partially initialized connections" {
    if (comptime !qiz.platform.io_events.supportsStreamPoller()) return error.SkipZigTest;

    var listener = try fake_dns.net.listen(0);
    defer listener.deinit(std.testing.io);
    const port = listener.socket.address.getPort();

    const fd0 = try qiz.platform.net.connectStream("127.0.0.1", port, .ipv4, null, 0, 2000);
    defer qiz.platform.net.close(fd0);
    const peer0 = try fake_dns.net.accept(&listener, 2000);
    defer peer0.close(std.testing.io);

    const fd1 = try qiz.platform.net.connectStream("127.0.0.1", port, .ipv4, null, 0, 2000);
    defer qiz.platform.net.close(fd1);
    const peer1 = try fake_dns.net.accept(&listener, 2000);
    defer peer1.close(std.testing.io);

    var opts: qiz.options.Options = .{ .protocol = .tcp, .bench_concurrency = 2, .name = "example.com" };
    defer opts.deinit(std.testing.allocator);
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);
    const config: qiz.bench_tcp.Config = .{
        .io = std.testing.io,
        .opts = &opts,
        .refs = &.{
            .{ .fd = fd0, .server_index = 0 },
            .{ .fd = fd1, .server_index = 0 },
        },
        .template = packet,
        .count_per_server = 0,
        .duration_ms = null,
        .server_count = 1,
        .stats = null,
        .server_stats = &.{},
        .jsonl = null,
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initWithAllocator, .{config});
}

fn initWithAllocator(allocator: std.mem.Allocator, config: qiz.bench_tcp.Config) !void {
    _ = try qiz.bench_tcp.run(allocator, config);
}
