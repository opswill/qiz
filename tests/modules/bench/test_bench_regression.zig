// Regression tests for benchmark mux large EDNS templates and warmup/measured transitions.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

test "UDP mux supports EDNS query templates larger than 512 bytes" {
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "example.com", "--count=4", "--concurrency=2", "--padding=600", "--timeout=500", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"success\":4") != null);
}

test "TCP mux warmup followed by measured run succeeds with clean connections" {
    var server: fake_dns.FakeTcpDns = .{ .expected_accepts = 4, .expected_queries = 4 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "--tcp", "example.com", "--warmup=2", "--count=4", "--concurrency=2", "--connections=1", "--timeout=500", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"success\":4") != null);
}

test "warmup failures do not abort benchmark before measured phase" {
    const port = try fake_dns.closedTcpPort();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "--tcp", "example.com", "--warmup=1", "--count=2", "--concurrency=1", "--timeout=200", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    // Measured phase must still run and emit summary JSON before returning BenchNoSuccessfulQueries.
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    try std.testing.expect(std.mem.find(u8, out.written(), "\"total\":2") != null);
}
