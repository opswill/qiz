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

test "UDP mux exits promptly on interrupt without waiting for in-flight timeout" {
    var server: fake_dns.FakeUdpBenchDns = .{ .drop_every_n = 1 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "example.com", "--count=64", "--concurrency=8", "--timeout=5000", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const Trigger = struct {
        fn fire() void {
            std.Io.sleep(std.testing.io, .fromMilliseconds(40), .awake) catch {};
            qiz.platform.signal.requestInterrupt();
        }
    };
    defer qiz.platform.signal.resetInterrupt();
    const thread = try std.Thread.spawn(.{}, Trigger.fire, .{});
    defer thread.join();

    const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchInterrupted, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
    try std.testing.expect(elapsed_ms < 1000);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"interrupted\":true") != null);
}

test "UDP mux warmup resets cleanly and sub-second duration progress uses ms units" {
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "example.com", "--warmup=40ms", "--duration=120ms", "--concurrency=4", "--timeout=500", "--progress", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    var err_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer err_out.deinit();
    try qiz.bench.runWithProgress(std.testing.io, std.testing.allocator, &opts, &out.writer, &err_out.writer);
    try std.testing.expect(std.mem.find(u8, err_out.written(), "/120ms") != null);
    try std.testing.expect(std.mem.find(u8, err_out.written(), "0 failed") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"failed\":0") != null);
}
