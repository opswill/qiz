// UDP benchmark multiplexing behavior tests.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeUdpBenchDns = fake_dns.FakeUdpBenchDns;

fn runBench(server: *FakeUdpBenchDns, extra_args: []const []const u8) ![]u8 {
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(std.testing.allocator);
    try args.appendSlice(std.testing.allocator, &.{ "bench", server_arg, "udp-multiplex.example" });
    try args.appendSlice(std.testing.allocator, extra_args);

    var opts = try qiz.cli.parse(std.testing.allocator, args.items);
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    return out.toOwnedSlice();
}

test "bench udp multi-in-flight completes every query" {
    var server: FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const text = try runBench(&server, &.{ "--count", "64", "--concurrency", "8", "--timeout", "2000" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Requests:    64") != null);
    try std.testing.expect(std.mem.find(u8, text, "Latency (percentiles approximate)") != null);
    try std.testing.expect(std.mem.find(u8, text, "Latency Histogram") != null);
    try std.testing.expect(std.mem.find(u8, text, "success       64") != null);
    try std.testing.expectEqual(@as(u32, 64), server.queries.load(.seq_cst));
}

test "bench udp multi-in-flight accepts explicit socket pool" {
    var server: FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const text = try runBench(&server, &.{ "--count", "32", "--concurrency", "8", "--connections", "2", "--timeout", "2000" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Requests:    32") != null);
    try std.testing.expect(std.mem.find(u8, text, "success       32") != null);
    try std.testing.expectEqual(@as(u32, 32), server.queries.load(.seq_cst));
}

test "bench udp multi-in-flight records timeouts under loss and terminates" {
    var server: FakeUdpBenchDns = .{ .drop_every_n = 4 };
    try server.init();
    defer server.deinit();

    const text = try runBench(&server, &.{ "--count", "32", "--concurrency", "8", "--timeout", "200" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Requests:    32") != null);
    try std.testing.expect(std.mem.find(u8, text, "timeout       8") != null);
    try std.testing.expect(std.mem.find(u8, text, "success       24") != null);
}

test "bench udp multi-in-flight splits queries across servers" {
    var first: FakeUdpBenchDns = .{};
    try first.init();
    defer first.deinit();
    var second: FakeUdpBenchDns = .{};
    try second.init();
    defer second.deinit();

    const first_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{first.port});
    defer std.testing.allocator.free(first_arg);
    const second_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{second.port});
    defer std.testing.allocator.free(second_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", first_arg, second_arg, "udp-multiplex.example", "--count", "16", "--concurrency", "4", "--timeout", "2000" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Requests:    32") != null);
    try std.testing.expectEqual(@as(u32, 16), first.queries.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 16), second.queries.load(.seq_cst));
}

test "bench udp multi-in-flight rejects mismatched question" {
    var server: FakeUdpBenchDns = .{ .wrong_question = true };
    try server.init();
    defer server.deinit();

    try std.testing.expectError(error.BenchNoSuccessfulQueries, runBench(&server, &.{ "--count", "8", "--concurrency", "4", "--timeout", "2000" }));
}

test "bench udp multi-in-flight honors bufsize above 4096" {
    var server: FakeUdpBenchDns = .{ .response_padding_len = 4500 };
    try server.init();
    defer server.deinit();

    const text = try runBench(&server, &.{ "--count", "4", "--concurrency", "2", "--timeout", "2000", "--bufsize=5000" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Requests:    4") != null);
    try std.testing.expect(std.mem.find(u8, text, "success       4") != null);
    try std.testing.expect(std.mem.find(u8, text, "max=4096") == null);
}

test "bench udp duration terminates under continuous local responses" {
    var server: FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
    const text = try runBench(&server, &.{ "--duration", "100ms", "--concurrency", "8", "--timeout", "200" });
    defer std.testing.allocator.free(text);
    const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
    try std.testing.expect(elapsed_ms >= 100);
    try std.testing.expect(elapsed_ms < 1500);
    try std.testing.expect(server.queries.load(.seq_cst) > 0);
}

test "rate limited duration does not wait for requests beyond its deadline" {
    for ([_][]const u8{ "1", "3" }) |concurrency| {
        var server: FakeUdpBenchDns = .{};
        try server.init();
        defer server.deinit();
        const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
        const text = try runBench(&server, &.{ "--duration=100ms", "--rate=1", "--concurrency", concurrency, "--timeout=200" });
        defer std.testing.allocator.free(text);
        const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
        try std.testing.expect(elapsed_ms >= 100);
        try std.testing.expect(elapsed_ms < 750);
        try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
    }
}

test "serial and rate limited UDP reuse honor advertised response sizes" {
    var server: FakeUdpBenchDns = .{ .response_padding_len = 4500 };
    try server.init();
    defer server.deinit();
    for ([_][]const u8{ "1", "2" }) |concurrency| {
        const text = try runBench(&server, &.{ "--count=4", "--concurrency", concurrency, "--rate=100", "--timeout=500", "--bufsize=5000" });
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "success       4") != null);
    }
    try std.testing.expectEqual(@as(u32, 8), server.queries.load(.seq_cst));
}
