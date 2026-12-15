// Query race and server-strategy tests using local DNS fixtures.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeTcpDns = fake_dns.FakeTcpDns;
const FakeUdpBenchDns = fake_dns.FakeUdpBenchDns;
const FakeUdpDns = fake_dns.FakeUdpDns;

test "udp validates a truncated response before TCP fallback" {
    var server: FakeUdpDns = .{ .truncated = true, .wrong_transaction_id = true };
    try server.init();
    defer server.deinit();
    var opts: qiz.options.Options = .{ .name = "example.com", .retries = 0, .timeout_ms = 200 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = server.port });
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);
    try std.testing.expectError(error.TransactionIdMismatch, qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet));
}

test "udp falls back to TCP for a matching truncated response" {
    var udp_server: FakeUdpDns = .{ .truncated = true };
    var tcp_server: FakeTcpDns = .{};
    try fake_dns.initUdpTcpPair(&udp_server, &tcp_server);
    defer udp_server.deinit();
    defer tcp_server.deinit();
    var opts: qiz.options.Options = .{ .name = "example.com", .retries = 0, .timeout_ms = 500 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = udp_server.port });
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);
    var result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.tcp, result.protocol);
    try std.testing.expectEqual(@as(u32, 1), tcp_server.queries.load(.seq_cst));
}

test "udp race releases only initialized IDN hosts on conversion failure" {
    var opts: qiz.options.Options = .{ .server_strategy = .race, .retries = 0 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.appendSlice(std.testing.allocator, &.{
        .{ .original = "ascii", .host = "localhost", .port = 53 },
        .{ .original = "idn", .host = "b\xc3\xbccher.example", .port = 53 },
        .{ .original = "invalid", .host = "\xff", .port = 53 },
    });
    try std.testing.checkAllAllocationFailures(std.testing.allocator, queryInvalidIdn, .{&opts});
}

fn queryInvalidIdn(allocator: std.mem.Allocator, opts: *const qiz.options.Options) !void {
    const result = qiz.execute.query(std.testing.io, allocator, opts, &.{});
    if (result) |value| {
        var owned = value;
        owned.deinit(allocator);
        return error.ExpectedInvalidHost;
    } else |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expectEqual(error.InvalidIdnName, err);
    }
}

test "tcp race allocation failure after joining workers cleans up exactly once" {
    for ([_]usize{ 2, 3 }) |fail_index| {
        var server: FakeTcpDns = .{};
        try server.init();
        defer server.deinit();
        var opts: qiz.options.Options = .{
            .name = "example.com",
            .protocol = .tcp,
            .server_strategy = .race,
            .retries = 0,
            .timeout_ms = 500,
        };
        defer opts.deinit(std.testing.allocator);
        try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = server.port });
        try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = server.port });
        const packet = try qiz.query.build(std.testing.allocator, &opts);
        defer std.testing.allocator.free(packet);
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        try std.testing.expectError(error.OutOfMemory, qiz.execute.query(std.testing.io, failing.allocator(), &opts, packet));
    }
}

test "tcp race cancels the slower request" {
    var slow: FakeTcpDns = .{ .response_delay_ms = 2500 };
    try slow.init();
    defer slow.deinit();
    var fast: FakeTcpDns = .{};
    try fast.init();
    defer fast.deinit();

    const slow_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{slow.port});
    defer std.testing.allocator.free(slow_arg);
    const fast_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{fast.port});
    defer std.testing.allocator.free(fast_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
    try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ slow_arg, fast_arg, "--tcp", "example.com", "--server-strategy=race", "--retries=0", "--timeout=3000" }, &stdout.writer, &stderr.writer));
    const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
    try std.testing.expect(elapsed_ms < 1500);
}

test "udp race ignores an invalid first response" {
    var invalid: FakeUdpBenchDns = .{ .wrong_question = true };
    try invalid.init();
    defer invalid.deinit();
    var valid: FakeUdpDns = .{ .response_delay_ms = 50 };
    try valid.init();
    defer valid.deinit();

    const invalid_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{invalid.port});
    defer std.testing.allocator.free(invalid_arg);
    const valid_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{valid.port});
    defer std.testing.allocator.free(valid_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ invalid_arg, valid_arg, "example.com", "--server-strategy=race", "--retries=0", "--timeout=500" }, &stdout.writer, &stderr.writer));
    const text = try stdout.toOwnedSlice();
    defer std.testing.allocator.free(text);
    const expected_server = try std.testing.allocator.print("127.0.0.1:{d}", .{valid.port});
    defer std.testing.allocator.free(expected_server);
    try std.testing.expect(std.mem.find(u8, text, expected_server) != null);
}

test "all json queries every server and reports partial failure in json" {
    var invalid: FakeUdpBenchDns = .{ .wrong_question = true };
    try invalid.init();
    defer invalid.deinit();
    var valid: FakeUdpDns = .{};
    try valid.init();
    defer valid.deinit();

    const invalid_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{invalid.port});
    defer std.testing.allocator.free(invalid_arg);
    const valid_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{valid.port});
    defer std.testing.allocator.free(valid_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ invalid_arg, valid_arg, "example.com", "--server-strategy=all", "--json", "--retries=0", "--timeout=500" }, &stdout.writer, &stderr.writer));
    try std.testing.expectEqual(@as(u32, 1), valid.queries.load(.seq_cst));
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, stdout.written(), .{});
    defer parsed.deinit();
    const responses = parsed.value.object.get("responses").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), responses.len);
    try std.testing.expectEqualStrings("InvalidDnsResponse", responses[0].object.get("error").?.object.get("code").?.string);
    try std.testing.expect(responses[1].object.get("response") != null);
}

test "udp query and udp race populate resolved_ip for direct endpoints" {
    var server: FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    var opts: qiz.options.Options = .{ .name = "example.com", .retries = 0, .timeout_ms = 500 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = server.port });
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    var direct = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer direct.deinit(std.testing.allocator);
    try std.testing.expect(direct.resolved_ip != null);
    try std.testing.expectEqualStrings("127.0.0.1", direct.resolved_ip.?);

    opts.server_strategy = .race;
    try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = server.port });
    var raced = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer raced.deinit(std.testing.allocator);
    try std.testing.expect(raced.resolved_ip != null);
    try std.testing.expectEqualStrings("127.0.0.1", raced.resolved_ip.?);
}
