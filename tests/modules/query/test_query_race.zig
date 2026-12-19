// Query transport fallback, resolved_ip, and single-server CLI contract tests.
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

test "execute query falls back sequentially across internal resolver list" {
    var invalid: FakeUdpBenchDns = .{ .wrong_question = true };
    try invalid.init();
    defer invalid.deinit();
    var valid: FakeUdpDns = .{};
    try valid.init();
    defer valid.deinit();

    var opts: qiz.options.Options = .{ .name = "example.com", .retries = 0, .timeout_ms = 500 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "127.0.0.1", .host = "127.0.0.1", .port = invalid.port });
    try opts.servers.append(std.testing.allocator, .{ .original = "127.0.0.1", .host = "127.0.0.1", .port = valid.port });
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    var result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), result.server_index);
}

test "udp query populates resolved_ip for direct endpoints" {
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
}
