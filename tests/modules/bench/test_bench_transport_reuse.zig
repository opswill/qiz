// Benchmark transport reuse behavior tests.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeTcpDns = fake_dns.FakeTcpDns;
const readTestFile = fake_dns.readTestFile;

test "UDP bench fallback validates TC and records the actual TCP transport" {
    for ([_]bool{ false, true }) |wrong_id| {
        var udp: fake_dns.FakeUdpDns = .{ .truncated = true, .wrong_transaction_id = wrong_id };
        var tcp: FakeTcpDns = .{};
        try fake_dns.initUdpTcpPair(&udp, &tcp);
        defer udp.deinit();
        defer tcp.deinit();
        var file = try fake_dns.TempPath.init("fallback.jsonl", null);
        defer file.deinit();
        const path = file.path;
        const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{udp.port});
        defer std.testing.allocator.free(server_arg);
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--count=1", "--concurrency=1", "--timeout=500", "--jsonl", path });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        if (wrong_id) {
            try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
            try std.testing.expectEqual(@as(u32, 0), tcp.queries.load(.seq_cst));
        } else {
            try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
            const jsonl = try readTestFile(path);
            defer std.testing.allocator.free(jsonl);
            try std.testing.expect(std.mem.find(u8, jsonl, "\"protocol\":\"tcp\"") != null);
            try std.testing.expectEqual(@as(u32, 1), tcp.queries.load(.seq_cst));
        }
    }
}

test "TCP mux retires connections that close during large queued writes" {
    var server: FakeTcpDns = .{};
    try server.init();
    defer server.deinit();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count=8", "--concurrency=4", "--connections=1", "--bufsize=65535", "--padding=65491", "--timeout=200", "--json" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const stats = parsed.value.object.get("bench").?.object;
    try std.testing.expectEqual(@as(i64, 8), stats.get("total").?.integer);
    try std.testing.expectEqual(@as(i64, 1), stats.get("success").?.integer);
    try std.testing.expectEqual(@as(i64, 7), stats.get("failed").?.integer);
}

test "bench tcp mux sends a maximum DNS stream frame" {
    var server: FakeTcpDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count=1", "--concurrency=2", "--bufsize=65535", "--padding=65491", "--timeout=500" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
}

test "bench tcp mux receives a maximum DNS stream frame" {
    var server: FakeTcpDns = .{ .response_padding_len = 65491, .split_last_byte = true };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count=1", "--concurrency=2", "--timeout=500" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
    try std.testing.expect(std.mem.find(u8, out.written(), "success       1") != null);
}

test "bench tcp default connections reuse a single stream" {
    var server: FakeTcpDns = .{ .expected_queries = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count", "2", "--timeout", "200", "--fail", "network" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.accepts.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "bench tcp connections round robin serial pool" {
    var server: FakeTcpDns = .{ .expected_accepts = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--connections", "2", "--count", "2", "--timeout", "200", "--fail", "network" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 2), server.accepts.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "bench tcp connections are leased across parallel workers" {
    var server: FakeTcpDns = .{ .expected_queries = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--connections", "1", "--concurrency", "2", "--count", "2", "--timeout", "500", "--fail", "network" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.accepts.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "bench tcp mux records a closed connection without aborting" {
    var server: FakeTcpDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count", "2", "--concurrency", "2", "--timeout", "500" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "success       1") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "network       1") != null);
}

test "bench tcp mux records preconnect failures per server" {
    var server: FakeTcpDns = .{ .expected_queries = 2 };
    try server.init();
    defer server.deinit();

    const closed_port = try closedTcpPort();
    const good_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(good_arg);
    const closed_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{closed_port});
    defer std.testing.allocator.free(closed_arg);

    // Windows TCP retries SYN after loopback RST for ~2s before reporting WSAECONNREFUSED.
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", good_arg, closed_arg, "example.com", "--tcp", "--count", "2", "--concurrency", "2", "--timeout", "5000" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "Requests:    4") != null);
    try std.testing.expect(std.mem.find(u8, text, "success       2") != null);
    try std.testing.expect(std.mem.find(u8, text, "network       2") != null);
}

test "bench cookie state is shared per server" {
    var server: FakeTcpDns = .{
        .expected_queries = 2,
        .response_server_cookie = &.{ 9, 10, 11, 12, 13, 14, 15, 16 },
        .expected_cookie_lens = &.{ 8, 16 },
    };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--cookie", "--connections", "1", "--count", "2", "--timeout", "500", "--fail", "network" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.accepts.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "bench warmup reuses connection and cookie state" {
    var server: FakeTcpDns = .{
        .expected_queries = 2,
        .response_server_cookie = &.{ 1, 3, 5, 7, 9, 11, 13, 15 },
        .expected_cookie_lens = &.{ 8, 16 },
    };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--cookie", "--connections", "1", "--warmup", "1", "--count", "1", "--timeout", "500", "--fail", "network" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.accepts.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "bench records badcookie extended rcode" {
    var server: FakeTcpDns = .{ .response_header_rcode = 7, .response_extended_rcode = 1 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--cookie", "--connections", "1", "--count", "1", "--timeout", "500", "--json" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"badcookie\":1") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"BADCOOKIE\":1") != null);
}

test "bench jsonl names badvers extended rcode" {
    var server: FakeTcpDns = .{ .response_header_rcode = 0, .response_extended_rcode = 1 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var file = try fake_dns.TempPath.init("badvers.jsonl", null);
    defer file.deinit();
    const path = file.path;

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count", "1", "--timeout", "500", "--jsonl", path });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try readTestFile(path);
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"rcode\":\"BADVERS\"") != null);
}

test "bench jsonl keeps unknown extended rcode number" {
    var server: FakeTcpDns = .{ .response_header_rcode = 1, .response_extended_rcode = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var file = try fake_dns.TempPath.init("unknown-rcode.jsonl", null);
    defer file.deinit();
    const path = file.path;

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count", "1", "--timeout", "500", "--jsonl", path });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try readTestFile(path);
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"rcode\":\"RCODE33\"") != null);
}

test "bench summary records badvers extended rcode" {
    var server: FakeTcpDns = .{ .response_header_rcode = 0, .response_extended_rcode = 1 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--tcp", "--count", "1", "--timeout", "500", "--json" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"badvers\":1") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"BADVERS\":1") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"other\":0") != null);
}

fn closedTcpPort() !u16 {
    var listener = try fake_dns.net.listen(0);
    defer listener.deinit(std.testing.io);
    return listener.socket.address.getPort();
}
