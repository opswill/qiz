// Benchmark run-output tests using local DNS fixtures.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const readTestFile = fake_dns.readTestFile;
const FakeUdpBenchDns = fake_dns.FakeUdpBenchDns;

test "bench worker records invalid responses instead of aborting" {
    var server: FakeUdpBenchDns = .{ .wrong_question = true };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--count", "4", "--concurrency", "2", "--random-label", "8", "--timeout", "500ms", "--fail", "validation" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchFailCondition, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    try std.testing.expect(std.mem.find(u8, out.written(), "Requests:    4") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "validation    4") != null);
}

test "bench json summary includes server metadata and stats" {
    const port1 = try fake_dns.closedTcpPort();
    var opts: qiz.options.Options = .{ .command = .bench, .name = "example.com", .protocol = .dot, .output = .json, .json_requested = true, .bench_count = 1, .timeout_ms = 200 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "127.0.0.1", .host = "127.0.0.1", .port = port1 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"server\":{\"address\":\"127.0.0.1\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"total\":1") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"percentiles_approximate\":true") != null);
}

test "bench parallel loop records results" {
    const port = try fake_dns.closedTcpPort();
    var opts: qiz.options.Options = .{ .command = .bench, .name = "example.com", .protocol = .dot, .output = .json, .json_requested = true, .bench_count = 2, .bench_concurrency = 2, .timeout_ms = 200 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "127.0.0.1", .host = "127.0.0.1", .port = port });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"total\":2") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"failed\":2") != null);
}

test "bench human output uses readable duration and latency units" {
    const port = try fake_dns.closedTcpPort();
    var opts: qiz.options.Options = .{ .command = .bench, .name = "example.com", .protocol = .dot, .bench_count = 1, .timeout_ms = 200 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "127.0.0.1", .host = "127.0.0.1", .port = port });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Duration:    ") != null);
    try std.testing.expect(std.mem.find(u8, text, "s\n\nThroughput") != null);
    try std.testing.expect(std.mem.find(u8, text, "min        0.00 ms") != null);
}

test "bench human output includes non-default run configuration" {
    var opts: qiz.options.Options = .{
        .command = .bench,
        .name = "example.com",
        .protocol = .doh,
        .doh_method = .get,
        .http_version = .http2,
        .http_version_set = true,
        .doh_path = "/custom",
        .bench_count = 1,
        .bench_concurrency = 2,
        .bench_duration_ms = 1,
        .bench_connections = 2,
        .bench_rate = 10,
        .bench_random_label_len = 8,
        .fail_rcode = true,
        .fail_negative = true,
        .tls_server_name = "dns.example",
        .insecure = true,
    };
    defer opts.deinit(std.testing.allocator);
    var closed = try fake_dns.net.listen(0);
    const closed_port = closed.socket.address.getPort();
    closed.deinit(std.testing.io);
    try opts.servers.append(std.testing.allocator, .{ .original = "https://dns.example/custom", .host = "127.0.0.1", .port = closed_port, .doh_path = "/custom" });
    try opts.doh_headers.append(std.testing.allocator, .{
        .name = "Authorization",
        .lower_name = try std.testing.allocator.dupe(u8, "authorization"),
        .value = "Bearer bench-secret",
    });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    _ = qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer) catch {};
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "DoH/2") != null);
    try std.testing.expect(std.mem.find(u8, text, "Schedule:    duration 1ms") != null);
    try std.testing.expect(std.mem.find(u8, text, "Connections: 2") != null);
    try std.testing.expect(std.mem.find(u8, text, "Rate:        10 qps") != null);
    try std.testing.expect(std.mem.find(u8, text, "Random:      left-label 8") != null);
    try std.testing.expect(std.mem.find(u8, text, "Fail on:     rcode, negative") != null);
    try std.testing.expect(std.mem.find(u8, text, "HTTP:        GET /custom (HTTP/2), 1 custom header") != null);
    try std.testing.expect(std.mem.find(u8, text, "bench-secret") == null);
    try std.testing.expect(std.mem.find(u8, text, "TLS:         sni=dns.example, insecure=true, custom_ca=false") != null);
}

test "bench verbose emits diagnostics and warns when connections exceed concurrency" {
    var closed = try fake_dns.net.listen(0);
    const closed_port = closed.socket.address.getPort();
    closed.deinit(std.testing.io);

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{closed_port});
    defer std.testing.allocator.free(server_arg);

    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{
            "bench", server_arg, "--tcp", "example.com", "--count=1", "--concurrency=1", "--connections=4", "--timeout=200ms", "-v",
        });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        var err_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer err_out.deinit();
        _ = qiz.bench.runWithProgress(std.testing.io, std.testing.allocator, &opts, &out.writer, &err_out.writer) catch {};
        try std.testing.expect(std.mem.find(u8, err_out.written(), "note: --connections (4) exceeds --concurrency (1); extra connections are cycled across workers") != null);
        try std.testing.expect(std.mem.find(u8, out.written(), "Connections: 4") != null);
        try std.testing.expect(std.mem.find(u8, out.written(), "Timeout:     200ms") != null);
        try std.testing.expect(std.mem.find(u8, out.written(), "Retries:     0") != null);
        try std.testing.expect(std.mem.find(u8, out.written(), "Error Breakdown") != null);
    }

    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{
            "bench", server_arg, "--tcp", "example.com", "--count=1", "--concurrency=1", "--timeout=200ms", "--json", "-v",
        });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        _ = qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer) catch {};
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
        defer parsed.deinit();
        const diag = parsed.value.object.get("bench").?.object.get("diagnostics").?.object;
        try std.testing.expectEqual(@as(i64, 1), diag.get("concurrency").?.integer);
        try std.testing.expectEqual(@as(i64, 1), diag.get("connections").?.integer);
        try std.testing.expectEqual(@as(i64, 200), diag.get("timeout_ms").?.integer);
        try std.testing.expect(diag.get("errors").?.object.count() > 0);
    }
}

test "bench json escapes server names" {
    var opts: qiz.options.Options = .{ .command = .bench, .name = "example.com", .protocol = .dot, .output = .json, .json_requested = true, .bench_count = 1 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "bad", .host = "bad\"\\server\x01", .port = 853 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"address\":\"bad\\\"\\\\server\\u0001\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"protocol\":\"dot\"") != null);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, text, .{});
    defer parsed.deinit();
}

test "bench type option can repeat" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--type=A", "-t", "AAAA" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), opts.bench_types.items.len);
    try std.testing.expectEqual(@as(u16, 1), opts.bench_types.items[0]);
    try std.testing.expectEqual(@as(u16, 28), opts.bench_types.items[1]);
    try qiz.validate.options(&opts);
}

test "bench file line type conflicts with bench level type" {
    var file = try fake_dns.TempPath.init("queries.txt", "example.com A\n");
    defer file.deinit();
    const path = file.path;

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", path, "--type=AAAA" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchFileTypeConflict, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
}

test "bench file rejects extra fields" {
    var file = try fake_dns.TempPath.init("queries.txt", "example.com A IN extra\n");
    defer file.deinit();
    const path = file.path;

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", path, "--count=1" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.InvalidQueryFileLine, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
}

test "bench file accepts generic type and class mnemonics" {
    var file = try fake_dns.TempPath.init("queries.txt", "example.com TYPE65 CLASS3\n");
    defer file.deinit();
    const path = file.path;

    var server: fake_dns.FakeTcpDns = .{};
    try server.init();
    defer server.deinit();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "--tcp", "--file", path, "--count=1" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
}

test "bench jsonl path is opened before queries run" {
    var file = try fake_dns.TempPath.init("missing/out.jsonl", null);
    defer file.deinit();
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "example.com", "--count=1", "--jsonl", file.path });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.FileNotFound, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
}

test "bench jsonl escapes server and query names" {
    var file = try fake_dns.TempPath.init("escape.jsonl", null);
    defer file.deinit();
    const path = file.path;

    var opts: qiz.options.Options = .{ .command = .bench, .name = "quote\"name.example", .protocol = .dot, .bench_count = 1, .bench_jsonl = path };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "bad", .host = "bad\"\\server", .port = 853 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchNoSuccessfulQueries, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));

    const text = try readTestFile(path);
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"server\":\"bad\\\"\\\\server:853\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"name\":\"quote\\\"name.example\"") != null);
}

test "bench warmup accepts count and duration" {
    var count = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--warmup", "5" });
    defer count.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 5), count.bench_warmup_count);
    try std.testing.expectEqual(@as(?u64, null), count.bench_warmup_duration_ms);
    try qiz.validate.options(&count);

    var duration = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--warmup=250ms" });
    defer duration.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 0), duration.bench_warmup_count);
    try std.testing.expectEqual(@as(u64, 250), duration.bench_warmup_duration_ms.?);
    try qiz.validate.options(&duration);
}

test "bench progress reports error count and interrupt prints partial stats" {
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    // 1. Progress line includes err=0 on normal run.
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--count=8", "--concurrency=1", "--progress" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        var err_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer err_out.deinit();
        try qiz.bench.runWithProgress(std.testing.io, std.testing.allocator, &opts, &out.writer, &err_out.writer);
        try std.testing.expect(std.mem.find(u8, err_out.written(), "0 failed") != null);
    }

    // 2. Requesting interrupt during a rate-limited run stops early and prints partial JSON results.
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "example.com", "--count=100", "--rate=20", "--concurrency=1", "--json" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        const target_queries = server.queries.load(.seq_cst) + 2;
        const Trigger = struct {
            fn fire(srv: *fake_dns.FakeUdpBenchDns, want: u32) void {
                for (0..500) |_| {
                    if (srv.queries.load(.seq_cst) >= want) break;
                    std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake) catch break;
                }
                qiz.platform.signal.requestInterrupt();
            }
        };
        defer qiz.platform.signal.resetInterrupt();
        const thread = try std.Thread.spawn(.{}, Trigger.fire, .{ &server, target_queries });
        defer thread.join();

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try std.testing.expectError(error.BenchInterrupted, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
        defer parsed.deinit();
        const bench_obj = parsed.value.object.get("bench").?.object;
        try std.testing.expect(bench_obj.get("interrupted").?.bool);
        try std.testing.expect(bench_obj.get("success").?.integer >= 1);
        try std.testing.expect(bench_obj.get("total").?.integer < 100);
    }
}

test "bench aborts on ALPN probe failure before reporting HTTP/1 measurements" {
    const a = std.testing.allocator;
    const port = try fake_dns.closedTcpPort();
    const server = try a.print("@https://127.0.0.1:{d}", .{port});
    defer a.free(server);
    var opts = try qiz.cli.parse(a, &.{ "bench", server, "example.test", "-c1", "-T200ms" });
    defer opts.deinit(a);
    try qiz.validate.options(&opts);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    if (qiz.bench.run(std.testing.io, a, &opts, &out.writer)) |_| return error.ExpectedProbeFailure else |err| {
        try std.testing.expect(err != error.BenchNoSuccessfulQueries);
        try std.testing.expectEqual(@as(usize, 0), out.written().len);
    }
}
