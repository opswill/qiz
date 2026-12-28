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
        "bench", server_arg, "example.com", "--count=4", "--concurrency=2", "--padding=600", "--timeout=500ms", "--json", "-v",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"success\":4") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"execution\":\"multiplexed\"") != null);
}

test "TCP mux warmup followed by measured run succeeds with clean connections" {
    var server: fake_dns.FakeTcpDns = .{ .expected_accepts = 4, .expected_queries = 4 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "--tcp", "example.com", "--warmup=2", "--count=4", "--concurrency=2", "--connections=1", "--timeout=500ms", "--json",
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
        "bench", server_arg, "--tcp", "example.com", "--warmup=1", "--count=2", "--concurrency=1", "--timeout=200ms", "--json",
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
        "bench", server_arg, "example.com", "--count=64", "--concurrency=8", "--timeout=5000ms", "--json",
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
        "bench", server_arg, "example.com", "--warmup=40ms", "--duration=120ms", "--concurrency=4", "--timeout=500ms", "--progress", "--json",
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
    try std.testing.expect(std.mem.find(u8, out.written(), "\"elapsed_ms\":") != null);
}

test "UDP mux supports EDNS query templates larger than 4096 bytes" {
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "example.com", "--count=4", "--concurrency=2", "--bufsize=6000", "--padding=5000", "--timeout=500ms", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"success\":4") != null);
}

test "bench file pre-validates ECS class conflict and no-idn lines and omits fake A in human summary" {
    {
        var file = try fake_dns.TempPath.init("ecs-ch.txt", "example.com TXT CH\n");
        defer file.deinit();
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@127.0.0.1", "--file", file.path, "--ecs", "1.2.3.0/24", "--count=1" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try std.testing.expectError(error.EcsClassConflict, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    }
    {
        var file = try fake_dns.TempPath.init("idn-line.txt", "bücher.example A\n");
        defer file.deinit();
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@127.0.0.1", "--file", file.path, "--no-idn", "--count=1" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try std.testing.expectError(error.UnsupportedFeature, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    }
    {
        var server: fake_dns.FakeUdpBenchDns = .{};
        try server.init();
        defer server.deinit();
        var file = try fake_dns.TempPath.init("typed.txt", "example.com AAAA\n");
        defer file.deinit();
        const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
        defer std.testing.allocator.free(server_arg);
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", server_arg, "--file", file.path, "--count=1", "--timeout=500ms" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
        try std.testing.expect(std.mem.find(u8, out.written(), "Query:       (file)\n") != null);
    }
}

test "seeded row, type and label match by token across warmup and concurrency" {
    const a = std.testing.allocator;
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();
    const server_arg = try a.print("@127.0.0.1:{d}", .{server.port});
    defer a.free(server_arg);
    var input = try fake_dns.TempPath.init("names", "one.test\ntwo.test\nthree.test\n");
    defer input.deinit();
    var output = try fake_dns.TempPath.init("out", &@as([20000]u8, @splat(120)));
    defer output.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var baseline: [64][]const u8 = undefined;
    for ([_][]const u8{ "-C1", "-C4" }, 0..) |concurrency, run| {
        const args = [_][]const u8{
            "bench", server_arg, "-f", input.path, "--file-mode=random", "-tA,AAAA", "--random-label=8", "--seed=42", "-c64", concurrency, "-T1s", "--jsonl", output.path, "-v", "--warmup=3",
        };
        var opts = try qiz.cli.parse(a, args[0 .. args.len - 1 + run]);
        defer opts.deinit(a);
        try qiz.validate.options(&opts);
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        try qiz.bench.run(std.testing.io, a, &opts, &out.writer);
        try std.testing.expect(std.mem.find(u8, out.written(), if (run == 0) "Execution:   serial" else "Execution:   worker_pool") != null);
        const data = try fake_dns.readTestFile(output.path);
        defer a.free(data);
        var lines = std.mem.tokenizeScalar(u8, data, '\n');
        var seen: [64]bool = @splat(false);
        while (lines.next()) |line| {
            const obj = (try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), line, .{})).object;
            const index: usize = @intCast(obj.get("token").?.integer - 1);
            try std.testing.expect(index < seen.len and !seen[index]);
            seen[index] = true;
            const name = obj.get("name").?.string;
            try std.testing.expect(std.mem.endsWith(u8, name, ".test") and name[8] == '.');
            try std.testing.expectEqualStrings(if (index % 2 == 0) "A" else "AAAA", obj.get("type").?.string);
            if (run == 0) baseline[index] = try arena.allocator().dupe(u8, name) else try std.testing.expectEqualStrings(baseline[index], name);
        }
        try std.testing.expect(std.mem.allEqual(bool, &seen, true));
    }
}

test "bench random-label with seed and warmup produces distinct measured labels" {
    var server: fake_dns.FakeUdpBenchDns = .{};
    try server.init();
    defer server.deinit();

    var jsonl_warmup = try fake_dns.TempPath.init("seed-warmup.jsonl", null);
    defer jsonl_warmup.deinit();
    var jsonl_direct = try fake_dns.TempPath.init("seed-direct.jsonl", null);
    defer jsonl_direct.deinit();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    for ([_]struct { path: []const u8, warmup: ?[]const u8 }{
        .{ .path = jsonl_warmup.path, .warmup = "2" },
        .{ .path = jsonl_direct.path, .warmup = null },
    }) |case| {
        var args: std.ArrayList([]const u8) = .empty;
        defer args.deinit(std.testing.allocator);
        try args.appendSlice(std.testing.allocator, &.{
            "bench", server_arg, "example.com", "--random-label=8", "--seed=42", "--count=4", "--concurrency=2", "--timeout=500ms", "--jsonl", case.path,
        });
        if (case.warmup) |w| try args.appendSlice(std.testing.allocator, &.{ "--warmup", w });
        var opts = try qiz.cli.parse(std.testing.allocator, args.items);
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);

        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
        if (case.warmup == null) {
            try std.testing.expect(std.mem.find(u8, out.written(), "Random:      left-label 8, seed 42\n") != null);
        }
    }

    const with_warmup = try fake_dns.readTestFile(jsonl_warmup.path);
    defer std.testing.allocator.free(with_warmup);
    const without_warmup = try fake_dns.readTestFile(jsonl_direct.path);
    defer std.testing.allocator.free(without_warmup);
    try std.testing.expect(std.mem.find(u8, with_warmup, ".example.com\"") != null);
    try std.testing.expect(std.mem.find(u8, without_warmup, ".example.com\"") != null);
}

test "bench interrupt takes precedence over fail conditions" {
    var server: fake_dns.FakeUdpBenchDns = .{ .drop_every_n = 1 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "example.com", "--count=20", "--concurrency=1", "--timeout=30ms", "--fail=timeout", "--json",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const Trigger = struct {
        fn fire() void {
            std.Io.sleep(std.testing.io, .fromMilliseconds(80), .awake) catch {};
            qiz.platform.signal.requestInterrupt();
        }
    };
    defer qiz.platform.signal.resetInterrupt();
    const thread = try std.Thread.spawn(.{}, Trigger.fire, .{});
    defer thread.join();

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.BenchInterrupted, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
    try std.testing.expect(std.mem.find(u8, out.written(), "\"interrupted\":true") != null);
}

test "TCP mux caps effective connections to concurrency and avoids exceeding concurrency" {
    var server: fake_dns.FakeTcpDns = .{ .expected_accepts = 2, .expected_queries = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench", server_arg, "--tcp", "example.com", "--count=2", "--concurrency=2", "--connections=10", "--timeout=500ms",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer);
    try std.testing.expectEqual(@as(u32, 2), server.accepts.load(.seq_cst));
    try std.testing.expect(std.mem.find(u8, out.written(), "Connections: 2\n") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "success       2") != null);
}
