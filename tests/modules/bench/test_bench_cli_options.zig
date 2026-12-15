// Benchmark CLI option parsing and validation tests.
const std = @import("std");
const qiz = @import("qiz");

test "bench file mode does not require positional name" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "--file", "queries.txt", "--file-mode", "random", "--shuffle", "--seed", "7", "--count", "2", "--jsonl", "out.jsonl" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Command.bench, opts.command);
    try std.testing.expectEqualStrings("queries.txt", opts.query_file.?);
    try std.testing.expectEqual(qiz.options.BenchFileMode.random, opts.bench_file_mode);
    try std.testing.expect(opts.bench_shuffle);
    try std.testing.expectEqual(@as(u64, 7), opts.bench_seed.?);
    try std.testing.expectEqualStrings("out.jsonl", opts.bench_jsonl.?);
    try qiz.validate.options(&opts);
}

test "bench file rejects global class but accepts a type set" {
    var class_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", "queries.txt", "--class", "CLASS3" });
    defer class_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.BenchFileConflict, qiz.validate.options(&class_conflict));

    var types = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", "queries.txt", "--type", "A", "--type", "AAAA" });
    defer types.deinit(std.testing.allocator);
    try qiz.validate.options(&types);
    try std.testing.expectEqual(@as(usize, 2), types.bench_types.items.len);
}

test "bench options accept equals form" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "--file=queries.txt", "--file-mode=random", "--shuffle", "--seed=7", "--count=2", "--jsonl=out.jsonl", "--fail=rcode", "--fail=negative", "--random-label=8", "--rate=10", "--warmup=3" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Command.bench, opts.command);
    try std.testing.expectEqualStrings("queries.txt", opts.query_file.?);
    try std.testing.expectEqual(qiz.options.BenchFileMode.random, opts.bench_file_mode);
    try std.testing.expectEqual(@as(u64, 7), opts.bench_seed.?);
    try std.testing.expectEqual(@as(u32, 2), opts.bench_count);
    try std.testing.expectEqualStrings("out.jsonl", opts.bench_jsonl.?);
    try std.testing.expect(opts.fail_rcode);
    try std.testing.expect(opts.fail_negative);
    try std.testing.expectEqual(@as(u8, 8), opts.bench_random_label_len);
    try std.testing.expectEqual(@as(u32, 10), opts.bench_rate.?);
    try std.testing.expectEqual(@as(u32, 3), opts.bench_warmup_count);
    try qiz.validate.options(&opts);
}

test "bench uses all servers with json summary" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--json", "--count=1" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), opts.servers.items.len);
    try std.testing.expectEqual(qiz.options.ServerStrategy.all, opts.server_strategy);
    try std.testing.expectEqual(qiz.options.OutputMode.json, opts.output);
    try qiz.validate.options(&opts);
}

test "bench concurrency supports implemented transports" {
    var zero = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--concurrency=0" });
    defer zero.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidCount, qiz.validate.options(&zero));

    var udp = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--concurrency=2" });
    defer udp.deinit(std.testing.allocator);
    try qiz.validate.options(&udp);

    var tcp = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--tcp", "--concurrency=2" });
    defer tcp.deinit(std.testing.allocator);
    try qiz.validate.options(&tcp);

    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@tls://1.1.1.1", "example.com", "--concurrency=2" });
    defer dot.deinit(std.testing.allocator);
    try qiz.validate.options(&dot);

    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.google/dns-query", "example.com", "--concurrency=2" });
    defer doh.deinit(std.testing.allocator);
    try qiz.validate.options(&doh);

    var doh3 = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.adguard-dns.com/dns-query", "example.com", "--http3", "--concurrency=2" });
    defer doh3.deinit(std.testing.allocator);
    try qiz.validate.options(&doh3);

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@quic://dns.adguard-dns.com", "example.com", "--concurrency=2" });
    defer doq.deinit(std.testing.allocator);
    try qiz.validate.options(&doq);
}

test "bench uses all servers and rejects server strategy" {
    var default_all = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--count=1" });
    defer default_all.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.ServerStrategy.all, default_all.server_strategy);
    try qiz.validate.options(&default_all);

    var explicit = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--server-strategy=all", "--count=1" });
    defer explicit.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&explicit));
}

test "bench fail conditions and progress parse" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--fail", "rcode", "--fail", "negative", "--fail", "validation", "--random-label", "8", "--duration", "2s", "--rate", "10", "--progress" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expect(opts.fail_rcode);
    try std.testing.expect(opts.fail_negative);
    try std.testing.expect(opts.fail_validation);
    try std.testing.expect(!opts.fail_timeout);
    try std.testing.expectEqual(@as(u8, 8), opts.bench_random_label_len);
    try std.testing.expectEqual(@as(u64, 2000), opts.bench_duration_ms.?);
    try std.testing.expectEqual(@as(u32, 10), opts.bench_rate.?);
    try std.testing.expect(opts.bench_progress);
    try qiz.validate.options(&opts);
}

test "bench duration suffix rejects overflow" {
    var buf: [32]u8 = undefined;
    const too_large_seconds = try std.mem.print(&buf, "{d}s", .{std.math.maxInt(u64) / 1000 + 1});
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--duration", too_large_seconds }));
}

test "bench count and duration conflict only when count is explicit" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--count", "1", "--duration", "1s" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.BenchCountDurationConflict, qiz.validate.options(&opts));
}

test "bench connections accept udp tcp dot doh and doq" {
    var udp = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--connections", "1" });
    defer udp.deinit(std.testing.allocator);
    try qiz.validate.options(&udp);

    var udp_proxy = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--proxy", "socks5://127.0.0.1:1080", "--connections", "1" });
    defer udp_proxy.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&udp_proxy));

    var tcp = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--tcp", "--connections", "1" });
    defer tcp.deinit(std.testing.allocator);
    try qiz.validate.options(&tcp);

    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@tls://1.1.1.1", "example.com", "--connections", "1" });
    defer dot.deinit(std.testing.allocator);
    try qiz.validate.options(&dot);

    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.google/dns-query", "example.com", "--connections", "2", "--concurrency", "2" });
    defer doh.deinit(std.testing.allocator);
    try qiz.validate.options(&doh);

    var doh2 = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.google/dns-query", "example.com", "--http2", "--connections", "2" });
    defer doh2.deinit(std.testing.allocator);
    try qiz.validate.options(&doh2);

    var doh3 = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.adguard-dns.com/dns-query", "example.com", "--http3", "--connections", "2" });
    defer doh3.deinit(std.testing.allocator);
    try qiz.validate.options(&doh3);

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@quic://dns.adguard-dns.com", "example.com", "--connections", "2" });
    defer doq.deinit(std.testing.allocator);
    try qiz.validate.options(&doq);

    var many = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--tcp", "--connections", "2" });
    defer many.deinit(std.testing.allocator);
    try qiz.validate.options(&many);

    var concurrent = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--tcp", "--connections", "2", "--concurrency", "2" });
    defer concurrent.deinit(std.testing.allocator);
    try qiz.validate.options(&concurrent);
}

test "bench rejects a multi-server count that overflows tokens" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--count=4294967295" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try std.testing.expectError(error.InvalidCount, qiz.bench.run(std.testing.io, std.testing.allocator, &opts, &out.writer));
}

test "bench --fail accepts case-insensitive condition names" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench",
        "@1.1.1.1",
        "example.com",
        "--fail",
        "TIMEOUT",
        "--fail=Network",
        "--fail=RCODE",
        "--fail=Negative",
        "--fail=IdMismatch",
        "--fail=VALIDATION",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);
    try std.testing.expect(opts.fail_timeout);
    try std.testing.expect(opts.fail_network);
    try std.testing.expect(opts.fail_rcode);
    try std.testing.expect(opts.fail_negative);
    try std.testing.expect(opts.fail_idmismatch);
    try std.testing.expect(opts.fail_validation);
}
