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

test "bench rejects multiple servers" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--json", "--count=1" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), opts.servers.items.len);
    try std.testing.expectError(error.MultipleServersUnsupported, qiz.validate.options(&opts));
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

test "bench rejects removed server-strategy option" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "bench", "@192.0.2.1", "example.com", "--server-strategy=all", "--count=1" }));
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

test "bench duration suffix rejects overflow and bare numbers" {
    var buf: [32]u8 = undefined;
    const too_large_seconds = try std.mem.print(&buf, "{d}s", .{std.math.maxInt(u64) / 1000 + 1});
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--duration", too_large_seconds }));
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--duration", "30" }));
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "-d", "30" }));
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "-d=s" }));

    var diag: qiz.cli.Diagnostic = .{};
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parseWithDiagnostic(std.testing.allocator, &.{ "bench", "example.com", "-jd", "30" }, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "expected <n><ms|s|m|h>") != null);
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

    var udp_proxy = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--proxy", "socks5://127.0.0.1:1080" });
    defer udp_proxy.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&udp_proxy));

    var doh_proxy = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.google/dns-query", "example.com", "--proxy", "socks5://127.0.0.1:1080" });
    defer doh_proxy.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&doh_proxy));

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

test "bench --fail accepts case-insensitive and comma-separated condition names" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "bench",
        "@1.1.1.1",
        "example.com",
        "--fail",
        "TIMEOUT,Network",
        "--fail=RCODE,Negative",
        "--fail=IdMismatch,VALIDATION",
    });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);
    try std.testing.expect(opts.fail_timeout);
    try std.testing.expect(opts.fail_network);
    try std.testing.expect(opts.fail_rcode);
    try std.testing.expect(opts.fail_negative);
    try std.testing.expect(opts.fail_idmismatch);
    try std.testing.expect(opts.fail_validation);

    try std.testing.expectError(error.UnknownFailCondition, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--fail=" }));
    try std.testing.expectError(error.UnknownFailCondition, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--fail=timeout," }));
    try std.testing.expectError(error.UnknownFailCondition, qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--fail=,network" }));

    inline for (.{ "all", "ANY" }) |shortcut| {
        var all_opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--fail", shortcut });
        defer all_opts.deinit(std.testing.allocator);
        try qiz.validate.options(&all_opts);
        try std.testing.expect(all_opts.fail_timeout);
        try std.testing.expect(all_opts.fail_network);
        try std.testing.expect(all_opts.fail_rcode);
        try std.testing.expect(all_opts.fail_negative);
        try std.testing.expect(all_opts.fail_idmismatch);
        try std.testing.expect(all_opts.fail_validation);
    }
}

test "bench validates zero warmup, zero random-label, empty jsonl, reverse+random-label, bind port, and seed combinations" {
    var zero_warmup = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--warmup", "0" });
    defer zero_warmup.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidCount, qiz.validate.options(&zero_warmup));

    var zero_label = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--random-label", "0" });
    defer zero_label.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRandomLabelLength, qiz.validate.options(&zero_label));

    var empty_jsonl = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--jsonl", "" });
    defer empty_jsonl.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidJsonlPath, qiz.validate.options(&empty_jsonl));

    var rev_label = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "-r", "1.1.1.1", "--random-label", "8" });
    defer rev_label.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&rev_label));

    var seed_only = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--seed", "7" });
    defer seed_only.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&seed_only));

    var seed_cycle_file = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", "queries.txt", "--seed", "7" });
    defer seed_cycle_file.deinit(std.testing.allocator);
    var seed_diag: qiz.validate.Diagnostic = .{};
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.optionsWithDiagnostic(&seed_cycle_file, &seed_diag));
    try std.testing.expectEqualStrings("--seed requires --file-mode random, --shuffle, or --random-label", seed_diag.message());

    var seed_shuffle_file = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", "queries.txt", "--shuffle", "--seed", "7" });
    defer seed_shuffle_file.deinit(std.testing.allocator);
    try qiz.validate.options(&seed_shuffle_file);

    var seed_random_file = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "--file", "queries.txt", "--file-mode", "random", "--seed", "7" });
    defer seed_random_file.deinit(std.testing.allocator);
    try qiz.validate.options(&seed_random_file);

    var seed_random_label = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--random-label", "8", "--seed", "7" });
    defer seed_random_label.deinit(std.testing.allocator);
    try qiz.validate.options(&seed_random_label);

    var bind_port_multi = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@127.0.0.1", "example.com", "--bind", "127.0.0.1:54321", "--concurrency", "2" });
    defer bind_port_multi.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&bind_port_multi));

    var bind_port_single_conn = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@127.0.0.1", "example.com", "--bind", "127.0.0.1:54321", "--concurrency", "4", "--connections", "1" });
    defer bind_port_single_conn.deinit(std.testing.allocator);
    try qiz.validate.options(&bind_port_single_conn);
}

test "bench duration and warmup fit nanosecond deadlines" {
    for ([_][]const u8{ "--duration", "--warmup" }) |flag| {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", flag, "18446744073710ms" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidDuration, qiz.validate.options(&opts));
    }
}
