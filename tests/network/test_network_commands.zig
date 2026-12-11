// Public network tests for qiz subcommands: trace, whois (RDAP), and bench across all 7 protocols.
const std = @import("std");
const canary = @import("support/canary.zig");

const Candidate = canary.Candidate;
const BenchJsonExpect = canary.BenchJsonExpect;

fn expectRdapJsonClass(expected_class: []const u8, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, canary.allocator, stdout, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ExpectedJsonObject;
    const cls = try canary.requireString(parsed.value.object, "objectClassName");
    if (!std.mem.eql(u8, cls, expected_class)) return error.UnexpectedRdapObjectClass;
}

fn expectRdapAsnJson(_: void, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, canary.allocator, stdout, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ExpectedJsonObject;
    const root = parsed.value.object;
    const cls = try canary.requireString(root, "objectClassName");
    if (!std.mem.eql(u8, cls, "autnum")) return error.UnexpectedRdapObjectClass;
    const start_asn = try canary.requireInt(root, "startAutnum");
    if (start_asn <= 0) return error.UnexpectedRdapAsn;
}

const BenchJsonlContext = struct {
    bench: BenchJsonExpect,
    jsonl_dir: std.Io.Dir,
    jsonl_sub_path: []const u8,
    expected_lines: usize,
};

fn expectBenchWithJsonl(ctx: BenchJsonlContext, stdout: []const u8) !void {
    try canary.expectBenchJson(ctx.bench, stdout);
    const data = try ctx.jsonl_dir.readFileAlloc(canary.io, ctx.jsonl_sub_path, canary.allocator, .limited(1024 * 1024));
    defer canary.allocator.free(data);

    var lines = std.mem.tokenizeAny(u8, data, "\r\n");
    var count: usize = 0;
    var saw_a = false;
    var saw_aaaa = false;
    while (lines.next()) |line| {
        const parsed = try std.json.parseFromSlice(std.json.Value, canary.allocator, line, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.ExpectedJsonObject;
        _ = try canary.requireString(parsed.value.object, "name");
        const qtype = try canary.requireString(parsed.value.object, "type");
        if (std.mem.eql(u8, qtype, "A")) saw_a = true;
        if (std.mem.eql(u8, qtype, "AAAA")) saw_aaaa = true;
        count += 1;
    }
    if (count != ctx.expected_lines) return error.UnexpectedJsonlLineCount;
    if (!saw_a or !saw_aaaa) return error.MissingExpectedBenchQueryTypes;
}

test "network trace: iterative UDP and TCP trace resolve example.com A" {
    try canary.runSingle("trace-udp", &.{
        "trace", "example.com", "A", "--udp", "-4", "--trace-max-queries", "32",
    }, 6000, 30, &[_][]const u8{
        "Trace example.com. A over UDP (iterative, RD=0)",
        "1. Zone .",
        "Transport: UDP",
        "example.com.",
    }, canary.expectContainsAll);

    try canary.runSingle("trace-tcp", &.{
        "trace", "example.com", "A", "--tcp", "-4", "--trace-max-queries", "32",
    }, 6000, 30, &[_][]const u8{
        "Trace example.com. A over TCP (iterative, RD=0)",
        "1. Zone .",
        "Transport: TCP",
        "example.com.",
    }, canary.expectContainsAll);
}

test "network trace: reverse PTR (-x), --verbose, and --no-edns options succeed" {
    try canary.runSingle("trace-ptr-verbose", &.{
        "trace", "-x", "8.8.8.8", "-4", "--trace-max-queries", "32", "--verbose",
    }, 6000, 30, &[_][]const u8{
        "Trace 8.8.8.8.in-addr.arpa. PTR over UDP (iterative, RD=0)",
        "Root hints",
        "1. Zone .",
        "DNS Header",
        "Wire",
    }, canary.expectContainsAll);

    try canary.runSingle("trace-no-edns-cd", &.{
        "trace", "example.com", "A", "-4", "--no-edns", "--cd", "--trace-max-queries", "32",
    }, 6000, 30, &[_][]const u8{
        "Trace example.com. A over UDP (iterative, RD=0)",
        "1. Zone .",
        "example.com.",
    }, canary.expectContainsAll);
}

test "network whois: queries IPv4, IPv6, and CIDR via RDAP" {
    const ipv4_candidates = [_]Candidate{
        .{ .label = "whois-ipv4-apnic", .args = &.{ "whois", "1.1.1.1" } },
        .{ .label = "whois-ipv4-ripe", .args = &.{ "whois", "193.0.6.139" } },
        .{ .label = "whois-ipv4-arin", .args = &.{ "whois", "8.8.8.8" } },
    };
    try canary.runCandidates("whois-ipv4", &ipv4_candidates, &[_][]const u8{
        "Object: ip network",
        "IP version: v4",
    }, canary.expectContainsAll);

    const ipv6_candidates = [_]Candidate{
        .{ .label = "whois-ipv6-ripe", .args = &.{ "whois", "2001:67c:2e8::" } },
        .{ .label = "whois-ipv6-apnic", .args = &.{ "whois", "2400:3200::1" } },
        .{ .label = "whois-ipv6-arin", .args = &.{ "whois", "2001:4860:4860::8888" } },
    };
    try canary.runCandidates("whois-ipv6", &ipv6_candidates, &[_][]const u8{
        "Object: ip network",
        "IP version: v6",
    }, canary.expectContainsAll);

    const cidr_candidates = [_]Candidate{
        .{ .label = "whois-cidr-apnic", .args = &.{ "whois", "1.1.1.0/24" } },
        .{ .label = "whois-cidr-ripe", .args = &.{ "whois", "193.0.0.0/21" } },
        .{ .label = "whois-cidr-arin", .args = &.{ "whois", "8.8.8.0/24" } },
    };
    try canary.runCandidates("whois-cidr", &cidr_candidates, &[_][]const u8{
        "Object: ip network",
        "IP version: v4",
    }, canary.expectContainsAll);
}

test "network whois: queries ASN with --json, domain with --verbose, and --rdap-base override" {
    const asn_candidates = [_]Candidate{
        .{ .label = "whois-asn-ripe", .args = &.{ "whois", "AS3333", "--json" } },
        .{ .label = "whois-asn-apnic", .args = &.{ "whois", "AS4608", "--json" } },
        .{ .label = "whois-asn-arin", .args = &.{ "whois", "AS15169", "--json" } },
    };
    try canary.runCandidates("whois-asn-json", &asn_candidates, {}, expectRdapAsnJson);

    const domain_candidates = [_]Candidate{
        .{ .label = "whois-domain-example", .args = &.{ "whois", "example.com", "-v" } },
        .{ .label = "whois-domain-iana", .args = &.{ "whois", "iana.org", "-v" } },
    };
    try canary.runCandidates("whois-domain-verbose", &domain_candidates, &[_][]const u8{
        "Object: domain",
        "Final URL:",
        "Navigation (",
    }, canary.expectContainsAll);

    const rdap_base_candidates = [_]Candidate{
        .{ .label = "rdap-base-apnic", .args = &.{ "whois", "--rdap-base", "https://rdap.apnic.net/", "1.1.1.1", "--json" } },
        .{ .label = "rdap-base-arin", .args = &.{ "whois", "--rdap-base", "https://rdap.arin.net/registry/", "8.8.8.8", "--json" } },
    };
    try canary.runCandidates("whois-rdap-base", &rdap_base_candidates, "ip network", expectRdapJsonClass);
}

test "network bench: UDP, TCP, and DoT pools complete measured queries" {
    const udp_candidates = [_]Candidate{
        .{ .label = "bench-udp-alidns", .args = &.{ "bench", "@223.5.5.5", "example.com", "A", "--udp", "--count", "3", "--concurrency", "2", "--json" } },
        .{ .label = "bench-udp-cloudflare", .args = &.{ "bench", "@1.1.1.1", "example.com", "A", "--udp", "--count", "3", "--concurrency", "2", "--json" } },
        .{ .label = "bench-udp-google", .args = &.{ "bench", "@8.8.8.8", "example.com", "A", "--udp", "--count", "3", "--concurrency", "2", "--json" } },
    };
    try canary.runCandidates("bench-udp", &udp_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);

    const tcp_candidates = [_]Candidate{
        .{ .label = "bench-tcp-cloudflare", .args = &.{ "bench", "@tcp://1.1.1.1", "example.com", "A", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-tcp-google", .args = &.{ "bench", "@tcp://8.8.8.8", "example.com", "A", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-tcp-quad9", .args = &.{ "bench", "@tcp://9.9.9.9", "example.com", "A", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-tcp-alidns", .args = &.{ "bench", "@tcp://223.5.5.5", "example.com", "A", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
    };
    try canary.runCandidates("bench-tcp", &tcp_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);

    const dot_candidates = [_]Candidate{
        .{ .label = "bench-dot-google", .args = &.{ "bench", "@8.8.4.4", "example.com", "A", "--dot", "--tls-server-name", "dns.google", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-dot-cloudflare", .args = &.{ "bench", "@1.1.1.1", "example.com", "A", "--dot", "--tls-server-name", "cloudflare-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-dot-adguard", .args = &.{ "bench", "@94.140.14.14", "example.com", "A", "--dot", "--tls-server-name", "dns.adguard-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-dot-alidns", .args = &.{ "bench", "@223.5.5.5", "example.com", "A", "--dot", "--tls-server-name", "dns.alidns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
    };
    try canary.runCandidates("bench-dot", &dot_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);
}

test "network bench: DoH1, DoH2, DoH3, and DoQ pools complete measured queries" {
    const doh1_candidates = [_]Candidate{
        .{ .label = "bench-doh1-google", .args = &.{ "bench", "@8.8.8.8", "example.com", "A", "--doh", "--http1", "--tls-server-name", "dns.google", "--count", "3", "--concurrency", "2", "--connections", "2", "--json" } },
        .{ .label = "bench-doh1-cloudflare", .args = &.{ "bench", "@1.1.1.1", "example.com", "A", "--doh", "--http1", "--tls-server-name", "cloudflare-dns.com", "--count", "3", "--concurrency", "2", "--connections", "2", "--json" } },
        .{ .label = "bench-doh1-alidns", .args = &.{ "bench", "@223.5.5.5", "example.com", "A", "--doh", "--http1", "--tls-server-name", "dns.alidns.com", "--count", "3", "--concurrency", "2", "--connections", "2", "--json" } },
    };
    try canary.runCandidates("bench-doh1", &doh1_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);

    const doh2_candidates = [_]Candidate{
        .{ .label = "bench-doh2-google", .args = &.{ "bench", "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-doh2-cloudflare", .args = &.{ "bench", "@1.1.1.1", "example.com", "A", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
        .{ .label = "bench-doh2-alidns", .args = &.{ "bench", "@223.5.5.5", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" } },
    };
    try canary.runCandidates("bench-doh2", &doh2_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);

    const doh3_candidates = [_]Candidate{
        .{ .label = "bench-doh3-google", .args = &.{ "bench", "@8.8.8.8", "example.com", "A", "--doh", "--http3", "--tls-server-name", "dns.google", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "bench-doh3-cloudflare", .args = &.{ "bench", "@1.1.1.1", "example.com", "A", "--doh", "--http3", "--tls-server-name", "cloudflare-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "bench-doh3-adguard", .args = &.{ "bench", "@94.140.14.14", "example.com", "A", "--doh", "--http3", "--tls-server-name", "dns.adguard-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("bench-doh3", &doh3_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);

    const doq_candidates = [_]Candidate{
        .{ .label = "bench-doq-adguard", .args = &.{ "bench", "@94.140.14.14", "example.com", "A", "--doq", "--tls-server-name", "dns.adguard-dns.com", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "bench-doq-quad9", .args = &.{ "bench", "@9.9.9.9", "example.com", "A", "--doq", "--tls-server-name", "dns.quad9.net", "--count", "3", "--concurrency", "2", "--connections", "1", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("bench-doq", &doq_candidates, BenchJsonExpect{
        .total = 3,
        .min_success = 3,
        .min_noerror = 3,
        .server_count = 1,
    }, canary.expectBenchJson);
}

test "network bench: multi-type, warmup, rate limit, fail policy, and jsonl output" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(canary.io, ".", canary.allocator);
    defer canary.allocator.free(dir_path);
    const jsonl_path = try std.fs.path.join(canary.allocator, &.{ dir_path, "bench.jsonl" });
    defer canary.allocator.free(jsonl_path);

    const candidates = [_]Candidate{
        .{
            .label = "bench-opts-doh2-google",
            .args = &.{
                "bench",    "@8.8.8.8",          "example.com", "--doh",
                "--http2",  "--tls-server-name", "dns.google",  "--type",
                "A",        "--type",            "AAAA",        "--count",
                "4",        "--concurrency",     "2",           "--connections",
                "1",        "--warmup",          "1",           "--rate",
                "20",       "--fail",            "timeout",     "--fail",
                "network",  "--fail",            "rcode",       "--jsonl",
                jsonl_path, "--json",
            },
        },
        .{
            .label = "bench-opts-doh2-cloudflare",
            .args = &.{
                "bench",    "@1.1.1.1",          "example.com",        "--doh",
                "--http2",  "--tls-server-name", "cloudflare-dns.com", "--type",
                "A",        "--type",            "AAAA",               "--count",
                "4",        "--concurrency",     "2",                  "--connections",
                "1",        "--warmup",          "1",                  "--rate",
                "20",       "--fail",            "timeout",            "--fail",
                "network",  "--fail",            "rcode",              "--jsonl",
                jsonl_path, "--json",
            },
        },
        .{
            .label = "bench-opts-udp-alidns",
            .args = &.{
                "bench",  "@223.5.5.5", "example.com", "--type",  "A",
                "--type", "AAAA",       "--count",     "4",       "--concurrency",
                "2",      "--warmup",   "1",           "--rate",  "20",
                "--fail", "timeout",    "--fail",      "network", "--fail",
                "rcode",  "--jsonl",    jsonl_path,    "--json",
            },
        },
    };
    try canary.runCandidates("bench-options", &candidates, BenchJsonlContext{
        .bench = .{
            .total = 4,
            .min_success = 4,
            .min_noerror = 4,
            .server_count = 1,
        },
        .jsonl_dir = tmp.dir,
        .jsonl_sub_path = "bench.jsonl",
        .expected_lines = 4,
    }, expectBenchWithJsonl);

    try tmp.dir.writeFile(canary.io, .{
        .sub_path = "bench_queries.txt",
        .data = "example.com A\nexample.com AAAA\n",
    });
    const file_path = try std.fs.path.join(canary.allocator, &.{ dir_path, "bench_queries.txt" });
    defer canary.allocator.free(file_path);

    const duration_candidates = [_]Candidate{
        .{
            .label = "bench-duration-doh2-google",
            .args = &.{
                "bench",       "@8.8.8.8",      "--file",    file_path,
                "--file-mode", "random",        "--shuffle", "--seed",
                "7",           "--doh",         "--http2",   "--tls-server-name",
                "dns.google",  "--duration",    "300ms",     "--rate",
                "10",          "--concurrency", "2",         "--connections",
                "1",           "--json",
            },
        },
        .{
            .label = "bench-duration-udp-alidns",
            .args = &.{
                "bench",       "@223.5.5.5",    "--file",    file_path,
                "--file-mode", "random",        "--shuffle", "--seed",
                "7",           "--duration",    "300ms",     "--rate",
                "10",          "--concurrency", "2",         "--json",
            },
        },
    };
    try canary.runCandidates("bench-duration-file", &duration_candidates, BenchJsonExpect{
        .min_success = 1,
        .max_failed = 0,
        .min_noerror = 1,
        .server_count = 1,
    }, canary.expectBenchJson);
}
