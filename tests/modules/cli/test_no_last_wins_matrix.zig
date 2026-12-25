// Comprehensive matrix tests for no-last-wins CLI parsing, single-server URI conflicts, and diff mode isolation.
const std = @import("std");
const qiz = @import("qiz");

const a = std.testing.allocator;

test "all 14 removed switches return UnknownOption" {
    const removed = [_][]const u8{
        "--no-proxy",
        "--no-short",
        "--no-ecs",
        "--no-cookie",
        "--no-nsid",
        "--no-padding",
        "--no-cd",
        "--no-ad",
        "--no-dnssec",
        "--no-search",
        "--idn",
        "--rd",
        "--edns",
        "--tcp-fallback",
    };
    for (removed) |flag| {
        var diag: qiz.cli.Diagnostic = .{};
        try std.testing.expectError(error.UnknownOption, qiz.cli.parseWithDiagnostic(a, &.{ flag, "example.com" }, &diag));
        try std.testing.expect(std.mem.find(u8, diag.message(), flag) != null);
    }
}

test "non-repeatable options and short/long aliases reject duplicates with precise diagnostics" {
    const cases = [_]struct {
        args: []const []const u8,
        expected_diag: []const u8,
    }{
        .{ .args = &.{ "--timeout", "1s", "--timeout", "2s", "example.com" }, .expected_diag = "duplicate option '--timeout'" },
        .{ .args = &.{ "-T", "1s", "--timeout", "2s", "example.com" }, .expected_diag = "duplicate option '--timeout' (already specified as '-T')" },
        .{ .args = &.{ "--timeout=1s", "-T2s", "example.com" }, .expected_diag = "duplicate option '-T' (already specified as '--timeout')" },
        .{ .args = &.{ "-vv", "example.com" }, .expected_diag = "duplicate option '-v'" },
        .{ .args = &.{ "-ss", "example.com" }, .expected_diag = "duplicate option '-s'" },
        .{ .args = &.{ "-jj", "example.com" }, .expected_diag = "duplicate option '-j'" },
        .{ .args = &.{ "-v", "--verbose", "example.com" }, .expected_diag = "duplicate option '--verbose' (already specified as '-v')" },
        .{ .args = &.{ "-4", "--ipv4", "example.com" }, .expected_diag = "duplicate option '--ipv4' (already specified as '-4')" },
        .{ .args = &.{ "-P", "udp", "--protocol", "tcp", "example.com" }, .expected_diag = "duplicate option '--protocol' (already specified as '-P')" },
        .{ .args = &.{ "--udp", "--udp", "example.com" }, .expected_diag = "duplicate option '--udp'" },
        .{ .args = &.{ "--http2", "--http2", "example.com" }, .expected_diag = "duplicate option '--http2'" },
        .{ .args = &.{ "--cookie", "--cookie=0102030405060708", "example.com" }, .expected_diag = "duplicate option '--cookie'" },
        .{ .args = &.{ "--cookie=0102030405060708", "--cookie", "example.com" }, .expected_diag = "duplicate option '--cookie'" },
        .{ .args = &.{ "--color", "auto", "--color", "never", "example.com" }, .expected_diag = "duplicate option '--color'" },
        .{ .args = &.{ "--ecs", "1.2.3.0/24", "--ecs", "4.5.6.0/24", "example.com" }, .expected_diag = "duplicate option '--ecs'" },
        .{ .args = &.{ "--no-edns", "--no-edns", "example.com" }, .expected_diag = "duplicate option '--no-edns'" },
        .{ .args = &.{ "-h", "-h" }, .expected_diag = "duplicate option '-h'" },
        .{ .args = &.{ "-V", "--version" }, .expected_diag = "duplicate option '--version' (already specified as '-V')" },
        .{ .args = &.{ "bench", "@1.1.1.1", "example.com", "--warmup", "10", "--warmup", "5s" }, .expected_diag = "duplicate option '--warmup'" },
        .{ .args = &.{ "bench", "@1.1.1.1", "example.com", "-c", "10", "--count", "20" }, .expected_diag = "duplicate option '--count' (already specified as '-c')" },
        .{ .args = &.{ "bench", "@1.1.1.1", "example.com", "-d", "1s", "--duration", "2s" }, .expected_diag = "duplicate option '--duration' (already specified as '-d')" },
    };

    for (cases) |tc| {
        var diag: qiz.cli.Diagnostic = .{};
        try std.testing.expectError(error.DuplicateOption, qiz.cli.parseWithDiagnostic(a, tc.args, &diag));
        try std.testing.expectEqualStrings(tc.expected_diag, diag.message());
    }
}

test "mutually exclusive option groups fail consistently regardless of order" {
    const parse_conflicts = [_]struct {
        args: []const []const u8,
        expected_diag: []const u8,
    }{
        .{ .args = &.{ "-46", "example.com" }, .expected_diag = "conflicting options '-4' and '-6'" },
        .{ .args = &.{ "-64", "example.com" }, .expected_diag = "conflicting options '-6' and '-4'" },
        .{ .args = &.{ "-4", "--ipv6", "example.com" }, .expected_diag = "conflicting options '-4' and '--ipv6'" },
        .{ .args = &.{ "-h", "-V" }, .expected_diag = "conflicting options '-h' and '-V'" },
        .{ .args = &.{"-hV"}, .expected_diag = "conflicting options '-h' and '-V'" },
        .{ .args = &.{ "--udp", "--tcp", "example.com" }, .expected_diag = "conflicting options '--udp' and '--tcp'" },
        .{ .args = &.{ "-P", "udp", "--udp", "example.com" }, .expected_diag = "conflicting options '-P' and '--udp'" },
        .{ .args = &.{ "--http1", "--http2", "example.com" }, .expected_diag = "conflicting options '--http1' and '--http2'" },
        .{ .args = &.{ "--http-version", "2", "--http2", "example.com" }, .expected_diag = "conflicting options '--http-version' and '--http2'" },
    };
    for (parse_conflicts) |tc| {
        var diag: qiz.cli.Diagnostic = .{};
        try std.testing.expectError(error.OptionConflict, qiz.cli.parseWithDiagnostic(a, tc.args, &diag));
        try std.testing.expectEqualStrings(tc.expected_diag, diag.message());
    }

    // Order-independent --http2 --udp vs --udp --http2 both return ProtocolConflict.
    for ([_][]const []const u8{
        &.{ "@1.1.1.1", "--http2", "--udp", "example.com" },
        &.{ "@1.1.1.1", "--udp", "--http2", "example.com" },
        &.{ "@tls://1.1.1.1", "--http2", "example.com" },
        &.{ "--http2", "@tls://1.1.1.1", "example.com" },
    }) |args| {
        var opts = try qiz.cli.parse(a, args);
        defer opts.deinit(a);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&opts));
    }
}

test "single-server URI and #fragment conflicts reject all 8 conflict classes regardless of order" {
    const cases = [_]struct {
        args: []const []const u8,
        needle: []const u8,
    }{
        .{ .args = &.{ "@1.1.1.1:8053", "-p", "5353", "example.com" }, .needle = "conflicting options '-p' and explicit port in server '1.1.1.1:8053'" },
        .{ .args = &.{ "-p", "5353", "@1.1.1.1:5353", "example.com" }, .needle = "conflicting options '-p' and explicit port in server '1.1.1.1:5353'" },
        .{ .args = &.{ "@https://dns.google/dns-query", "--doh-path", "/dns-query", "example.com" }, .needle = "conflicting options '--doh-path' and explicit path in server 'https://dns.google/dns-query'" },
        .{ .args = &.{ "--doh-path", "/custom", "@https://dns.google/dns-query", "example.com" }, .needle = "conflicting options '--doh-path' and explicit path in server 'https://dns.google/dns-query'" },
        .{ .args = &.{ "@https://dns.google/dns-query#tls-server-name=dns.google", "--tls-server-name", "dns.google", "example.com" }, .needle = "conflicting options '--tls-server-name' and '#tls-server-name'" },
        .{ .args = &.{ "@https://dns.google/dns-query#tls-ca-file=/a.pem", "--tls-ca-file", "/b.pem", "example.com" }, .needle = "conflicting options '--tls-ca-file' and '#tls-ca-file'" },
        .{ .args = &.{ "@https://dns.google/dns-query#insecure", "--insecure", "example.com" }, .needle = "conflicting options '--insecure' and '#insecure'" },
        .{ .args = &.{ "@https://dns.google/dns-query#http2", "--http3", "example.com" }, .needle = "conflicting options '--http3' and '#http2' on server 'https://dns.google/dns-query'" },
        .{ .args = &.{ "@https://dns.google/dns-query#doh-method=get", "--doh-method", "post", "example.com" }, .needle = "conflicting options '--doh-method' and '#doh-method'" },
        .{ .args = &.{ "@https://dns.google/dns-query#doh-header=X-Token: a", "--doh-header", "x-token: b", "example.com" }, .needle = "conflicting DoH header 'X-Token' in '--doh-header' and '#doh-header' on server 'https://dns.google/dns-query'" },
    };

    for (cases) |tc| {
        var opts = try qiz.cli.parse(a, tc.args);
        defer opts.deinit(a);
        var diag: qiz.validate.Diagnostic = .{};
        try std.testing.expectError(error.OptionConflict, qiz.validate.optionsWithDiagnostic(&opts, &diag));
        try std.testing.expect(std.mem.find(u8, diag.message(), tc.needle) != null);
    }
}

test "diff mode isolation rejects half-mixed servers and global transport flags in URI scheme mode" {
    const conflict_cases = [_][]const []const u8{
        // Half-mixed plain + scheme
        &.{ "diff", "@1.1.1.1", "@https://dns.google/dns-query", "example.com" },
        &.{ "diff", "@udp://1.1.1.1", "@8.8.8.8", "example.com" },
        // URI scheme mode + global protocol / port / tcp-fallback / TLS / DoH
        &.{ "diff", "@udp://1.1.1.1", "@https://dns.google/dns-query", "-P", "udp", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--doh", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "-p", "8443", "example.com" },
        &.{ "diff", "@udp://1.1.1.1", "@udp://8.8.8.8", "--no-tcp-fallback", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--insecure", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--tls-server-name", "dns.google", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--tls-ca-file", "/tmp/ca.pem", "example.com" },
        &.{ "diff", "@https://1.1.1.1", "@https://8.8.8.8", "--doh-path", "/custom", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--doh-method", "get", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--doh-header", "X-Test: 1", "example.com" },
        &.{ "diff", "@https://1.1.1.1/dns-query", "@https://8.8.8.8/dns-query", "--http2", "example.com" },
        // Plain mode + explicit :port + global -p
        &.{ "diff", "@1.1.1.1:8053", "@8.8.8.8", "-p", "5353", "example.com" },
    };

    for (conflict_cases) |args| {
        var opts = try qiz.cli.parse(a, args);
        defer opts.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&opts));
    }
}

test "valid coexistences and repeatable category A options preserve order" {
    const valid_cases = [_][]const []const u8{
        &.{ "--doh", "@https://dns.google/dns-query", "example.com" },
        &.{ "@https://dns.google/dns-query", "--doh", "example.com" },
        &.{ "--http2", "@https://dns.google/dns-query", "example.com" },
        &.{ "@https://1.1.1.1", "-p", "8443", "example.com" },
        &.{ "@https://1.1.1.1", "--doh-path", "/x", "example.com" },
        &.{ "--search", "--ndots", "2", "redis" },
        &.{ "diff", "@1.1.1.1", "@8.8.8.8", "--http2", "example.com" },
        &.{ "diff", "@1.1.1.1", "@1.1.1.1", "example.com" },
        &.{ "@1.1.1.1", "example.com", "-t", "A", "-t", "A" },
        &.{ "diff", "@udp://1.1.1.1", "@https://dns.google/dns-query#http2", "-4", "--timeout", "2s", "--retries", "1", "example.com" },
    };
    for (valid_cases) |args| {
        var opts = try qiz.cli.parse(a, args);
        defer opts.deinit(a);
        try qiz.validate.options(&opts);
    }
}

test "EffectiveServerOptions.init is idempotent and does not duplicate #doh-header across nested callers" {
    var opts = try qiz.cli.parse(a, &.{
        "@https://1.1.1.1/dns-query#http2&doh-header=X-Local: local",
        "--doh-header",
        "X-Global: global",
        "example.com",
    });
    defer opts.deinit(a);
    try qiz.validate.options(&opts);

    var eff1 = try qiz.options.EffectiveServerOptions.init(a, &opts, opts.servers.items[0]);
    defer eff1.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), eff1.opts.doh_headers.items.len);

    var eff2 = try qiz.options.EffectiveServerOptions.init(a, &eff1.opts, eff1.opts.servers.items[0]);
    defer eff2.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), eff2.opts.doh_headers.items.len);
    try std.testing.expectEqualStrings("X-Global", eff2.opts.doh_headers.items[0].name);
    try std.testing.expectEqualStrings("X-Local", eff2.opts.doh_headers.items[1].name);
}
