// CLI validation, comparison semantics, and local end-to-end tests for qiz diff.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeTcpDns = fake_dns.FakeTcpDns;
const FakeUdpDns = fake_dns.FakeUdpDns;

test "diff cli validates server count, compare sections, and heterogeneous protocols" {
    const a = std.testing.allocator;

    // Fewer than 2 servers is rejected.
    {
        var one = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "example.com" });
        defer one.deinit(a);
        try std.testing.expectError(error.MissingServer, qiz.validate.options(&one));
    }

    // All-scheme heterogeneous protocols are allowed (each server self-describes via URI).
    {
        var mixed = try qiz.cli.parse(a, &.{ "diff", "@udp://1.1.1.1", "@https://dns.google/dns-query#http2", "example.com", "--compare=answer,flags", "--ttl-tolerance=5" });
        defer mixed.deinit(a);
        try qiz.validate.options(&mixed);
        try std.testing.expectEqual(qiz.options.Command.diff, mixed.command);
        try std.testing.expectEqual(qiz.options.Protocol.udp, mixed.servers.items[0].effectiveProtocol(mixed.protocol));
        try std.testing.expectEqual(qiz.options.Protocol.doh, mixed.servers.items[1].effectiveProtocol(mixed.protocol));
        try std.testing.expect(mixed.diff_compare.answer);
        try std.testing.expect(mixed.diff_compare.flags);
        try std.testing.expect(mixed.diff_compare.ttl);
        try std.testing.expectEqual(@as(u32, 5), mixed.diff_ttl_tolerance.?);
    }

    // Half-mixed plain + scheme servers are rejected with OptionConflict.
    {
        var half_mixed = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@https://dns.google/dns-query", "example.com" });
        defer half_mixed.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&half_mixed));
    }

    // URI scheme mode rejects global transport/protocol flags.
    {
        var conflict = try qiz.cli.parse(a, &.{ "diff", "@udp://1.1.1.1", "@https://dns.google/dns-query", "--tcp", "example.com" });
        defer conflict.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&conflict));
    }

    // Plain mode with DoH options implies DoH across all servers and sets default port 443.
    {
        var plain_doh = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "--http2", "example.com" });
        defer plain_doh.deinit(a);
        try qiz.validate.options(&plain_doh);
        try std.testing.expectEqual(qiz.options.Protocol.doh, plain_doh.protocol);
        try std.testing.expectEqual(@as(u16, 443), plain_doh.servers.items[0].port);
        try std.testing.expectEqual(@as(u16, 443), plain_doh.servers.items[1].port);
    }

    // Forbidden options on diff and diff options on other commands are rejected.
    try std.testing.expectError(error.MultipleTypesUnsupported, qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "-t", "A,AAAA" }));
    try std.testing.expectError(error.UnknownDiffCompare, qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=bogus" }));

    {
        var q = try qiz.cli.parse(a, &.{ "@1.1.1.1", "example.com", "--compare=answer" });
        defer q.deinit(a);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&q));
    }
    {
        var short_diff = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--short" });
        defer short_diff.deinit(a);
        try std.testing.expectError(error.OutputConflict, qiz.validate.options(&short_diff));
    }
}

test "diff compares UDP and TCP servers concurrently and exits 0 when answers match" {
    const a = std.testing.allocator;
    var udp_srv: FakeUdpDns = .{};
    try udp_srv.init();
    defer udp_srv.deinit();
    var tcp_srv: FakeTcpDns = .{};
    try tcp_srv.init();
    defer tcp_srv.deinit();

    const udp_arg = try a.print("@udp://127.0.0.1:{d}", .{udp_srv.port});
    defer a.free(udp_arg);
    const tcp_arg = try a.print("@tcp://127.0.0.1:{d}", .{tcp_srv.port});
    defer a.free(tcp_arg);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, a, &.{ "diff", udp_arg, tcp_arg, "example.com", "A", "--retries=0", "--timeout=1000ms", "--json" }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
    defer parsed.deinit();
    const diff_obj = parsed.value.object.get("diff").?.object;
    try std.testing.expect(diff_obj.get("equal").?.bool);
    try std.testing.expect(diff_obj.get("all_succeeded").?.bool);
    const servers = diff_obj.get("servers").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    try std.testing.expectEqualStrings("udp", servers[0].object.get("server").?.object.get("protocol").?.string);
    try std.testing.expectEqualStrings("tcp", servers[1].object.get("server").?.object.get("protocol").?.string);
}

test "diff exits 1 when one server fails or returns a different answer" {
    const a = std.testing.allocator;
    var good: FakeTcpDns = .{};
    try good.init();
    defer good.deinit();
    const closed_port = try fake_dns.closedTcpPort();

    const good_arg = try a.print("@tcp://127.0.0.1:{d}", .{good.port});
    defer a.free(good_arg);
    const bad_arg = try a.print("@tcp://127.0.0.1:{d}", .{closed_port});
    defer a.free(bad_arg);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, a, &.{ "diff", good_arg, bad_arg, "example.com", "A", "--retries=0", "--timeout=500ms" }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expect(std.mem.find(u8, stdout.written(), "Status:   ERROR") != null);
}

test "diff evaluation ignores record order and TTL by default, and enforces ttl-tolerance" {
    const a = std.testing.allocator;
    const servers = try a.alloc(qiz.diff_types.ServerResult, 2);
    servers[0] = .{ .server_index = 0, .host = try a.dupe(u8, "1.1.1.1"), .port = 53, .protocol = .udp, .rcode = 0 };
    servers[1] = .{ .server_index = 1, .host = try a.dupe(u8, "8.8.8.8"), .port = 53, .protocol = .udp, .rcode = 0 };

    try servers[0].answers.append(a, .{
        .owner = try a.dupe(u8, "example.com"),
        .rtype = 1,
        .class = 1,
        .ttl = 300,
        .rdata_offset = 0,
        .rdata_len = 0,
        .canonical_rdata = try a.dupe(u8, &.{ 93, 184, 216, 34 }),
    });
    try servers[1].answers.append(a, .{
        .owner = try a.dupe(u8, "example.com"),
        .rtype = 1,
        .class = 1,
        .ttl = 290,
        .rdata_offset = 0,
        .rdata_len = 0,
        .canonical_rdata = try a.dupe(u8, &.{ 93, 184, 216, 34 }),
    });

    var diff: qiz.diff_types.DiffResult = .{
        .query_name = try a.dupe(u8, "example.com"),
        .qtype = 1,
        .qclass = 1,
        .compare = .{},
        .servers = servers,
    };
    defer diff.deinit(a);

    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(diff.equal);

    diff.compare.ttl = true;
    diff.ttl_tolerance = 5;
    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(!diff.equal);
    try std.testing.expect(!diff.ttl_equal);

    diff.ttl_tolerance = 15;
    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(diff.equal);
    try std.testing.expect(diff.ttl_equal);
}

test "diff cli handles compare ttl normalization, conflicts, address family, port/doh-path, and protocol diagnostics" {
    const a = std.testing.allocator;

    // --compare ttl implies answer so TTL comparison is never a silent no-op.
    {
        var ttl_only = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=ttl" });
        defer ttl_only.deinit(a);
        try qiz.validate.options(&ttl_only);
        try std.testing.expect(ttl_only.diff_compare.answer);
        try std.testing.expect(ttl_only.diff_compare.ttl);
    }

    // --compare ttl --compare authority keeps only authority + ttl (does not force answer).
    {
        var auth_ttl = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=ttl", "--compare=authority" });
        defer auth_ttl.deinit(a);
        try qiz.validate.options(&auth_ttl);
        try std.testing.expect(!auth_ttl.diff_compare.answer);
        try std.testing.expect(auth_ttl.diff_compare.authority);
        try std.testing.expect(auth_ttl.diff_compare.ttl);
    }

    // --compare flags with ttl or --ttl-tolerance has no RR section and is rejected.
    {
        var flags_ttl = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=flags,ttl" });
        defer flags_ttl.deinit(a);
        try std.testing.expectError(error.CompareConflict, qiz.validate.options(&flags_ttl));
    }
    {
        var flags_tol = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=flags", "--ttl-tolerance=5" });
        defer flags_tol.deinit(a);
        try std.testing.expectError(error.CompareConflict, qiz.validate.options(&flags_tol));
    }

    // Mixed IPv4/IPv6 servers fail validation when -4/-6 or --bind conflicts with any server.
    {
        var mixed_af = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@2606:4700:4700::1111", "-4", "example.com" });
        defer mixed_af.deinit(a);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&mixed_af));
    }
    {
        var mixed_bind = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@2606:4700:4700::1111", "--bind", "127.0.0.1", "example.com" });
        defer mixed_bind.deinit(a);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&mixed_bind));
    }

    // Plain mode rejects -p when any server specifies an explicit :port regardless of order.
    {
        var port_after = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1:5301", "@8.8.8.8", "-p", "5353", "example.com" });
        defer port_after.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&port_after));
    }
    {
        var port_before = try qiz.cli.parse(a, &.{ "diff", "-p", "5353", "@1.1.1.1:5301", "@8.8.8.8", "example.com" });
        defer port_before.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&port_before));
    }
    // Plain mode applies -p and --doh-path uniformly when servers omit explicit port/scheme.
    {
        var plain_port = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "-p", "5353", "example.com" });
        defer plain_port.deinit(a);
        try qiz.validate.options(&plain_port);
        try std.testing.expectEqual(@as(u16, 5353), plain_port.servers.items[0].port);
        try std.testing.expectEqual(@as(u16, 5353), plain_port.servers.items[1].port);
    }
    {
        var plain_doh_path = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "--doh-path", "/v2", "example.com" });
        defer plain_doh_path.deinit(a);
        try qiz.validate.options(&plain_doh_path);
        try std.testing.expectEqual(qiz.options.Protocol.doh, plain_doh_path.protocol);
        try std.testing.expectEqualStrings("/v2", plain_doh_path.servers.items[0].doh_path);
        try std.testing.expectEqualStrings("/v2", plain_doh_path.servers.items[1].doh_path);
    }
    // URI scheme mode rejects global -p, --doh-path, and --no-tcp-fallback with OptionConflict.
    {
        var scheme_port = try qiz.cli.parse(a, &.{ "diff", "@udp://1.1.1.1", "@https://dns.google/dns-query", "-p", "5353", "example.com" });
        defer scheme_port.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&scheme_port));
    }
    {
        var scheme_path = try qiz.cli.parse(a, &.{ "diff", "@https://dns.google/custom", "@https://1.1.1.1", "--doh-path", "/v2", "example.com" });
        defer scheme_path.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&scheme_path));
    }
    {
        var scheme_fb = try qiz.cli.parse(a, &.{ "diff", "@tcp://1.1.1.1", "@tcp://8.8.8.8", "--no-tcp-fallback", "example.com" });
        defer scheme_fb.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&scheme_fb));
    }
    // Plain mode rejects --no-tcp-fallback when protocol is non-UDP.
    {
        var tcp_fb = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "--tcp", "--no-tcp-fallback", "example.com" });
        defer tcp_fb.deinit(a);
        var diag: qiz.validate.Diagnostic = .{};
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.optionsWithDiagnostic(&tcp_fb, &diag));
        try std.testing.expect(std.mem.find(u8, diag.message(), "only valid for UDP (not 'tcp')") != null);
    }
}

test "diff canonicalizes domain case in HTTPS and RRSIG rdata and marks TTL mismatches" {
    const a = std.testing.allocator;

    // Build two minimal DNS responses containing HTTPS(65) with different TargetName casing.
    const pkt_upper = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        // Owner: example.com.
        7,    'e',  'x',  'a',  'm',  'p',  'l',  'e',  3,    'c',  'o',  'm',
        0,
        // Type HTTPS(65), Class IN(1), TTL 300, RDLEN 19
           0x00, 65,   0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 19,
        // Priority 1, TargetName "SVC.Example.COM." (17 bytes)
          0x00,
        0x01, 3,    'S',  'V',  'C',  7,    'E',  'x',  'a',  'm',  'p',  'l',
        'e',  3,    'C',  'O',  'M',  0,
    };
    const pkt_lower = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        7,    'E',  'X',  'A',  'M',  'P',  'L',  'E',  3,    'C',  'O',  'M',
        0,    0x00, 65,   0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 19,   0x00,
        0x01, 3,    's',  'v',  'c',  7,    'e',  'x',  'a',  'm',  'p',  'l',
        'e',  3,    'c',  'o',  'm',  0,
    };

    const servers = try a.alloc(qiz.diff_types.ServerResult, 2);
    servers[0] = .{ .server_index = 0, .host = try a.dupe(u8, "1.1.1.1"), .port = 53, .protocol = .udp, .response = try a.dupe(u8, &pkt_upper) };
    servers[1] = .{ .server_index = 1, .host = try a.dupe(u8, "8.8.8.8"), .port = 53, .protocol = .udp, .response = try a.dupe(u8, &pkt_lower) };

    try qiz.diff_query.parseResponseIntoEntry(a, &servers[0], servers[0].response.?);
    try qiz.diff_query.parseResponseIntoEntry(a, &servers[1], servers[1].response.?);

    var diff: qiz.diff_types.DiffResult = .{
        .query_name = try a.dupe(u8, "example.com"),
        .qtype = 65,
        .qclass = 1,
        .compare = .{ .answer = true, .ttl = false },
        .servers = servers,
    };
    defer diff.deinit(a);

    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(diff.equal);

    // Enabling TTL comparison with tolerance 10 marks mismatch and highlights records with '*'.
    diff.compare.ttl = true;
    diff.ttl_tolerance = 10;
    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(!diff.equal);
    try std.testing.expect(!diff.ttl_equal);

    var opts: qiz.options.Options = .{ .command = .diff };
    defer opts.deinit(a);
    var human_out: std.Io.Writer.Allocating = .init(a);
    defer human_out.deinit();
    try qiz.diff_output.print(&human_out.writer, a, &opts, &diff);
    try std.testing.expect(std.mem.find(u8, human_out.written(), "    * example.com") != null);
}

test "diff sets checks false on server failure and emits diagnostics in verbose json" {
    const a = std.testing.allocator;
    const servers = try a.alloc(qiz.diff_types.ServerResult, 2);
    servers[0] = .{
        .server_index = 0,
        .host = try a.dupe(u8, "1.1.1.1"),
        .port = 53,
        .protocol = .udp,
        .rcode = 0,
        .diagnostics = .{ .timing = .{ .connect_ms = 3 } },
    };
    servers[1] = .{
        .server_index = 1,
        .host = try a.dupe(u8, "8.8.8.8"),
        .port = 53,
        .protocol = .udp,
        .err_name = "Timeout",
        .retries = 0,
    };

    var diff: qiz.diff_types.DiffResult = .{
        .query_name = try a.dupe(u8, "example.com"),
        .qtype = 1,
        .qclass = 1,
        .compare = .{},
        .servers = servers,
    };
    defer diff.deinit(a);

    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(!diff.equal);
    try std.testing.expect(!diff.all_succeeded);
    try std.testing.expect(!diff.rcode_equal);
    try std.testing.expect(!diff.answer_equal);

    var opts: qiz.options.Options = .{ .command = .diff, .output = .json, .verbose = true };
    defer opts.deinit(a);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try qiz.diff_output.print(&out.writer, a, &opts, &diff);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, out.written(), .{});
    defer parsed.deinit();
    const diff_obj = parsed.value.object.get("diff").?.object;
    const checks = diff_obj.get("checks").?.object;
    try std.testing.expect(!checks.get("answer_equal").?.bool);
    try std.testing.expect(!checks.get("rcode_equal").?.bool);
    const srv0 = diff_obj.get("servers").?.array.items[0].object;
    try std.testing.expect(srv0.get("diagnostics") != null);
}

test "diff --ttl-tolerance accepts plain seconds and duration suffixes" {
    const a = std.testing.allocator;
    const cases = [_]struct { input: []const u8, expected: u32 }{
        .{ .input = "0", .expected = 0 },
        .{ .input = "10", .expected = 10 },
        .{ .input = "15s", .expected = 15 },
        .{ .input = "2m", .expected = 120 },
        .{ .input = "1h", .expected = 3600 },
        .{ .input = "1d", .expected = 86400 },
    };
    for (cases) |tc| {
        var opts = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--ttl-tolerance", tc.input });
        defer opts.deinit(a);
        try qiz.validate.options(&opts);
        try std.testing.expect(opts.diff_compare.ttl);
        try std.testing.expectEqual(tc.expected, opts.diff_ttl_tolerance.?);
    }

    for ([_][]const u8{ "", "s", "500ms", "-5", "10x", "9999999999d" }) |bad| {
        try std.testing.expectError(error.InvalidTtlTolerance, qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--ttl-tolerance", bad }));
    }
}

test "server URI #fragment parses per-server TLS/DoH overrides, decodes RFC 3986 %XX, merges headers, and redacts diagnostics" {
    const a = std.testing.allocator;

    // Parse all supported fragment options reusing existing CLI option names, including spaces, commas, '+', '=', and %XX.
    {
        var opts = try qiz.cli.parse(a, &.{
            "diff",
            "@https://1.1.1.1/dns-query#http2&doh-method=get&tls-server-name=cloudflare-dns.com&tls-ca-file=/etc/pki/a,b+c/ca%20file%261%25.pem&doh-header=Authorization: Bearer abc+def==&doh-header=X-List: a,b%26c",
            "@tls://8.8.8.8#tls-server-name=dns.google&insecure",
            "example.com",
        });
        defer opts.deinit(a);
        try qiz.validate.options(&opts);

        const s0 = opts.servers.items[0];
        try std.testing.expectEqualStrings("https://1.1.1.1/dns-query", s0.original);
        try std.testing.expectEqual(qiz.options.HttpVersion.http2, s0.http_version.?);
        try std.testing.expectEqual(qiz.options.DohMethod.get, s0.doh_method.?);
        try std.testing.expectEqualStrings("cloudflare-dns.com", s0.tls_server_name.?);
        try std.testing.expectEqualStrings("/etc/pki/a,b+c/ca file&1%.pem", s0.tls_ca_file.?);
        try std.testing.expectEqual(@as(usize, 2), s0.doh_headers.items.len);
        try std.testing.expectEqualStrings("Authorization", s0.doh_headers.items[0].name);
        try std.testing.expectEqualStrings("Bearer abc+def==", s0.doh_headers.items[0].value);
        try std.testing.expectEqualStrings("X-List", s0.doh_headers.items[1].name);
        try std.testing.expectEqualStrings("a,b&c", s0.doh_headers.items[1].value);

        const s1 = opts.servers.items[1];
        try std.testing.expectEqualStrings("tls://8.8.8.8", s1.original);
        try std.testing.expectEqualStrings("dns.google", s1.tls_server_name.?);
        try std.testing.expect(s1.insecure.?);
    }

    // Single-server query merges distinct global --doh-header and #doh-header, and rejects same-name header conflict.
    {
        var opts = try qiz.cli.parse(a, &.{
            "@https://1.1.1.1/dns-query#http2&doh-header=Authorization: Bearer abc+def==&doh-header=X-List: a,b%26c",
            "--doh-header",
            "X-Shared: global",
            "example.com",
        });
        defer opts.deinit(a);
        try qiz.validate.options(&opts);

        var eff0 = try qiz.options.EffectiveServerOptions.init(a, &opts, opts.servers.items[0]);
        defer eff0.deinit(a);
        try std.testing.expectEqual(qiz.options.HttpVersion.http2, eff0.opts.http_version);
        try std.testing.expect(eff0.opts.http_version_set);
        try std.testing.expectEqual(@as(usize, 3), eff0.opts.doh_headers.items.len);
        try std.testing.expectEqualStrings("X-Shared", eff0.opts.doh_headers.items[0].name);
        try std.testing.expectEqualStrings("global", eff0.opts.doh_headers.items[0].value);
        try std.testing.expectEqualStrings("Authorization", eff0.opts.doh_headers.items[1].name);
        try std.testing.expectEqualStrings("Bearer abc+def==", eff0.opts.doh_headers.items[1].value);
        try std.testing.expectEqualStrings("X-List", eff0.opts.doh_headers.items[2].name);
    }

    // Parse-time rejections.
    for ([_][]const u8{
        "@1.1.1.1#http2",
        "@https://1.1.1.1/dns-query#",
        "@https://1.1.1.1/dns-query#http2&",
        "@https://1.1.1.1/dns-query#&http2",
        "@https://1.1.1.1/dns-query#unknown=1",
        "@https://1.1.1.1/dns-query#http2&http3",
        "@https://1.1.1.1/dns-query#http2&http-version=3",
        "@https://1.1.1.1/dns-query#insecure=true",
        "@https://1.1.1.1/dns-query#tls-server-name=a&tls-server-name=b",
        "@https://1.1.1.1/dns-query#tls-ca-file=%ZZ",
        "@https://1.1.1.1/dns-query#tls-ca-file=%2",
        "@https://1.1.1.1/dns-query#doh-header=X-Bad: a%0D%0Ab",
    }) |bad| {
        try std.testing.expectError(error.InvalidServerOption, qiz.cli.parse(a, &.{ bad, "example.com" }));
    }
    try std.testing.expectError(error.ReservedDohHeader, qiz.cli.parse(a, &.{ "@https://1.1.1.1/dns-query#doh-header=Host:evil.example", "example.com" }));

    // Protocol conflicts and validation errors.
    {
        var udp_tls = try qiz.cli.parse(a, &.{ "@udp://1.1.1.1#insecure", "example.com" });
        defer udp_tls.deinit(a);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&udp_tls));
    }
    {
        var dot_doh = try qiz.cli.parse(a, &.{ "@tls://1.1.1.1#http2", "example.com" });
        defer dot_doh.deinit(a);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&dot_doh));
    }
    {
        var empty_ca = try qiz.cli.parse(a, &.{ "@tls://1.1.1.1#tls-ca-file=", "example.com" });
        defer empty_ca.deinit(a);
        try std.testing.expectError(error.InvalidTlsCaFile, qiz.validate.options(&empty_ca));
    }

    // Diagnostics never leak #fragment credentials on parse or validation errors.
    {
        var diag: qiz.cli.Diagnostic = .{};
        try std.testing.expectError(
            error.InvalidServerOption,
            qiz.cli.parseWithDiagnostic(a, &.{ "@https://1.1.1.1/dns-query#doh-header=Authorization: Bearer SUPER_SECRET&badkey", "example.com" }, &diag),
        );
        try std.testing.expect(std.mem.find(u8, diag.message(), "SUPER_SECRET") == null);
    }
    {
        var opts = try qiz.cli.parse(a, &.{ "@https://1.1.1.1:0/dns-query#doh-header=Authorization: Bearer SUPER_SECRET", "example.com" });
        defer opts.deinit(a);
        var diag: qiz.validate.Diagnostic = .{};
        try std.testing.expectError(error.InvalidPort, qiz.validate.optionsWithDiagnostic(&opts, &diag));
        try std.testing.expect(std.mem.find(u8, diag.message(), "SUPER_SECRET") == null);
    }
}

test "diff owner comparison preserves literal dots within labels" {
    const a = std.testing.allocator;
    const prefix = "\x00\x01\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00";
    const suffix = "\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x7f\x00\x00\x01";
    var x: qiz.diff_types.ServerResult = .{ .server_index = 0, .host = try a.dupe(u8, "x"), .port = 53, .protocol = .udp };
    defer x.deinit(a);
    var y: qiz.diff_types.ServerResult = .{ .server_index = 1, .host = try a.dupe(u8, "y"), .port = 53, .protocol = .udp };
    defer y.deinit(a);
    try qiz.diff_query.parseResponseIntoEntry(a, &x, prefix ++ "\x03a.b" ++ suffix);
    try qiz.diff_query.parseResponseIntoEntry(a, &y, prefix ++ "\x01a\x01b" ++ suffix);
    try std.testing.expect(!x.answers.items[0].keyEql(&y.answers.items[0]));
    try std.testing.expectEqualStrings("a\\.b", x.answers.items[0].owner);
}
