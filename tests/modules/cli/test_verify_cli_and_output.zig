// Unit tests for `qiz verify` CLI options, validation conflicts, subcommand -V rejection, help, and output formatting.
const std = @import("std");
const qiz = @import("qiz");

const a = std.testing.allocator;

test "verify command parses all 5 validation options and validates conflicts" {
    {
        var opts = try qiz.cli.parse(a, &.{
            "verify",
            "@1.1.1.1",
            "example.com",
            "AAAA",
            "--trust-anchor",
            ". DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
            "--trust-anchor-file=/tmp/anchors.xml",
            "--no-default-anchors",
            "--verify-time=+24h",
            "--max-queries=32",
            "--json",
            "-v",
        });
        defer opts.deinit(a);
        try std.testing.expectEqual(qiz.options.Command.verify, opts.command);
        try std.testing.expectEqual(@as(usize, 1), opts.verify_trust_anchors.items.len);
        try std.testing.expectEqual(@as(usize, 1), opts.verify_trust_anchor_files.items.len);
        try std.testing.expect(opts.verify_no_default_anchors);
        try std.testing.expectEqualStrings("+24h", opts.verify_time.?);
        try std.testing.expectEqual(@as(u32, 32), opts.max_queries);
        try qiz.validate.options(&opts);
    }

    // Iterative verify options and validation conflicts
    {
        var opts = try qiz.cli.parse(a, &.{
            "verify",
            "--iterative",
            "--root",
            "127.0.0.1:5353",
            "--root=[::1]:5354",
            "--tcp",
            "example.com",
            "AAAA",
        });
        defer opts.deinit(a);
        try std.testing.expectEqual(qiz.options.Command.verify, opts.command);
        try std.testing.expect(opts.verify_iterative);
        try std.testing.expectEqual(@as(usize, 2), opts.trace_roots.items.len);
        try qiz.validate.options(&opts);
    }

    // Forbidden options on verify
    const forbidden_cases = [_]struct { args: []const []const u8, err: anyerror }{
        .{ .args = &.{ "verify", "example.com", "--short" }, .err = error.OutputConflict },
        .{ .args = &.{ "verify", "example.com", "--short" }, .err = error.OutputConflict },
        .{ .args = &.{ "verify", "example.com", "--no-short" }, .err = error.OutputConflict },
        .{ .args = &.{ "verify", "example.com", "--no-dnssec" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "-V" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "--version" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--no-edns" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--no-rd" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--cd" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--ad" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--dnssec" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--file", "q.txt" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "@1.1.1.1", "@8.8.8.8", "example.com" }, .err = error.MultipleServersUnsupported },
        .{ .args = &.{ "verify", "example.com", "A", "CH" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "example.com", "--no-default-anchors" }, .err = error.MissingTrustAnchors },
        .{ .args = &.{ "verify", "example.com", "--max-queries=0" }, .err = error.InvalidCount },
        .{ .args = &.{ "verify", "example.com", "--verify-time=not-a-time" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--verify-time=2025-99-99T00:00:00Z" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--verify-time=2025-02-29T00:00:00Z" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--verify-time=2025-ab-cdTef:gh:i9Z" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--verify-time=20259999000000" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--verify-time=+9999999999999999d" }, .err = error.InvalidVerifyTime },
        .{ .args = &.{ "verify", "example.com", "--root", "1.1.1.1" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "--iterative", "@1.1.1.1", "example.com" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "--iterative", "--port", "5353", "example.com" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "verify", "--iterative", "--doh", "example.com" }, .err = error.ProtocolConflict },
        .{ .args = &.{ "verify", "--iterative", "--tls-server-name", "dns.example", "example.com" }, .err = error.ProtocolConflict },
        .{ .args = &.{ "verify", "--iterative", "--root", "127.0.0.1:0", "example.com" }, .err = error.InvalidPort },
        .{ .args = &.{ "verify", "--iterative", "--root", "127.0.0.1", "-6", "example.com" }, .err = error.AddressFamilyConflict },
        .{ .args = &.{ "verify", "example.com", "--count", "10" }, .err = error.UnsupportedFeature },
    };

    for (forbidden_cases) |tc| {
        var opts = try qiz.cli.parse(a, tc.args);
        defer opts.deinit(a);
        try std.testing.expectError(tc.err, qiz.validate.options(&opts));
    }

    // Verify-only options rejected on other commands, and -V/--version rejected on all subcommands
    const cross_cmd = [_][]const []const u8{
        &.{ "example.com", "--max-queries=10" },
        &.{ "example.com", "--iterative" },
        &.{ "trace", "example.com", "--no-default-anchors" },
        &.{ "trace", "example.com", "--iterative" },
        &.{ "bench", "example.com", "--verify-time=+1h" },
        &.{ "whois", "8.8.8.8", "--trust-anchor", ". DS 1 8 2 aa" },
        &.{ "trace", "-V" },
        &.{ "whois", "--version" },
        &.{ "bench", "-V" },
        &.{ "verify", "--version" },
    };
    for (cross_cmd) |args| {
        var opts = try qiz.cli.parse(a, args);
        defer opts.deinit(a);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
}

test "verify help and updated subcommand help match design specification" {
    {
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        var err: std.Io.Writer.Allocating = .init(a);
        defer err.deinit();
        try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, a, &.{ "verify", "-h" }, &out.writer, &err.writer));
        const text = out.written();
        try std.testing.expect(std.mem.find(u8, text, "qiz verify [@server] <name> [type] [class] [options]") != null);
        try std.testing.expect(std.mem.find(u8, text, "--iterative") != null);
        try std.testing.expect(std.mem.find(u8, text, "--root <server>") != null);
        try std.testing.expect(std.mem.find(u8, text, "--trust-anchor <record>") != null);
        try std.testing.expect(std.mem.find(u8, text, "--trust-anchor-file <path>") != null);
        try std.testing.expect(std.mem.find(u8, text, "BIND trust-anchors") != null);
        try std.testing.expect(std.mem.find(u8, text, "--no-default-anchors") != null);
        try std.testing.expect(std.mem.find(u8, text, "--verify-time <time>") != null);
        try std.testing.expect(std.mem.find(u8, text, "Format: ISO-8601, YYYYMMDDHHMMSS, Unix seconds, or [+-]<n>[s|m|h|d]") != null);
        try std.testing.expect(std.mem.find(u8, text, "--max-queries <n>") != null);
        try std.testing.expect(std.mem.find(u8, text, "Not supported: --short/--no-short, -V/--version") != null);
    }

    // Subcommands no longer advertise `-V, --version` in their help
    for ([_][]const []const u8{
        &.{ "trace", "-h" },
        &.{ "whois", "-h" },
        &.{ "bench", "-h" },
    }) |args| {
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        var err: std.Io.Writer.Allocating = .init(a);
        defer err.deinit();
        try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, a, args, &out.writer, &err.writer));
        try std.testing.expect(std.mem.find(u8, out.written(), "-V, --version") == null);
    }
}

test "verify human, verbose, and JSON Schema v1 output formats match specification" {
    var opts = try qiz.cli.parse(a, &.{ "verify", "@1.1.1.1", "example.com", "A" });
    defer opts.deinit(a);

    var res: qiz.dnssec_types.VerifyResult = .{
        .status = .secure,
        .query_name = try a.dupe(u8, "example.com."),
        .query_type = 1,
        .query_class = 1,
        .server_host = try a.dupe(u8, "1.1.1.1"),
        .server_port = 53,
        .protocol = .udp,
        .response_rcode = 0,
        .response_kind = .positive,
        .query_time = 1796803200,
        .verification_time = 1796803200,
        .total_queries = 6,
        .elapsed_ms = 75,
    };
    defer res.deinit(a);
    try res.addTrustAnchorUnique(a, ".", "DS", 38696, 8, 2, "builtin");
    try res.addChainStepUnique(a, ".", .secure);
    try res.addChainStepUnique(a, "com.", .secure);
    try res.addChainStepUnique(a, "example.com.", .secure);
    try res.answers.append(a, .{
        .name = try a.dupe(u8, "example.com."),
        .ttl = 300,
        .class = 1,
        .rtype = 1,
        .rdata = try a.dupe(u8, &.{ 93, 184, 216, 34 }),
        .status = .secure,
    });
    try res.addEvent(a, "example.com.", "RRSIG verified", .{});
    try res.queries.append(a, .{
        .stage = .target,
        .qname = try a.dupe(u8, "example.com."),
        .qtype = 1,
        .server = try a.dupe(u8, "1.1.1.1"),
        .protocol = .udp,
        .rcode = 0,
        .elapsed_ms = 12,
        .referral_zone = try a.dupe(u8, "com."),
        .ede = .{ .code = 6, .text = try a.dupe(u8, "upstream hint") },
    });
    try res.queries.append(a, .{
        .stage = .chain,
        .qname = try a.dupe(u8, "com."),
        .qtype = 43,
        .server = try a.dupe(u8, "1.1.1.1"),
        .protocol = .udp,
        .rcode = 0,
        .elapsed_ms = 8,
    });

    // 1. Default human output
    {
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        try qiz.verify_output.print(&out.writer, a, &opts, &res);
        const txt = out.written();
        try std.testing.expect(std.mem.find(u8, txt, "Verify example.com. A -> SECURE (NOERROR) via 1.1.1.1:53 UDP, 75 ms") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Trust chain\nZONE") != null);
        try std.testing.expect(std.mem.find(u8, txt, "93.184.216.34") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Queries: 6\n") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Query time:") == null);
    }

    // 2. Verbose human output includes Validation Details, Upstream EDE diagnostic label, and Queries table
    {
        opts.verbose = true;
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        try qiz.verify_output.print(&out.writer, a, &opts, &res);
        const txt = out.written();
        try std.testing.expect(std.mem.find(u8, txt, "Validation Details\n") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Upstream EDE (diagnostic, not local verdict):") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Queries (2)\n") != null);
        try std.testing.expect(std.mem.find(u8, txt, "#   STAGE   NAME") != null);
        try std.testing.expect(std.mem.find(u8, txt, "target  example.com.") != null);
        try std.testing.expect(std.mem.find(u8, txt, "[referral -> com.]") != null);
        try std.testing.expect(std.mem.find(u8, txt, "chain   com.") != null);
        try std.testing.expect(std.mem.find(u8, txt, "Transport\n") != null);
    }

    // 3. JSON Schema v1 + verbose JSON fields
    {
        opts.output = .json;
        opts.verbose = true;
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        try qiz.verify_output.print(&out.writer, a, &opts, &res);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, out.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expect(obj.get("schema_version") == null);
        try std.testing.expectEqualStrings("SECURE", obj.get("status").?.string);
        try std.testing.expectEqualStrings("example.com.", obj.get("query").?.object.get("name").?.string);
        try std.testing.expectEqualStrings("NOERROR", obj.get("response").?.object.get("rcode").?.string);
        try std.testing.expectEqualStrings("positive", obj.get("response").?.object.get("kind").?.string);
        try std.testing.expectEqual(@as(usize, 1), obj.get("answer").?.array.items.len);
        try std.testing.expectEqual(@as(usize, 2), obj.get("queries").?.array.items.len);
        const q0 = obj.get("queries").?.array.items[0].object;
        try std.testing.expectEqualStrings("target", q0.get("stage").?.string);
        try std.testing.expectEqualStrings("com.", q0.get("referral_zone").?.string);
        const q1 = obj.get("queries").?.array.items[1].object;
        try std.testing.expectEqualStrings("chain", q1.get("stage").?.string);
        try std.testing.expect(q1.get("referral_zone") == null);
        try std.testing.expectEqual(@as(usize, 1), obj.get("events").?.array.items.len);
        try std.testing.expectEqualStrings("recursive", obj.get("validation").?.object.get("mode").?.string);
        try std.testing.expect(obj.get("reason").? == .null);
        try std.testing.expect(obj.get("error").? == .null);
    }

    // 4. Iterative mode reflects in both verbose human output and JSON output
    {
        res.mode = .iterative;
        opts.output = .human;
        opts.verbose = true;
        var out_h: std.Io.Writer.Allocating = .init(a);
        defer out_h.deinit();
        try qiz.verify_output.print(&out_h.writer, a, &opts, &res);
        try std.testing.expect(std.mem.find(u8, out_h.written(), "Mode: iterative\n") != null);

        opts.output = .json;
        var out_j: std.Io.Writer.Allocating = .init(a);
        defer out_j.deinit();
        try qiz.verify_output.print(&out_j.writer, a, &opts, &res);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, out_j.written(), .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("iterative", parsed.value.object.get("validation").?.object.get("mode").?.string);
    }

    // 5. JSON includes resolved_ip & verbose diagnostics; unnegotiated DoH reports "DoH" / null version; human verbose shows proxy
    {
        var doh_opts = try qiz.cli.parse(a, &.{
            "verify",
            "@https://dns.example/dns-query",
            "example.com",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "-v",
        });
        defer doh_opts.deinit(a);

        res.protocol = .doh;
        res.http_version = .http1;
        res.http_version_known = false;
        res.resolved_ip = try a.dupe(u8, "198.51.100.1");
        res.diagnostics.timing.connect_ms = 5;
        res.diagnostics.tls = .{ .version = try a.dupe(u8, "TLSv1.3") };

        var out_h: std.Io.Writer.Allocating = .init(a);
        defer out_h.deinit();
        try qiz.verify_output.print(&out_h.writer, a, &doh_opts, &res);
        try std.testing.expect(std.mem.find(u8, out_h.written(), "via 198.51.100.1:53 DoH,") != null);
        try std.testing.expect(std.mem.find(u8, out_h.written(), "DoH/1.1") == null);
        try std.testing.expect(std.mem.find(u8, out_h.written(), "Proxy: socks5://127.0.0.1:1080\n") != null);

        doh_opts.output = .json;
        var out_j: std.Io.Writer.Allocating = .init(a);
        defer out_j.deinit();
        try qiz.verify_output.print(&out_j.writer, a, &doh_opts, &res);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, out_j.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const srv = obj.get("server").?.object;
        try std.testing.expectEqualStrings("198.51.100.1", srv.get("resolved_ip").?.string);
        try std.testing.expect(srv.get("http").?.object.get("version").? == .null);
        const diag = obj.get("diagnostics").?.object;
        try std.testing.expectEqual(@as(i64, 5), diag.get("timing").?.object.get("connect_ms").?.integer);
        try std.testing.expectEqualStrings("TLSv1.3", diag.get("tls").?.object.get("version").?.string);
    }
}
