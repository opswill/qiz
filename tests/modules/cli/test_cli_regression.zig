// Regression tests for CLI argument parsing, ownership safety, and option validation.
const std = @import("std");
const qiz = @import("qiz");

test "whois with -r and positional cleans up owned name without invalid free" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "-r", "1.1.1.1", "example.com" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", opts.name.?);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
}

test "repeated -r returns DuplicateOption without leaking owned name" {
    var diag: qiz.cli.Diagnostic = .{};
    try std.testing.expectError(error.DuplicateOption, qiz.cli.parseWithDiagnostic(std.testing.allocator, &.{ "-r", "1.1.1.1", "-r", "8.8.8.8" }, &diag));
    try std.testing.expectEqualStrings("duplicate option '-r'", diag.message());
}

test "cookie without equals does not consume the following argument" {
    var domain = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie", "mail.example.com" });
    defer domain.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("", domain.cookie.?);
    try std.testing.expectEqualStrings("mail.example.com", domain.name.?);

    var hex_positional = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie", "0102030405060708" });
    defer hex_positional.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("", hex_positional.cookie.?);
    try std.testing.expectEqualStrings("0102030405060708", hex_positional.name.?);

    var explicit = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie=0102030405060708", "example.com" });
    defer explicit.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("0102030405060708", explicit.cookie.?);
    try std.testing.expectEqualStrings("example.com", explicit.name.?);
}

test "server parser rejects bare @ and chained transport schemes" {
    try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ "@", "example.com" }));
    try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ "@tcp://https://dns.google", "example.com" }));
}

test "double-dash terminates option parsing for positional domain names" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "--", "example.com", "AAAA" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", opts.name.?);
    try std.testing.expectEqual(@as(u16, 28), opts.qtype);
}

test "validation rejects empty TLS SNI, port zero proxy/rdap, bench -r type conflict, and stray file-mode" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "--dot", "--tls-server-name=", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidTlsServerName, qiz.validate.options(&opts));
    }
    try std.testing.expectError(error.InvalidProxy, qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "--proxy=socks5://127.0.0.1:0", "example.com" }));
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "1.1.1.1", "--rdap-base=https://rdap.example:0/rdap" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&opts));
    }
    try std.testing.expectError(error.ReverseTypeConflict, qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "-r", "1.1.1.1", "-t", "A" }));
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--file-mode=cycle" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
}

test "validation rejects --short with --verbose and validates --ecs/--cookie early" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--short", "--verbose" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.OutputConflict, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--ecs=not-an-ip" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidEcs, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--ecs=192.0.2.1/33" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidEcs, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--ecs=192.0.2.1" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--ecs=0" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--cookie=1234" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidCookie, qiz.validate.options(&opts));
    }
}

test "multi-type query parsing and command restrictions" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "-t", "A", "-t", "AAAA,MX" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(@as(usize, 3), opts.query_types.items.len);
        try std.testing.expectEqual(@as(u16, 1), opts.query_types.items[0]);
        try std.testing.expectEqual(@as(u16, 28), opts.query_types.items[1]);
        try std.testing.expectEqual(@as(u16, 15), opts.query_types.items[2]);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "-t", "A,AAAA" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(@as(usize, 2), opts.bench_types.items.len);
    }
    try std.testing.expectError(error.MultipleTypesUnsupported, qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "-t", "A", "-t", "AAAA" }));
    try std.testing.expectError(error.MultipleTypesUnsupported, qiz.cli.parse(std.testing.allocator, &.{ "verify", "@1.1.1.1", "example.com", "A,AAAA" }));
    try std.testing.expectError(error.UnknownType, qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "A," }));
    try std.testing.expectError(error.TypeConflict, qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "A", "-t", "AAAA" }));
    try std.testing.expectError(error.TypeConflict, qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "A", "-t", "AAAA" }));
    try std.testing.expectError(error.ClassConflict, qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "A", "IN", "--class", "CH" }));
}

test "trace --follow-cname is only allowed on trace command" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--follow-cname" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expect(opts.trace_follow_cname);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--follow-cname" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "verify", "@1.1.1.1", "example.com", "--follow-cname" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--follow-cname" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "example.com", "--follow-cname" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
}

test "removed --no-short option is rejected as UnknownOption" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "--json", "--no-short", "example.com" }));
}

test "no-idn rejects non-ASCII server hosts and tls-server-name" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--no-idn", "@\xc3\xa9.example", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@\xff.example", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidIdnName, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--no-idn", "@tls://1.1.1.1", "--tls-server-name=\xc3\xa9.example", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
}

test "tls-server-name rejects unsafe characters and IP literal does not report SNI" {
    for ([_][]const u8{
        "dns.example\r\nInjected: 1",
        "dns.example/path",
        "bad host",
        "[::1]",
    }) |bad| {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@https://1.1.1.1/dns-query", "--tls-server-name", bad, "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidTlsServerName, qiz.validate.options(&opts));
    }

    var ip_sni = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://dns.example", "--tls-server-name=1.1.1.1", "--json", "example.com" });
    defer ip_sni.deinit(std.testing.allocator);
    try qiz.validate.options(&ip_sni);
    const pkt = try qiz.query.build(std.testing.allocator, &ip_sni);
    defer std.testing.allocator.free(pkt);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &ip_sni, .dot, 0, pkt, pkt, 1, 0, .http1, null);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"server_name\":null") != null);
}

test "address family conflicts with server IP literal and bind address are rejected early" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-4", "@2606:4700:4700::1111", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-6", "@1.1.1.1", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-4", "--bind=::1", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind=::1", "@1.1.1.1", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&opts));
    }
}

test "server and proxy parsers enforce strict bracketed IPv6, ports, and host characters" {
    for ([_][]const u8{
        "@[not-an-ip]",
        "@[1.1.1.1]:53",
        "@1.1.1.1:+53",
        "@https://dns.google?foo=bar",
        "@1.1.1.1 bad",
    }) |bad_server| {
        try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ bad_server, "example.com" }));
    }

    for ([_][]const u8{
        "socks5://[not-an-ip]:1080",
        "socks5://127.0.0.1:+1080",
        "socks5://127.0.0.1:1080/path",
    }) |bad_proxy| {
        try std.testing.expectError(error.InvalidProxy, qiz.cli.parse(std.testing.allocator, &.{ "--proxy", bad_proxy, "example.com" }));
    }

    var upper_proxy = try qiz.cli.parse(std.testing.allocator, &.{ "--proxy=SOCKS5://127.0.0.1:1080", "example.com" });
    defer upper_proxy.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("127.0.0.1", upper_proxy.proxy.?.host);
    try std.testing.expectEqual(@as(u16, 1080), upper_proxy.proxy.?.port);

    var encoded_proxy = try qiz.cli.parse(std.testing.allocator, &.{ "--proxy=socks5://u%3A1:p%40ss%25+1@[::1]:1080", "example.com" });
    defer encoded_proxy.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("::1", encoded_proxy.proxy.?.host);
    try std.testing.expectEqual(@as(u16, 1080), encoded_proxy.proxy.?.port);
    try std.testing.expectEqualStrings("u:1", encoded_proxy.proxy.?.username.?);
    try std.testing.expectEqualStrings("p@ss%+1", encoded_proxy.proxy.?.password.?);

    for ([_][]const u8{
        "socks5://user:bad%2@127.0.0.1:1080",
        "socks5://user:bad%GG@127.0.0.1:1080",
        "socks5://user:bad%00@127.0.0.1:1080",
        "socks5://u%3A1:p%40ss@127.0.0.1",
    }) |bad_encoded| {
        try std.testing.expectError(error.InvalidProxy, qiz.cli.parse(std.testing.allocator, &.{ "--proxy", bad_encoded, "example.com" }));
    }

    const max_decoded_proxy = "socks5://u%3A1:" ++ @as([254]u8, @splat('a')) ++ "%40@127.0.0.1:1080";
    var max_ok = try qiz.cli.parse(std.testing.allocator, &.{ "--proxy", max_decoded_proxy, "example.com" });
    defer max_ok.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 255), max_ok.proxy.?.password.?.len);
    try std.testing.expectEqual(@as(u8, '@'), max_ok.proxy.?.password.?[254]);

    const long_proxy = "socks5://u%3A1:" ++ @as([255]u8, @splat('a')) ++ "%40@127.0.0.1:1080";
    try std.testing.expectError(error.Socks5CredentialTooLong, qiz.cli.parse(std.testing.allocator, &.{ "--proxy", long_proxy, "example.com" }));
}

test "empty --cookie= is rejected while bare --cookie auto-generates" {
    try std.testing.expectError(error.InvalidCookie, qiz.cli.parse(std.testing.allocator, &.{ "--cookie=", "example.com" }));
}

test "padding on stream protocols is not capped by default UDP bufsize unless --bufsize is explicit" {
    var tcp_ok = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "@1.1.1.1", "example.com", "--padding=2000" });
    defer tcp_ok.deinit(std.testing.allocator);
    try qiz.validate.options(&tcp_ok);
    const pkt = try qiz.query.build(std.testing.allocator, &tcp_ok);
    defer std.testing.allocator.free(pkt);
    try std.testing.expect(pkt.len > 2000);

    var tcp_capped = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "@1.1.1.1", "example.com", "--bufsize=1232", "--padding=2000" });
    defer tcp_capped.deinit(std.testing.allocator);
    try std.testing.expectError(error.PaddingTooLarge, qiz.validate.options(&tcp_capped));
}

test "positional errors identify the right token and credential arguments stay private" {
    const cases = [_]struct { args: []const []const u8, err: anyerror, needle: []const u8 }{
        .{ .args = &.{ "x.test", "BAD", "--proxy", "socks5://u:SECRET@localhost:1080" }, .err = error.UnknownType, .needle = "'BAD'" },
        .{ .args = &.{ "x.test", "A", "BAD", "--doh-header", "Authorization: SECRET" }, .err = error.UnknownClass, .needle = "'BAD'" },
        .{ .args = &.{"--proxy=socks5://u:SECRET@localhost"}, .err = error.InvalidProxy, .needle = "socks5://" },
        .{ .args = &.{"--doh-header=Host: SECRET"}, .err = error.ReservedDohHeader, .needle = "reserved" },
        .{ .args = &.{"@https://localhost#doh-header=X:SECRET&http-version=9"}, .err = error.UnknownHttpVersion, .needle = "localhost" },
        .{ .args = &.{ "--server", "https://localhost#doh-header=X:SECRET&doh-method=bad" }, .err = error.UnknownDohMethod, .needle = "localhost" },
    };
    for (cases) |case| {
        var diag: qiz.cli.Diagnostic = .{};
        try std.testing.expectError(case.err, qiz.cli.parseWithDiagnostic(std.testing.allocator, case.args, &diag));
        try std.testing.expect(std.mem.find(u8, diag.message(), case.needle) != null);
        try std.testing.expect(std.mem.find(u8, diag.message(), "SECRET") == null);
    }
}

test "parallel bind conflicts follow socket transport and SOCKS5 control sockets" {
    const a = std.testing.allocator;
    const bind = "--bind=127.0.0.1:5300";
    for ([_][]const []const u8{
        &.{ "diff", "@127.0.0.1", "@127.0.0.2", "x", bind },
        &.{ "diff", "@quic://a", "@https://b#http3", "x", bind },
        &.{ "diff", "@tls://a", "@https://b#http2", "x", bind },
        &.{ "diff", "@udp://a", "@tcp://b", "x", bind, "--proxy=socks5://localhost:1080" },
        &.{ "check", "x", bind },
    }) |args| {
        var opts = try qiz.cli.parse(a, args);
        defer opts.deinit(a);
        try std.testing.expectError(error.OptionConflict, qiz.validate.options(&opts));
    }
    var mixed = try qiz.cli.parse(a, &.{ "diff", "@udp://a", "@tcp://b", "x", bind, "--padding=2000" });
    defer mixed.deinit(a);
    try qiz.validate.options(&mixed);
}
