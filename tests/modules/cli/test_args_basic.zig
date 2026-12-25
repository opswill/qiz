// CLI parser tests for basic query option handling.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeUdpDns = fake_dns.FakeUdpDns;
const appendInt = fake_dns.appendInt;
const dnsTcpNoAnswerResponse = fake_dns.dnsTcpNoAnswerResponse;
const dnsUdpNoAnswerPaddingResponse = fake_dns.dnsUdpNoAnswerPaddingResponse;
const recvExact = fake_dns.recvExact;
const sendAll = fake_dns.sendAll;
const net = fake_dns.net;
const io = std.testing.io;

test "parse server name type and short output" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "AAAA", "--short" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("1.1.1.1", opts.servers.items[0].host);
    try std.testing.expectEqual(@as(u16, 53), opts.servers.items[0].port);
    try std.testing.expectEqualStrings("example.com", opts.name.?);
    try std.testing.expectEqual(@as(u16, 28), opts.qtype);
    try std.testing.expectEqual(qiz.options.OutputMode.short, opts.output);
}

test "whois command parses target and rejects dns routing options" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "AS15169", "--json", "-v", "--timeout", "1000ms" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Command.rdap, opts.command);
    try std.testing.expectEqualStrings("AS15169", opts.name.?);
    try std.testing.expectEqual(qiz.options.OutputMode.json, opts.output);
    try std.testing.expect(opts.verbose);
    try std.testing.expectEqual(@as(u32, 1000), opts.timeout_ms);
    try qiz.validate.options(&opts);

    var default_timeout = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "AS15169" });
    defer default_timeout.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, qiz.options.rdap_default_timeout_ms), default_timeout.timeout_ms);

    var base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base", "https://rdap.example/registry/", "8.8.8.8" });
    defer base.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("https://rdap.example/registry/", base.rdap_base.?);
    try qiz.validate.options(&base);

    var base_equals = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://rdap.example/registry", "AS15169" });
    defer base_equals.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("https://rdap.example/registry", base_equals.rdap_base.?);
    try qiz.validate.options(&base_equals);

    var base_upper = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=HTTPS://rdap.example/registry", "8.8.8.8" });
    defer base_upper.deinit(std.testing.allocator);
    try qiz.validate.options(&base_upper);

    var invalid_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base", "http://rdap.example", "8.8.8.8" });
    defer invalid_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&invalid_base));

    var query_string_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://rdap.example?foo=1", "8.8.8.8" });
    defer query_string_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&query_string_base));

    var path_query_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://rdap.example/registry?foo=1", "8.8.8.8" });
    defer path_query_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&path_query_base));

    var bad_ipv6_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://[not-ip]/", "8.8.8.8" });
    defer bad_ipv6_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&bad_ipv6_base));

    var bad_host_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://bad]host/", "8.8.8.8" });
    defer bad_host_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&bad_host_base));

    var injected_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://rdap.example/\r\nHost:evil.example", "8.8.8.8" });
    defer injected_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&injected_base));

    var fragment_base = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "--rdap-base=https://rdap.example/#fragment", "8.8.8.8" });
    defer fragment_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidRdapBase, qiz.validate.options(&fragment_base));

    var bind_v4_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "-4", "--bind", "::1" });
    defer bind_v4_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&bind_v4_conflict));

    var bind_v6_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "-6", "--bind", "127.0.0.1" });
    defer bind_v6_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&bind_v6_conflict));

    var base_family_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--rdap-base=https://127.0.0.1/", "-6" });
    defer base_family_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&base_family_conflict));

    var base_bind_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--rdap-base=https://[::1]/", "--bind", "127.0.0.1" });
    defer base_bind_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&base_bind_conflict));

    var base_proxy_ok = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--rdap-base=https://127.0.0.1/", "-6", "--proxy", "socks5://127.0.0.1:1080" });
    defer base_proxy_ok.deinit(std.testing.allocator);
    try qiz.validate.options(&base_proxy_ok);

    var http2_opt = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--http2" });
    defer http2_opt.deinit(std.testing.allocator);
    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&http2_opt));

    var doh_and_udp = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--doh-header", "X-Test: 1", "--udp" });
    defer doh_and_udp.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&doh_and_udp));

    var query_base = try qiz.cli.parse(std.testing.allocator, &.{ "--rdap-base", "https://rdap.example", "example.com" });
    defer query_base.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&query_base));

    var retries = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--retries", "1" });
    defer retries.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&retries));

    var server = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "@1.1.1.1", "8.8.8.8" });
    defer server.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&server));

    var protocol = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--tcp" });
    defer protocol.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&protocol));

    var reverse = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "-r", "8.8.8.8" });
    defer reverse.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&reverse));

    var edns = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--no-edns" });
    defer edns.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&edns));

    var fallback = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--no-tcp-fallback" });
    defer fallback.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&fallback));

    try std.testing.expectError(error.TooManyPositionals, qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "A" }));
}

test "reverse IPv4 becomes PTR query name" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-r", "1.2.3.4" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u16, 12), opts.qtype);
    try std.testing.expectEqualStrings("4.3.2.1.in-addr.arpa.", opts.name.?);

    var long_opts = try qiz.cli.parse(std.testing.allocator, &.{"--reverse=1.2.3.4"});
    defer long_opts.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 12), long_opts.qtype);
    try std.testing.expectEqualStrings("4.3.2.1.in-addr.arpa.", long_opts.name.?);
}

test "reverse IPv6 becomes PTR query name" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-r", "2001:db8::1" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u16, 12), opts.qtype);
    try std.testing.expectEqualStrings("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", opts.name.?);
}

test "reverse query rejects non PTR type and positional arguments" {
    try std.testing.expectError(error.ReverseTypeConflict, qiz.cli.parse(std.testing.allocator, &.{ "-r", "1.2.3.4", "-t", "A" }));
    try std.testing.expectError(error.ReverseTypeConflict, qiz.cli.parse(std.testing.allocator, &.{ "-t", "A", "-r", "1.2.3.4" }));

    var diag: qiz.cli.Diagnostic = .{};
    try std.testing.expectError(error.ReversePositionalConflict, qiz.cli.parseWithDiagnostic(std.testing.allocator, &.{ "-r", "1.2.3.4", "PTR" }, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "-r/--reverse cannot be combined with positional argument 'PTR'") != null);
}

test "server uri sets protocol and path" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Protocol.doh, opts.protocol);
    try std.testing.expectEqualStrings("dns.google", opts.servers.items[0].host);
    try std.testing.expectEqual(@as(u16, 443), opts.servers.items[0].port);
    try std.testing.expectEqualStrings("/dns-query", opts.servers.items[0].doh_path);
}

test "server uri protocol conflicts with explicit protocol" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--protocol=udp", "@https://dns.google/dns-query", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--protocol=udp", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&opts));
    }
    {
        var same = try qiz.cli.parse(std.testing.allocator, &.{ "--doh", "@https://dns.google/dns-query", "example.com" });
        defer same.deinit(std.testing.allocator);
        try qiz.validate.options(&same);
        try std.testing.expectEqual(qiz.options.Protocol.doh, same.protocol);
    }
}

test "only doh server uri accepts path" {
    try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ "@udp://1.1.1.1/dns-query", "example.com" }));
    try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ "@tls://dns.example/dns-query", "example.com" }));
    try std.testing.expectError(error.InvalidServer, qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1/dns-query", "example.com" }));
}

test "explicit port overrides default uri port and conflicts with explicit uri port" {
    var allowed = try qiz.cli.parse(std.testing.allocator, &.{ "--port=5353", "@https://dns.google/dns-query", "example.com" });
    defer allowed.deinit(std.testing.allocator);
    try qiz.validate.options(&allowed);
    try std.testing.expectEqual(qiz.options.Protocol.doh, allowed.protocol);
    try std.testing.expectEqual(@as(u16, 5353), allowed.servers.items[0].port);
    try std.testing.expectEqualStrings("/dns-query", allowed.servers.items[0].doh_path);

    var conflict = try qiz.cli.parse(std.testing.allocator, &.{ "--port=5353", "@https://dns.google:443/dns-query", "example.com" });
    defer conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.OptionConflict, qiz.validate.options(&conflict));
}

test "long protocol and flag aliases match cli design" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "--ipv4", "--no-rd", "--cd", "--ad", "--dnssec", "--retries", "4", "--bufsize", "1400", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Protocol.tcp, opts.protocol);
    try std.testing.expectEqual(qiz.options.AddressFamily.ipv4, opts.address_family);
    try std.testing.expect(!opts.rd);
    try std.testing.expect(opts.cd);
    try std.testing.expect(opts.ad);
    try std.testing.expect(opts.dnssec_ok);
    try std.testing.expect(opts.edns);
    try std.testing.expectEqual(qiz.options.OutputMode.human, opts.output);
    try std.testing.expect(!opts.short_requested);
    try std.testing.expectEqual(@as(u8, 4), opts.retries);
    try std.testing.expectEqual(@as(u16, 1400), opts.udp_size);

    var v6 = try qiz.cli.parse(std.testing.allocator, &.{ "--ipv6", "example.com" });
    defer v6.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.AddressFamily.ipv6, v6.address_family);
}

test "generic type and class mnemonics parse" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "TYPE65", "CLASS3" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u16, 65), opts.qtype);
    try std.testing.expectEqual(@as(u16, 3), opts.qclass);

    try std.testing.expectError(error.UnknownType, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "TYPE" }));
    try std.testing.expectError(error.UnknownClass, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "A", "CLASS" }));
    try std.testing.expectError(error.UnknownClass, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "A", "CLASSx" }));
}

test "long options accept equals form for normal query" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--server=1.1.1.1", "--port=5353", "--protocol=tcp", "--type=AAAA", "--class=1", "--bind=0.0.0.0#0", "--timeout=1234ms", "--retries=4", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("1.1.1.1", opts.servers.items[0].host);
    try std.testing.expectEqual(@as(u16, 5353), opts.servers.items[0].port);
    try std.testing.expectEqual(qiz.options.Protocol.tcp, opts.protocol);
    try std.testing.expectEqual(@as(u16, 28), opts.qtype);
    try std.testing.expectEqual(@as(u16, 1), opts.qclass);
    try std.testing.expectEqualStrings("0.0.0.0", opts.bind_addr.?);
    try std.testing.expectEqual(@as(u32, 1234), opts.timeout_ms);
    try std.testing.expectEqual(@as(u8, 4), opts.retries);
    try qiz.validate.options(&opts);
}

test "padding option parses consistently" {
    var spaced = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--padding", "128" });
    defer spaced.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 128), spaced.padding.?);

    var equals = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--padding=64" });
    defer equals.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 64), equals.padding.?);

    try std.testing.expectError(error.InvalidPadding, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--padding", "x" }));
    try std.testing.expectError(error.InvalidPadding, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--padding=" }));
}

test "doh options accept equals form" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--server=https://dns.google", "--doh-path=/custom", "--doh-method=get", "--doh-header=Authorization: Bearer tok", "--doh-header", "X-Client: qiz", "--http-version=1.1", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Protocol.doh, opts.protocol);
    try std.testing.expectEqualStrings("/custom", opts.doh_path);
    try std.testing.expectEqualStrings("/custom", opts.servers.items[0].doh_path);
    try std.testing.expectEqual(qiz.options.DohMethod.get, opts.doh_method);
    try std.testing.expectEqual(@as(usize, 2), opts.doh_headers.items.len);
    try std.testing.expectEqualStrings("Authorization", opts.doh_headers.items[0].name);
    try std.testing.expectEqualStrings("authorization", opts.doh_headers.items[0].lower_name);
    try std.testing.expectEqualStrings("Bearer tok", opts.doh_headers.items[0].value);
    try std.testing.expectEqualStrings("X-Client", opts.doh_headers.items[1].name);
    try std.testing.expectEqualStrings("x-client", opts.doh_headers.items[1].lower_name);
    try std.testing.expectEqualStrings("qiz", opts.doh_headers.items[1].value);
    try std.testing.expectEqual(qiz.options.HttpVersion.http1, opts.http_version);
    try qiz.validate.options(&opts);
}

test "doh-header validates syntax, trims OWS, rejects reserved and non-doh usage" {
    // Empty value and surrounding OWS trimming are valid.
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", "X-Empty:", "--doh-header=X-Space: \t value \t" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(usize, 2), opts.doh_headers.items.len);
        try std.testing.expectEqualStrings("", opts.doh_headers.items[0].value);
        try std.testing.expectEqualStrings("value", opts.doh_headers.items[1].value);
        try qiz.validate.options(&opts);
    }

    // Invalid header syntax and injection attempts.
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", "NoColon" }));
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", ":empty-name" }));
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", "Bad Name: val" }));
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", ":authority: evil.example" }));
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", "X-Test: bad\r\nInjected: yes" }));
    try std.testing.expectError(error.InvalidDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", "X-Test: bad\x00val" }));

    // Reserved/managed framing headers are rejected case-insensitively.
    for ([_][]const u8{
        "Host: evil.example",
        "Content-Length: 99",
        "Content-Type: text/plain",
        "Accept: */*",
        "Connection: close",
        "Transfer-Encoding: chunked",
        "Keep-Alive: timeout=5",
        "Proxy-Connection: keep-alive",
        "Upgrade: h2c",
        "TE: trailers",
    }) |hdr| {
        try std.testing.expectError(error.ReservedDohHeader, qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--doh-header", hdr }));
    }

    // Non-DoH protocol, trace, and whois reject --doh-header.
    {
        var udp = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "--udp", "example.com", "--doh-header", "X-Test: 1" });
        defer udp.deinit(std.testing.allocator);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&udp));
    }
    {
        var trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--doh-header", "X-Test: 1" });
        defer trace.deinit(std.testing.allocator);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&trace));
    }
    {
        var whois = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--doh-header", "X-Test: 1" });
        defer whois.deinit(std.testing.allocator);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&whois));
    }
    // Bench with DoH accepts --doh-header.
    {
        var bench = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@https://dns.google/dns-query", "example.com", "--http2", "--doh-header", "X-Bench: yes" });
        defer bench.deinit(std.testing.allocator);
        try qiz.validate.options(&bench);
    }
}

test "empty TLS CA path is rejected" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "example.com", "--tls-ca-file=" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidTlsCaFile, qiz.validate.options(&opts));
}

test "doh path must be absolute path" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--server=https://dns.google", "--doh-path=custom", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.InvalidDohPath, qiz.validate.options(&opts));

    var injected = try qiz.cli.parse(std.testing.allocator, &.{ "--server=https://dns.google", "--doh-path=/dns-query\r\nHost:evil.example", "example.com" });
    defer injected.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidDohPath, qiz.validate.options(&injected));

    var fragment = try qiz.cli.parse(std.testing.allocator, &.{ "--server=https://dns.google", "--doh-path=/dns-query#fragment", "example.com" });
    defer fragment.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidDohPath, qiz.validate.options(&fragment));
}

test "short and json conflict survives option ordering" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--short", "--json", "example.com" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectError(error.OutputConflict, qiz.validate.options(&opts));

    var rev = try qiz.cli.parse(std.testing.allocator, &.{ "--json", "--short", "example.com" });
    defer rev.deinit(std.testing.allocator);
    try std.testing.expectError(error.OutputConflict, qiz.validate.options(&rev));

    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "--no-short", "example.com" }));
}

test "raw output option was removed" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "--json", "--raw", "example.com" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "-z", "example.com" }));
}

test "http flags imply doh and update an earlier bare server port" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@127.0.0.1", "--http2", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(qiz.options.Protocol.doh, opts.protocol);
    try std.testing.expect(!opts.protocol_set);
    try std.testing.expectEqual(@as(u16, 443), opts.servers.items[0].port);
}

test "default resolver honors port override and is not used by encrypted protocols" {
    var plain = try qiz.cli.parse(std.testing.allocator, &.{ "-p", "5353", "example.com" });
    defer plain.deinit(std.testing.allocator);
    try qiz.resolver_config.fillDefaultServer(std.testing.io, std.testing.allocator, &plain);
    try std.testing.expect(plain.servers.items.len != 0);
    for (plain.servers.items) |server| try std.testing.expectEqual(@as(u16, 5353), server.port);

    var encrypted = try qiz.cli.parse(std.testing.allocator, &.{ "--dot", "example.com" });
    defer encrypted.deinit(std.testing.allocator);
    try qiz.resolver_config.fillDefaultServer(std.testing.io, std.testing.allocator, &encrypted);
    try std.testing.expectEqual(@as(usize, 0), encrypted.servers.items.len);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&encrypted));
}

test "query all reports failure and json includes per-server error object" {
    const oversized = try std.testing.allocator.alloc(u8, 257);
    defer std.testing.allocator.free(oversized);
    oversized[0] = '@';
    @memset(oversized[1..], 'a');

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ oversized, "--tcp", "example.com" }, &stdout.writer, &stderr.writer));

    var json_stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_stdout.deinit();
    var json_stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_stderr.deinit();
    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ oversized, "--tcp", "example.com", "--json" }, &json_stdout.writer, &json_stderr.writer));
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json_stdout.written(), .{});
    defer parsed.deinit();
    const err_obj = parsed.value.object.get("error").?.object;
    try std.testing.expectEqualStrings("HostNameTooLong", err_obj.get("code").?.string);
}

test "query rejects removed raw dumps and server-strategy" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "@192.0.2.1", "example.com", "--raw" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "@192.0.2.1", "example.com", "--server-strategy=all" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "@192.0.2.1", "example.com", "--server-strategy=race" }));
}

test "verbose query is printed when execution fails before response" {
    const server_arg = try std.testing.allocator.alloc(u8, 257);
    defer std.testing.allocator.free(server_arg);
    server_arg[0] = '@';
    @memset(server_arg[1..], 'a');

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "example.com", "--verbose" }, &stdout.writer, &stderr.writer));
    const text = try stdout.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "Wire\nQuery ") != null);
    try std.testing.expect(std.mem.find(u8, text, "Response ") == null);
    try std.testing.expect(std.mem.find(u8, text, "Query failed: HostNameTooLong") != null);
    try std.testing.expect(std.mem.find(u8, text, "Attempts: 1") != null);
}

test "query, verify, and bench reject multiple servers" {
    const cases = [_][]const []const u8{
        &.{ "@192.0.2.1", "@192.0.2.2", "example.com" },
        &.{ "--server=192.0.2.1", "--server=192.0.2.2", "example.com", "--json" },
        &.{ "verify", "@192.0.2.1", "@192.0.2.2", "example.com" },
        &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--count=1" },
    };
    for (cases) |argv| {
        var opts = try qiz.cli.parse(std.testing.allocator, argv);
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.MultipleServersUnsupported, qiz.validate.options(&opts));
    }
}

test "removed human section toggles are rejected" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--no-stats" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--comments" }));
}

test "removed ttl unit toggles are rejected" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--ttl-units" }));
}

test "ecs only supports IN class" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--class=3", "--ecs=203.0.113.0/24" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.EcsClassConflict, qiz.validate.options(&opts));
}

test "no edns conflicts with explicit edns tuning" {
    var plain = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--no-edns" });
    defer plain.deinit(std.testing.allocator);
    try qiz.validate.options(&plain);

    var bufsize = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--no-edns", "--bufsize=1232" });
    defer bufsize.deinit(std.testing.allocator);
    try std.testing.expectError(error.EdnsConflict, qiz.validate.options(&bufsize));
}

test "doh options conflict with non-doh protocol" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "--udp", "example.com", "--doh-method", "get" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&opts));
}

test "tls options parse but are not silently ignored" {
    var udp = try qiz.cli.parse(std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--tls-server-name=cloudflare-dns.com", "--tls-ca-file", "/tmp/ca.pem", "--insecure" });
    defer udp.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("cloudflare-dns.com", udp.tls_server_name.?);
    try std.testing.expectEqualStrings("/tmp/ca.pem", udp.tls_ca_file.?);
    try std.testing.expect(udp.insecure);
    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&udp));

    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--tls-server-name", "dns.google", "--insecure" });
    defer doh.deinit(std.testing.allocator);
    try qiz.validate.options(&doh);

    var doh2 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--http2", "--tls-server-name", "dns.google", "--insecure" });
    defer doh2.deinit(std.testing.allocator);
    try qiz.validate.options(&doh2);

    var doh_ca = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--tls-ca-file", "/tmp/ca.pem" });
    defer doh_ca.deinit(std.testing.allocator);
    try qiz.validate.options(&doh_ca);

    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "example.com", "--tls-server-name", "cloudflare-dns.com", "--insecure" });
    defer dot.deinit(std.testing.allocator);
    try qiz.validate.options(&dot);

    var dot_ca = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "example.com", "--tls-ca-file", "/tmp/ca.pem" });
    defer dot_ca.deinit(std.testing.allocator);
    try qiz.validate.options(&dot_ca);

    var doq_tls = try qiz.cli.parse(std.testing.allocator, &.{ "@quic://dns.example", "example.com", "--tls-server-name", "dns.example", "--insecure", "--tls-ca-file", "/tmp/ca.pem" });
    defer doq_tls.deinit(std.testing.allocator);
    try qiz.validate.options(&doq_tls);

    var doq_v4 = try qiz.cli.parse(std.testing.allocator, &.{ "@quic://dns.example", "example.com", "-4" });
    defer doq_v4.deinit(std.testing.allocator);
    try qiz.validate.options(&doq_v4);

    var missing = try qiz.cli.parse(std.testing.allocator, &.{ "--dot", "example.com", "--tls-server-name", "cloudflare-dns.com" });
    defer missing.deinit(std.testing.allocator);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&missing));
}

test "trace command parses and enforces its option contract" {
    var trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--max-queries=8", "--cd", "--ad" });
    defer trace.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Command.trace, trace.command);
    try std.testing.expectEqual(@as(u32, 8), trace.max_queries);
    try qiz.validate.options(&trace);

    var tcp_trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--tcp" });
    defer tcp_trace.deinit(std.testing.allocator);
    try qiz.validate.options(&tcp_trace);

    var json_trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--json" });
    defer json_trace.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.OutputMode.json, json_trace.output);
    try qiz.validate.options(&json_trace);

    var short_trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--short" });
    defer short_trace.deinit(std.testing.allocator);
    try std.testing.expectError(error.OutputConflict, qiz.validate.options(&short_trace));

    var both_trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--json", "--short" });
    defer both_trace.deinit(std.testing.allocator);
    try std.testing.expectError(error.OutputConflict, qiz.validate.options(&both_trace));

    var doh_trace = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--doh" });
    defer doh_trace.deinit(std.testing.allocator);
    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&doh_trace));

    var orphan_option = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--max-queries=0" });
    defer orphan_option.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&orphan_option));

    var server = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "@1.1.1.1", "example.com" });
    defer server.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&server));

    var file = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "--file", "queries.txt" });
    defer file.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&file));

    var rd = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--no-rd" });
    defer rd.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&rd));

    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--trace" }));
}

test "trace --root parses repeatable custom roots and enforces validation rules" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{
            "trace",
            "example.internal",
            "--root",
            "10.0.0.53",
            "--root=10.0.0.54:5353",
            "--root",
            "2001:db8::53",
            "--root=[2001:db8::54]:5354",
            "--root=root.internal:5355",
        });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(usize, 5), opts.trace_roots.items.len);
        try std.testing.expectEqualStrings("10.0.0.53", opts.trace_roots.items[0].host);
        try std.testing.expectEqual(@as(u16, 53), opts.trace_roots.items[0].port);
        try std.testing.expectEqualStrings("10.0.0.54", opts.trace_roots.items[1].host);
        try std.testing.expectEqual(@as(u16, 5353), opts.trace_roots.items[1].port);
        try std.testing.expectEqualStrings("2001:db8::53", opts.trace_roots.items[2].host);
        try std.testing.expectEqual(@as(u16, 53), opts.trace_roots.items[2].port);
        try std.testing.expectEqualStrings("2001:db8::54", opts.trace_roots.items[3].host);
        try std.testing.expectEqual(@as(u16, 5354), opts.trace_roots.items[3].port);
        try std.testing.expectEqualStrings("root.internal", opts.trace_roots.items[4].host);
        try std.testing.expectEqual(@as(u16, 5355), opts.trace_roots.items[4].port);
        try qiz.validate.options(&opts);
    }

    // Invalid root syntax.
    for ([_][]const u8{
        "",
        "@10.0.0.1",
        "user@10.0.0.1",
        "10.0.0.1#53",
        "10.0.0.1?q=1",
        "udp://10.0.0.1",
        "https://10.0.0.1/dns-query",
        "10.0.0.1/path",
        "10.0.0.1:abc",
        "10.0.0.1:+53",
        "[::1]:+53",
        "10.0.0.1:99999",
        "[::1",
        "[127.0.0.1]:53",
        "foo:bar:baz",
        ":53",
    }) |bad| {
        try std.testing.expectError(error.InvalidTraceRoot, qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--root", bad }));
    }

    // Port 0 rejected in validation.
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--root=10.0.0.1:0" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidPort, qiz.validate.options(&opts));
    }

    // Address family conflict when all custom roots are mismatched IP literals.
    {
        var v4_only_with_v6_flag = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--root=127.0.0.1", "-6" });
        defer v4_only_with_v6_flag.deinit(std.testing.allocator);
        try std.testing.expectError(error.AddressFamilyConflict, qiz.validate.options(&v4_only_with_v6_flag));
    }
    {
        var mixed_with_v4_flag = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "example.com", "--root=::1", "--root=127.0.0.1", "-4" });
        defer mixed_with_v4_flag.deinit(std.testing.allocator);
        try qiz.validate.options(&mixed_with_v4_flag);
    }

    // Rejected outside trace command.
    {
        var query = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--root=10.0.0.1" });
        defer query.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&query));
    }
    {
        var bench = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@10.0.0.1", "example.com", "--root=10.0.0.1" });
        defer bench.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&bench));
    }
    {
        var whois = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "8.8.8.8", "--root=10.0.0.1" });
        defer whois.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&whois));
    }
}

test "command-only and protocol-only options are rejected" {
    var query_bench = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--concurrency", "1" });
    defer query_bench.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&query_bench));

    var bench_verbose = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "example.com", "--verbose" });
    defer bench_verbose.deinit(std.testing.allocator);
    try qiz.validate.options(&bench_verbose);
    try std.testing.expect(bench_verbose.verbose);

    var tcp_fallback = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--tcp", "--no-tcp-fallback" });
    defer tcp_fallback.deinit(std.testing.allocator);
    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&tcp_fallback));
}

test "trace referral parser extracts glue addresses" {
    const packet = try referralPacket();
    defer std.testing.allocator.free(packet);

    var servers = try qiz.trace.referralServers(std.testing.allocator, packet);
    defer qiz.trace.freeServerList(std.testing.allocator, &servers);

    try std.testing.expectEqual(@as(usize, 1), servers.items.len);
    try std.testing.expectEqualStrings("192.0.2.53", servers.items[0].host);
}

test "verbose and idn flags parse and validate names" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-v", "example.com" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expect(opts.verbose);
    try std.testing.expect(opts.idn_enabled);
    try qiz.validate.options(&opts);

    var noidn = try qiz.cli.parse(std.testing.allocator, &.{ "--no-idn", "example.com" });
    defer noidn.deinit(std.testing.allocator);
    try std.testing.expect(!noidn.idn_enabled);
    try qiz.validate.options(&noidn);

    var non_ascii = try qiz.cli.parse(std.testing.allocator, &.{"\xc3\xa9.test"});
    defer non_ascii.deinit(std.testing.allocator);
    try qiz.validate.options(&non_ascii);

    var disabled = try qiz.cli.parse(std.testing.allocator, &.{ "--no-idn", "\xc3\xa9.test" });
    defer disabled.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&disabled));

    var invalid = try qiz.cli.parse(std.testing.allocator, &.{"\xff.test"});
    defer invalid.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidIdnName, qiz.validate.options(&invalid));
}

test "idn names are encoded in query wire" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{"\xc3\xa9.test"});
    defer opts.deinit(std.testing.allocator);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const dns = qiz.dns;
    var pos: usize = 12;
    const name = try dns.reconstructName(packet, &pos, std.testing.allocator);
    defer std.testing.allocator.free(name);
    try std.testing.expectEqualStrings("xn--9ca.test", name);

    const ascii = try qiz.idn.toAscii(std.testing.allocator, "b\xc3\xbccher.example.");
    defer ascii.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("xn--bcher-kva.example.", ascii.text);

    const unicode = try qiz.idn.toUnicode(std.testing.allocator, "xn--bcher-kva.example.");
    defer unicode.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("b\xc3\xbccher.example.", unicode.text);
}

test "idn response names are decoded for output" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);

    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "xn--bcher-kva.example");
    try appendInt(&packet, u16, 5);
    try appendInt(&packet, u16, 1);

    var cname: std.ArrayList(u8) = .empty;
    defer cname.deinit(std.testing.allocator);
    try dns.name.appendWire(&cname, std.testing.allocator, "xn--9ca.test");
    try appendAnswer(&packet, 5, cname.items);

    var opts: qiz.options.Options = .{ .name = "b\xc3\xbccher.example", .qtype = 5 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "b\xc3\xbccher.example.") != null);
    try std.testing.expect(std.mem.find(u8, text, "CNAME") != null);
    try std.testing.expect(std.mem.find(u8, text, "\xc3\xa9.test.") != null);
}

test "proxy accepts socks5 for all transports" {
    try std.testing.expectError(error.UnsupportedProxyScheme, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--proxy=http://127.0.0.1:1080" }));
    try std.testing.expectError(error.UnsupportedProxyScheme, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--proxy", "http://127.0.0.1:1080" }));
    try std.testing.expectError(error.InvalidProxy, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--proxy=socks5://127.0.0.1" }));

    var udp = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--proxy=socks5://127.0.0.1:1080" });
    defer udp.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("127.0.0.1", udp.proxy.?.host);
    try std.testing.expectEqual(@as(u16, 1080), udp.proxy.?.port);
    try qiz.validate.options(&udp);

    var tcp = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "example.com", "--proxy", "socks5://user:pass@[::1]:1081" });
    defer tcp.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("::1", tcp.proxy.?.host);
    try std.testing.expectEqual(@as(u16, 1081), tcp.proxy.?.port);
    try std.testing.expectEqualStrings("user", tcp.proxy.?.username.?);
    try std.testing.expectEqualStrings("pass", tcp.proxy.?.password.?);
    try qiz.validate.options(&tcp);

    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "example.com", "--proxy=socks5://127.0.0.1:1080" });
    defer dot.deinit(std.testing.allocator);
    try qiz.validate.options(&dot);

    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--proxy=socks5://127.0.0.1:1080" });
    defer doh.deinit(std.testing.allocator);
    try qiz.validate.options(&doh);

    var doh2 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--http2", "--proxy=socks5://127.0.0.1:1080" });
    defer doh2.deinit(std.testing.allocator);
    try qiz.validate.options(&doh2);

    var doh3 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com", "--http3", "--proxy=socks5://127.0.0.1:1080" });
    defer doh3.deinit(std.testing.allocator);
    try qiz.validate.options(&doh3);

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "@quic://dns.adguard-dns.com", "example.com", "--proxy=socks5://127.0.0.1:1080" });
    defer doq.deinit(std.testing.allocator);
    try qiz.validate.options(&doq);

    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "example.com", "--no-proxy" }));

    try std.testing.expectError(error.InvalidProxy, qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "example.com", "--proxy=socks5://user@127.0.0.1:1080" }));

    const long_credential: [256]u8 = @splat('x');
    try std.testing.expectError(error.Socks5CredentialTooLong, qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "example.com", "--proxy=socks5://" ++ long_credential ++ ":pass@127.0.0.1:1080" }));
    try std.testing.expectError(error.Socks5CredentialTooLong, qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "example.com", "--proxy=socks5://user:" ++ long_credential ++ "@127.0.0.1:1080" }));
}

test "tcp query can use socks5 connect proxy" {
    var proxy: FakeSocks5TcpDns = .{};
    try proxy.init();
    defer proxy.deinit();

    const proxy_arg = try std.testing.allocator.print("socks5://127.0.0.1:{d}", .{proxy.port});
    defer std.testing.allocator.free(proxy_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "@example.test", "example.com", "--proxy", proxy_arg });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer std.testing.allocator.free(result.response);
    defer if (result.resolved_ip) |ip| std.testing.allocator.free(ip);
    try std.testing.expectEqual(qiz.options.Protocol.tcp, result.protocol);
}

test "udp query sends through socks5 proxy" {
    var proxy: FakeSocks5UdpDns = .{};
    try proxy.init();
    defer proxy.deinit();

    const proxy_arg = try std.testing.allocator.print("socks5://127.0.0.1:{d}", .{proxy.port});
    defer std.testing.allocator.free(proxy_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@first.example.test", "example.com", "--proxy", proxy_arg });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer std.testing.allocator.free(result.response);
    defer if (result.resolved_ip) |ip| std.testing.allocator.free(ip);
    try std.testing.expectEqual(qiz.options.Protocol.udp, result.protocol);
    try std.testing.expectEqual(@as(u32, 1), proxy.queries.load(.seq_cst));
}

test "socks5 udp uses one deadline across setup stages" {
    var proxy: FakeSocks5UdpDns = .{ .handshake_delay_ms = 150, .associate_delay_ms = 150 };
    try proxy.init();
    defer proxy.deinit();

    const proxy_arg = try std.testing.allocator.print("socks5://127.0.0.1:{d}", .{proxy.port});
    defer std.testing.allocator.free(proxy_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@example.test", "example.com", "--proxy", proxy_arg, "--timeout=220ms", "--retries=0" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    try std.testing.expectError(error.Timeout, qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet));
}

test "socks5 udp enforces the DNS response limit" {
    var proxy: FakeSocks5UdpDns = .{ .response_padding_len = 600 };
    try proxy.init();
    defer proxy.deinit();

    const proxy_arg = try std.testing.allocator.print("socks5://127.0.0.1:{d}", .{proxy.port});
    defer std.testing.allocator.free(proxy_arg);
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@example.test", "example.com", "--proxy", proxy_arg, "--bufsize=512", "--retries=0" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    try std.testing.expectError(error.PayloadTooLarge, qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet));
}

test "udp query uses local datagram server" {
    var server: FakeUdpDns = .{};
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ server_arg, "example.com" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer std.testing.allocator.free(result.response);
    defer if (result.resolved_ip) |ip| std.testing.allocator.free(ip);
    try std.testing.expectEqual(qiz.options.Protocol.udp, result.protocol);
    try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
}

test "udp query receives response larger than default stack buffer" {
    var server: FakeUdpDns = .{ .response_padding_len = 5000 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var opts = try qiz.cli.parse(std.testing.allocator, &.{ server_arg, "example.com", "--bufsize=6000" });
    defer opts.deinit(std.testing.allocator);
    try qiz.validate.options(&opts);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const result = try qiz.execute.query(std.testing.io, std.testing.allocator, &opts, packet);
    defer std.testing.allocator.free(result.response);
    defer if (result.resolved_ip) |ip| std.testing.allocator.free(ip);
    try std.testing.expect(result.response.len > 4096);
    try std.testing.expectEqual(qiz.options.Protocol.udp, result.protocol);
    try std.testing.expectEqual(@as(u32, 1), server.queries.load(.seq_cst));
}

test "bind source accepts hash, ipv4 colon, and bracketed ipv6 colon syntax" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind", "127.0.0.1#0", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("127.0.0.1", opts.bind_addr.?);
        try std.testing.expectEqual(@as(u16, 0), opts.bind_port);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind=127.0.0.1:5353", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("127.0.0.1", opts.bind_addr.?);
        try std.testing.expectEqual(@as(u16, 5353), opts.bind_port);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind=[::1]:5353", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("::1", opts.bind_addr.?);
        try std.testing.expectEqual(@as(u16, 5353), opts.bind_port);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind=::1", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("::1", opts.bind_addr.?);
        try std.testing.expectEqual(@as(u16, 0), opts.bind_port);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--bind=::1#5353", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("::1", opts.bind_addr.?);
        try std.testing.expectEqual(@as(u16, 5353), opts.bind_port);
    }
    for ([_][]const u8{ "", "127.0.0.1:", "[127.0.0.1]:53", "[::1]:", "127.0.0.1#abc", "not-an-ip:53" }) |bad| {
        try std.testing.expectError(error.InvalidBindAddress, qiz.cli.parse(std.testing.allocator, &.{ "--bind", bad, "example.com" }));
    }
}

test "timeout requires duration units and rejects zero" {
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--timeout=0" }));
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--timeout=500" }));
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "-T", "5" }));
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--timeout=0ms" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.InvalidTimeout, qiz.validate.options(&opts));
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "-T", "3s" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u32, 3000), opts.timeout_ms);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--timeout=250ms" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u32, 250), opts.timeout_ms);
    }
    try std.testing.expectError(error.InvalidDuration, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--timeout=abc" }));
}

test "query deduplicates repeated types and reverse PTR types" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "-t", "A,AAAA,A", "-t", "AAAA" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(@as(usize, 2), opts.query_types.items.len);
        try std.testing.expectEqual(@as(u16, 1), opts.query_types.items[0]);
        try std.testing.expectEqual(@as(u16, 28), opts.query_types.items[1]);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-r", "1.1.1.1", "-t", "PTR", "-t", "PTR" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(@as(usize, 1), opts.query_types.items.len);
        try std.testing.expectEqual(@as(u16, 12), opts.query_types.items[0]);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "-r", "1.1.1.1", "-t", "PTR", "-t", "PTR" });
        defer opts.deinit(std.testing.allocator);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(@as(usize, 1), opts.bench_types.items.len);
        try std.testing.expectEqual(@as(u16, 12), opts.bench_types.items[0]);
    }
}

test "qiz with no arguments prints query help and exits 0" {
    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, std.testing.allocator, &.{}, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expect(std.mem.find(u8, stdout.written(), "Usage:\n  qiz [@server] <name>") != null);
    try std.testing.expectEqual(@as(usize, 0), stderr.written().len);
}

test "bufsize must be positive" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--bufsize=0" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.InvalidBufsize, qiz.validate.options(&opts));
}

test "short options support POSIX clustering, attached values, and redesigned aliases" {
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "-4vj", "-tAAAA", "-p=8530", "-T3s", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(qiz.options.AddressFamily.ipv4, opts.address_family);
        try std.testing.expect(opts.verbose);
        try std.testing.expectEqual(qiz.options.OutputMode.json, opts.output);
        try std.testing.expectEqual(@as(u16, 28), opts.qtype);
        try std.testing.expectEqual(@as(u16, 8530), opts.servers.items[0].port);
        try std.testing.expectEqual(@as(u32, 3000), opts.timeout_ms);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-6st", "TXT", "example.com" });
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqual(qiz.options.AddressFamily.ipv6, opts.address_family);
        try std.testing.expectEqual(qiz.options.OutputMode.short, opts.output);
        try std.testing.expectEqual(@as(u16, 16), opts.qtype);
        try qiz.validate.options(&opts);
    }
    {
        var opts = try qiz.cli.parse(std.testing.allocator, &.{"-r1.1.1.1"});
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("1.1.1.1.in-addr.arpa.", opts.name.?);
        try std.testing.expectEqual(@as(u16, 12), opts.qtype);
    }
    {
        var verify_it = try qiz.cli.parse(std.testing.allocator, &.{ "verify", "-iv", "-R10.0.0.53:5353", "example.com" });
        defer verify_it.deinit(std.testing.allocator);
        try std.testing.expect(verify_it.verify_iterative);
        try std.testing.expect(verify_it.verbose);
        try std.testing.expectEqual(@as(usize, 1), verify_it.trace_roots.items.len);
        try std.testing.expectEqualStrings("10.0.0.53", verify_it.trace_roots.items[0].host);
        try std.testing.expectEqual(@as(u16, 5353), verify_it.trace_roots.items[0].port);
        try qiz.validate.options(&verify_it);
    }
    {
        var trace_r = try qiz.cli.parse(std.testing.allocator, &.{ "trace", "-R", "10.0.0.53", "example.com" });
        defer trace_r.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(usize, 1), trace_r.trace_roots.items.len);
        try std.testing.expectEqualStrings("10.0.0.53", trace_r.trace_roots.items[0].host);
        try qiz.validate.options(&trace_r);
    }
    {
        var bench_c = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "-c250", "-C16", "-j" });
        defer bench_c.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u32, 250), bench_c.bench_count);
        try std.testing.expect(bench_c.bench_count_set);
        try std.testing.expectEqual(@as(u32, 16), bench_c.bench_concurrency);
        try std.testing.expectEqual(qiz.options.OutputMode.json, bench_c.output);
        try qiz.validate.options(&bench_c);

        var bench_d = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "-d=5s", "-C=8" });
        defer bench_d.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u64, 5000), bench_d.bench_duration_ms.?);
        try std.testing.expectEqual(@as(u32, 8), bench_d.bench_concurrency);
        try qiz.validate.options(&bench_d);

        var conflict = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "-c", "10", "-d", "5s" });
        defer conflict.deinit(std.testing.allocator);
        try std.testing.expectError(error.BenchCountDurationConflict, qiz.validate.options(&conflict));
    }
    // Removed legacy short options are rejected.
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "-x", "1.1.1.1" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "-b", "127.0.0.1", "example.com" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "@tls://1.1.1.1", "-k", "example.com" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "-n", "10" }));
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "-4z", "example.com" }));
    try std.testing.expectError(error.MissingOptionValue, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "-4t" }));
    try std.testing.expectError(error.UnknownType, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "-t=" }));
}

fn appendAnswer(packet: *std.ArrayList(u8), rtype: u16, rdata: []const u8) !void {
    try packet.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c });
    try appendInt(packet, u16, rtype);
    try appendInt(packet, u16, 1);
    try appendInt(packet, u32, 60);
    try appendInt(packet, u16, @intCast(rdata.len));
    try packet.appendSlice(std.testing.allocator, rdata);
}

fn referralPacket() ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8000);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);

    try packet.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c });
    try appendInt(&packet, u16, 2);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u32, 60);
    var ns_name: std.ArrayList(u8) = .empty;
    defer ns_name.deinit(std.testing.allocator);
    try dns.name.appendWire(&ns_name, std.testing.allocator, "ns.example.com");
    try appendInt(&packet, u16, @intCast(ns_name.items.len));
    try packet.appendSlice(std.testing.allocator, ns_name.items);

    try dns.name.appendWire(&packet, std.testing.allocator, "ns.example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u32, 60);
    try appendInt(&packet, u16, 4);
    try packet.appendSlice(std.testing.allocator, &.{ 192, 0, 2, 53 });
    return try packet.toOwnedSlice(std.testing.allocator);
}

const FakeSocks5TcpDns = struct {
    listener: std.Io.net.Server = undefined,
    port: u16 = 0,
    task: ?net.Task = null,

    fn init(self: *FakeSocks5TcpDns) !void {
        self.listener = try net.listen(0);
        errdefer self.listener.deinit(io);
        self.port = self.listener.socket.address.getPort();
        self.task = try std.Io.concurrent(io, run, .{self});
    }

    fn deinit(self: *FakeSocks5TcpDns) void {
        net.stop(&self.task);
        self.listener.deinit(io);
    }

    fn run(self: *FakeSocks5TcpDns) anyerror!void {
        const conn = try self.listener.accept(io);
        defer conn.close(io);
        try handle(conn);
    }

    fn handle(conn: std.Io.net.Stream) !void {
        var method_header: [2]u8 = undefined;
        try recvExact(conn, &method_header);
        if (method_header[0] != 0x05 or method_header[1] == 0 or method_header[1] > 2) return error.InvalidSocks5Request;
        var methods: [2]u8 = undefined;
        try recvExact(conn, methods[0..method_header[1]]);
        if (method_header[1] != 1 or methods[0] != 0x00) return error.InvalidSocks5Request;
        try sendAll(conn, &.{ 0x05, 0x00 });

        var h: [4]u8 = undefined;
        try recvExact(conn, &h);
        if (h[0] != 0x05 or h[1] != 0x01) return error.InvalidSocks5Request;
        switch (h[3]) {
            0x01 => {
                var discard: [6]u8 = undefined;
                try recvExact(conn, &discard);
            },
            0x03 => {
                var len: [1]u8 = undefined;
                try recvExact(conn, &len);
                var discard: [255 + 2]u8 = undefined;
                try recvExact(conn, discard[0 .. @as(usize, len[0]) + 2]);
            },
            0x04 => {
                var discard: [18]u8 = undefined;
                try recvExact(conn, &discard);
            },
            else => return error.InvalidSocks5Request,
        }
        try sendAll(conn, &.{ 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });

        var len_buf: [2]u8 = undefined;
        try recvExact(conn, &len_buf);
        const query_len = std.mem.readInt(u16, &len_buf, .big);
        var query_buf: [512]u8 = undefined;
        if (query_len > query_buf.len) return error.PacketTooLarge;
        const query = query_buf[0..query_len];
        try recvExact(conn, query);

        const response = try dnsTcpNoAnswerResponse(std.heap.page_allocator, query);
        defer std.heap.page_allocator.free(response);
        std.mem.writeInt(u16, &len_buf, @intCast(response.len), .big);
        try sendAll(conn, &len_buf);
        try sendAll(conn, response);
    }
};

const FakeSocks5UdpDns = struct {
    listener: std.Io.net.Server = undefined,
    socket: std.Io.net.Socket = undefined,
    port: u16 = 0,
    relay_port: u16 = 0,
    handshake_delay_ms: u32 = 0,
    associate_delay_ms: u32 = 0,
    response_padding_len: usize = 0,
    task: ?net.Task = null,
    queries: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    fn init(self: *FakeSocks5UdpDns) !void {
        self.queries.store(0, .seq_cst);
        self.listener = try net.listen(0);
        errdefer self.listener.deinit(io);
        self.socket = try net.bindUdp(0);
        errdefer self.socket.close(io);
        self.port = self.listener.socket.address.getPort();
        self.relay_port = self.socket.address.getPort();
        self.task = try std.Io.concurrent(io, run, .{self});
    }

    fn deinit(self: *FakeSocks5UdpDns) void {
        net.stop(&self.task);
        self.listener.deinit(io);
        self.socket.close(io);
    }

    fn run(self: *FakeSocks5UdpDns) anyerror!void {
        while (true) {
            const conn = try self.listener.accept(io);
            defer conn.close(io);
            self.handle(conn) catch |err| {
                if (net.isPeerGone(err) or err == error.Timeout) continue;
                return err;
            };
        }
    }

    fn handle(self: *FakeSocks5UdpDns, conn: std.Io.net.Stream) !void {
        var method_header: [2]u8 = undefined;
        try recvExact(conn, &method_header);
        if (method_header[0] != 0x05 or method_header[1] == 0 or method_header[1] > 2) return error.InvalidSocks5Request;
        var methods: [2]u8 = undefined;
        try recvExact(conn, methods[0..method_header[1]]);
        try net.sleep(self.handshake_delay_ms);
        try sendAll(conn, &.{ 0x05, 0x00 });

        var h: [10]u8 = undefined;
        try recvExact(conn, &h);
        if (h[0] != 0x05 or h[1] != 0x03) return error.InvalidSocks5Request;
        var reply = [_]u8{ 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 };
        std.mem.writeInt(u16, reply[8..10], self.relay_port, .big);
        try net.sleep(self.associate_delay_ms);
        try sendAll(conn, &reply);

        const buf = try std.heap.page_allocator.alloc(u8, 65536);
        defer std.heap.page_allocator.free(buf);
        const message = while (true) {
            const msg = self.socket.receive(io, buf) catch |err| {
                if (net.isPeerGone(err)) continue;
                return err;
            };
            break msg;
        };
        const packet = message.data;
        if (packet.len < 10 or packet[0] != 0 or packet[1] != 0 or packet[2] != 0 or packet[3] != 0x03) return error.InvalidSocks5Request;
        const host_len = packet[4];
        const body_offset = 5 + @as(usize, host_len) + 2;
        if (body_offset >= packet.len) return error.InvalidSocks5Request;
        const response = if (self.response_padding_len == 0)
            try dnsTcpNoAnswerResponse(std.heap.page_allocator, packet[body_offset..])
        else
            try dnsUdpNoAnswerPaddingResponse(std.heap.page_allocator, packet[body_offset..], self.response_padding_len);
        defer std.heap.page_allocator.free(response);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(std.heap.page_allocator);
        try out.appendSlice(std.heap.page_allocator, packet[0..body_offset]);
        try out.appendSlice(std.heap.page_allocator, response);
        _ = self.queries.fetchAdd(1, .seq_cst);
        try self.socket.send(io, &message.from, out.items);
    }
};
