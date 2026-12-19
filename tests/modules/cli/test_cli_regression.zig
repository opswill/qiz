// Regression tests for CLI argument parsing, ownership safety, and option validation.
const std = @import("std");
const qiz = @import("qiz");

test "whois with -r and positional cleans up owned name without invalid free" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "whois", "-r", "1.1.1.1", "example.com" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", opts.name.?);
    try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
}

test "repeated -r replaces previous reverse name without leaking" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "-r", "1.1.1.1", "-r", "8.8.8.8" });
    defer opts.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("8.8.8.8.in-addr.arpa.", opts.name.?);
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

test "validation rejects empty TLS SNI, port zero proxy/rdap, bench -x type conflict, and stray file-mode" {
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
