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
