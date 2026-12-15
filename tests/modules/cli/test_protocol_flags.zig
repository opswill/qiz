// CLI protocol and HTTP-version flag behavior tests.
const std = @import("std");
const qiz = @import("qiz");

fn expectProtocol(args: []const []const u8, protocol: qiz.options.Protocol, port: u16) !void {
    var opts = try qiz.cli.parse(std.testing.allocator, args);
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectEqual(protocol, opts.protocol);
    try std.testing.expectEqual(port, opts.servers.items[0].port);
}

test "protocol selectors share normalization" {
    try expectProtocol(&.{ "@1.1.1.1", "example.com", "-P", "udp" }, .udp, 53);
    try expectProtocol(&.{ "@1.1.1.1", "example.com", "--protocol", "tcp" }, .tcp, 53);
    try expectProtocol(&.{ "@1.1.1.1", "example.com", "--protocol=dot" }, .dot, 853);
    try expectProtocol(&.{ "@dns.google", "example.com", "--doh" }, .doh, 443);
    try expectProtocol(&.{ "@1.1.1.1", "example.com", "--doq" }, .doq, 853);
}

test "misspelled protocol option is rejected" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "@8.8.8.8", "example.com", "--protocal", "dot" }));
}

test "http version flags imply doh and validate" {
    var default_ver = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com" });
    defer default_ver.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, default_ver.protocol);
    try std.testing.expectEqual(qiz.options.HttpVersion.http1, default_ver.http_version);
    try qiz.validate.options(&default_ver);

    var http1 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http1", "example.com" });
    defer http1.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, http1.protocol);
    try std.testing.expectEqual(qiz.options.HttpVersion.http1, http1.http_version);
    try qiz.validate.options(&http1);

    var short_http1 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http-version=1", "example.com" });
    defer short_http1.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.HttpVersion.http1, short_http1.http_version);
    try std.testing.expect(short_http1.http_version_set);

    var explicit_http11 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http-version=1.1", "example.com" });
    defer explicit_http11.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.HttpVersion.http1, explicit_http11.http_version);
    try std.testing.expect(explicit_http11.http_version_set);

    var http2 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http2", "example.com" });
    defer http2.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, http2.protocol);
    try std.testing.expectEqual(qiz.options.HttpVersion.http2, http2.http_version);
    try qiz.validate.options(&http2);

    var http3 = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http-version=3", "example.com" });
    defer http3.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, http3.protocol);
    try std.testing.expectEqual(qiz.options.HttpVersion.http3, http3.http_version);
    try qiz.validate.options(&http3);

    var http3_get = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "--http-version=3", "--doh-method=get", "example.com" });
    defer http3_get.deinit(std.testing.allocator);
    try qiz.validate.options(&http3_get);

    var doh_path_implies = try qiz.cli.parse(std.testing.allocator, &.{ "@dns.google", "--doh-path=/custom", "example.com" });
    defer doh_path_implies.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, doh_path_implies.protocol);
    try std.testing.expectEqual(@as(u16, 443), doh_path_implies.servers.items[0].port);
    try qiz.validate.options(&doh_path_implies);

    var doh_method_implies = try qiz.cli.parse(std.testing.allocator, &.{ "@dns.google", "--doh-method=get", "example.com" });
    defer doh_method_implies.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, doh_method_implies.protocol);
    try std.testing.expectEqual(@as(u16, 443), doh_method_implies.servers.items[0].port);
    try qiz.validate.options(&doh_method_implies);

    var doh_header_implies = try qiz.cli.parse(std.testing.allocator, &.{ "@dns.google", "--doh-header", "X-Test: 1", "example.com" });
    defer doh_header_implies.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.doh, doh_header_implies.protocol);
    try std.testing.expectEqual(@as(u16, 443), doh_header_implies.servers.items[0].port);
    try qiz.validate.options(&doh_header_implies);
}

test "http version flags conflict outside doh" {
    var conflict = try qiz.cli.parse(std.testing.allocator, &.{ "--tcp", "--http1", "example.com" });
    defer conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&conflict));

    var missing = try qiz.cli.parse(std.testing.allocator, &.{ "--doh", "example.com" });
    defer missing.deinit(std.testing.allocator);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&missing));

    try std.testing.expectError(error.UnknownHttpVersion, qiz.cli.parse(std.testing.allocator, &.{ "--http-version=4", "example.com" }));
    try std.testing.expectError(error.UnknownHttpVersion, qiz.cli.parse(std.testing.allocator, &.{ "--http-version=1.0", "example.com" }));
}

test "encrypted transports require explicit server" {
    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "--doh", "example.com" });
    defer doh.deinit(std.testing.allocator);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&doh));

    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "--dot", "example.com" });
    defer dot.deinit(std.testing.allocator);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&dot));

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "--doq", "example.com" });
    defer doq.deinit(std.testing.allocator);
    try std.testing.expectError(error.MissingServer, qiz.validate.options(&doq));

    var doq_server = try qiz.cli.parse(std.testing.allocator, &.{ "@quic://dns.example", "example.com" });
    defer doq_server.deinit(std.testing.allocator);
    try qiz.validate.options(&doq_server);
}
