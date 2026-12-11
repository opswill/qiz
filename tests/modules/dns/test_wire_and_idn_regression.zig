// Regression tests for DNS wire codec, response validation, IP literal parsing, and IDN handling.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const dns = qiz.dns;

test "wire name encoder rejects consecutive dots and empty labels" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidDnsName, dns.name.appendWire(&out, std.testing.allocator, "a..example.com"));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectError(error.InvalidDnsName, dns.name.appendWire(&out, std.testing.allocator, ".example.com"));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "packet parser rejects compression pointers into the 12-byte DNS header" {
    // 12-byte header + question whose name is a pointer to offset 0 (inside header).
    const bad = [_]u8{
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc0, 0x00, 0x00, 0x01, 0x00, 0x01,
    };
    const query = try fake_dns.questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, &bad));
}

test "response validation accepts QDCOUNT=0 for error RCODEs and rejects for NOERROR" {
    const query = try fake_dns.questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);

    // FORMERR (RCODE=1) with QDCOUNT=0 is valid per RFC 1035.
    const formerr = [_]u8{ 0x12, 0x34, 0x81, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, &formerr);

    // REFUSED (RCODE=5) with QDCOUNT=0 is valid.
    const refused = [_]u8{ 0x12, 0x34, 0x81, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, &refused);

    // NOERROR (RCODE=0) with QDCOUNT=0 must be rejected.
    const noerror_empty = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, &noerror_empty));
}

test "response validation tolerates TC=1 mid-RR truncation" {
    const query = try fake_dns.questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);

    var truncated: std.ArrayList(u8) = .empty;
    defer truncated.deinit(std.testing.allocator);
    try truncated.appendSlice(std.testing.allocator, query);
    // QR=1, TC=1, RD=1, RA=1, ANCOUNT=1, but answer section is truncated mid-record.
    truncated.items[2] = 0x83;
    truncated.items[3] = 0x80;
    truncated.items[7] = 1;
    try truncated.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c, 0x00, 0x01 });

    const validated = try qiz.execute.validateAndParseSkippingCookies(query, truncated.items);
    try std.testing.expectEqual(@as(u1, 1), validated.header.tc);
}

test "single-pass response validation extracts extended rcode, rejects non-root OPT, and matches cookies" {
    const query = try fake_dns.questionPacketWithCookie(0x4321, 0x0100, "Example.COM", &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer std.testing.allocator.free(query);

    // Build response with lowercased QNAME (tests case-insensitive fallback), compressed answer pointer 0xc0 0x0c,
    // extended RCODE (BADCOOKIE = 23 = (1 << 4) | 7), and matching client+server cookie.
    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(std.testing.allocator);
    try fake_dns.appendInt(&resp, u16, 0x4321);
    try fake_dns.appendInt(&resp, u16, 0x8187); // QR=1, RD=1, RA=1, RCODE=7
    try fake_dns.appendInt(&resp, u16, 1); // QDCOUNT
    try fake_dns.appendInt(&resp, u16, 1); // ANCOUNT
    try fake_dns.appendInt(&resp, u16, 0); // NSCOUNT
    try fake_dns.appendInt(&resp, u16, 1); // ARCOUNT
    try dns.name.appendWire(&resp, std.testing.allocator, "example.com");
    try fake_dns.appendInt(&resp, u16, 1);
    try fake_dns.appendInt(&resp, u16, 1);
    // Answer RR using 0xc0 0x0c pointer to QNAME
    try resp.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 1 });
    // Root OPT RR with extended RCODE = 1 (full RCODE 23 = BADCOOKIE) and matching 16-byte cookie
    try resp.append(std.testing.allocator, 0);
    try fake_dns.appendInt(&resp, u16, 41);
    try fake_dns.appendInt(&resp, u16, 1232);
    try fake_dns.appendInt(&resp, u32, 0x01000000);
    try fake_dns.appendInt(&resp, u16, 20);
    try fake_dns.appendEdnsOption(&resp, 10, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 });

    const validated = try qiz.execute.validateAndParseSkippingCookies(query, resp.items);
    try std.testing.expectEqual(@as(u16, 23), validated.fullRcode());
    try std.testing.expect(validated.opt_rdata != null);
    try qiz.execute.validateCookieWithOptRdata(query, validated.opt_rdata);
    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, resp.items);

    // Non-root OPT owner name must be rejected per RFC 6891 §6.1.1.
    var bad_opt: std.ArrayList(u8) = .empty;
    defer bad_opt.deinit(std.testing.allocator);
    try fake_dns.appendInt(&bad_opt, u16, 0x4321);
    try fake_dns.appendInt(&bad_opt, u16, 0x8180);
    try fake_dns.appendInt(&bad_opt, u16, 1);
    try fake_dns.appendInt(&bad_opt, u16, 0);
    try fake_dns.appendInt(&bad_opt, u16, 0);
    try fake_dns.appendInt(&bad_opt, u16, 1);
    try dns.name.appendWire(&bad_opt, std.testing.allocator, "example.com");
    try fake_dns.appendInt(&bad_opt, u16, 1);
    try fake_dns.appendInt(&bad_opt, u16, 1);
    try bad_opt.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c }); // non-root owner!
    try fake_dns.appendInt(&bad_opt, u16, 41);
    try fake_dns.appendInt(&bad_opt, u16, 1232);
    try fake_dns.appendInt(&bad_opt, u32, 0);
    try fake_dns.appendInt(&bad_opt, u16, 0);
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateAndParseSkippingCookies(query, bad_opt.items));
}

test "strict IP literal parser rejects signs underscores leading zeros and zones" {
    for ([_][]const u8{
        "+1.2.3.4",
        "1_0.2.3.4",
        "01.2.3.4",
        "fe80::1%eth0",
        "2001::+1",
        "2001::1_2",
    }) |bad| {
        try std.testing.expectError(error.InvalidAddress, dns.ip_literal.parse(bad));
    }
    const v4 = try dns.ip_literal.parse("192.0.2.1");
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, &v4.ip4);
}

test "IDN handles mixed-case Xn-- prefix, preserves malformed Punycode on display, and rejects invalid UTF-8" {
    const decoded = try qiz.idn.toUnicode(std.testing.allocator, "Xn--bcher-kva.example");
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("b\xc3\xbccher.example", decoded.text);

    // Display decoding must never corrupt or fail on malformed xn-- labels from untrusted packets.
    for ([_][]const u8{
        "xn---.example",
        "xn--abc-.example",
        "xn--a\x01b.example",
    }) |bad| {
        const preserved = try qiz.idn.toUnicode(std.testing.allocator, bad);
        defer preserved.deinit(std.testing.allocator);
        try std.testing.expect(!preserved.owned);
        try std.testing.expectEqualStrings(bad, preserved.text);
    }

    try std.testing.expectError(error.InvalidIdnName, qiz.idn.toAscii(std.testing.allocator, "\xff.example"));
}
