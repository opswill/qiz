// RDAP target classifier tests.
const std = @import("std");
const qiz = @import("qiz");

test "rdap target classifier accepts ip cidr asn and domains" {
    var ip = try qiz.rdap.classify(std.testing.allocator, "8.8.8.8");
    defer ip.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.rdap.Kind.ip, ip.kind);
    try std.testing.expectEqualStrings("8.8.8.8", ip.value);

    var cidr = try qiz.rdap.classify(std.testing.allocator, "2001:db8::/32");
    defer cidr.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.rdap.Kind.ip, cidr.kind);
    try std.testing.expectEqualStrings("2001:db8::/32", cidr.value);

    var asn = try qiz.rdap.classify(std.testing.allocator, "AS15169");
    defer asn.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.rdap.Kind.autnum, asn.kind);
    try std.testing.expectEqualStrings("15169", asn.value);

    var domain = try qiz.rdap.classify(std.testing.allocator, "bücher.example.");
    defer domain.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.rdap.Kind.domain, domain.kind);
    try std.testing.expectEqualStrings("xn--bcher-kva.example", domain.value);
}

test "rdap target classifier rejects invalid cidr, overflowing asn, and empty domain labels" {
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "8.8.8.0/33"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "2001:db8::/129"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "bad/name"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "AS99999999999"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "99999999999"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, ".."));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, ".example.com"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "foo..bar"));
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "example.com.."));
}
