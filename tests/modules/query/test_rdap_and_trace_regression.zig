// Regression tests for RDAP redirect resolution, target validation, and trace zone scoping.
const std = @import("std");
const qiz = @import("qiz");

test "RDAP redirect resolution rejects non-HTTPS schemes and resolves relative queries" {
    const current = "https://rdap.example/bootstrap/ip/8.8.8.8?foo=1";

    const abs = try qiz.rdap.resolveLocation(std.testing.allocator, current, "HTTPS://rdap.other/ip/8.8.8.8");
    defer std.testing.allocator.free(abs);
    try std.testing.expectEqualStrings("HTTPS://rdap.other/ip/8.8.8.8", abs);

    const query_rel = try qiz.rdap.resolveLocation(std.testing.allocator, current, "?bar=2");
    defer std.testing.allocator.free(query_rel);
    try std.testing.expectEqualStrings("https://rdap.example/bootstrap/ip/8.8.8.8?bar=2", query_rel);

    const file_rel = try qiz.rdap.resolveLocation(std.testing.allocator, current, "1.1.1.1");
    defer std.testing.allocator.free(file_rel);
    try std.testing.expectEqualStrings("https://rdap.example/bootstrap/ip/1.1.1.1", file_rel);

    const abs_frag = try qiz.rdap.resolveLocation(std.testing.allocator, current, "https://rdap.other/ip/8.8.8.8#section");
    defer std.testing.allocator.free(abs_frag);
    try std.testing.expectEqualStrings("https://rdap.other/ip/8.8.8.8", abs_frag);

    const rel_frag = try qiz.rdap.resolveLocation(std.testing.allocator, current, "/ip/1.1.1.1#top");
    defer std.testing.allocator.free(rel_frag);
    try std.testing.expectEqualStrings("https://rdap.example/ip/1.1.1.1", rel_frag);

    try std.testing.expectError(error.UnsupportedRdapUrl, qiz.rdap.resolveLocation(std.testing.allocator, current, "http://insecure.example/ip/8.8.8.8"));
    try std.testing.expectError(error.UnsupportedRdapUrl, qiz.rdap.resolveLocation(std.testing.allocator, current, "ftp://other.example/file"));
    try std.testing.expectError(error.UnsupportedRdapUrl, qiz.rdap.resolveLocation(std.testing.allocator, current, "https://::1/ip/8.8.8.8"));
    try std.testing.expectError(error.UnsupportedRdapUrl, qiz.rdap.resolveLocation(std.testing.allocator, current, "/ip/8.8.8.8\r\nX-Inject: 1"));
    try std.testing.expectError(error.UnsupportedRdapUrl, qiz.rdap.resolveLocation(std.testing.allocator, current, "#only-fragment"));
}

test "RDAP classify rejects control characters in domain targets" {
    try std.testing.expectError(error.InvalidRdapTarget, qiz.rdap.classify(std.testing.allocator, "bad\x01.example"));
}

test "trace isSubdomainOf handles root zone, exact match, subdomains, and unrelated zones" {
    try std.testing.expect(qiz.trace.isSubdomainOf("com.", "."));
    try std.testing.expect(qiz.trace.isSubdomainOf("example.com", "."));
    try std.testing.expect(qiz.trace.isSubdomainOf("ns1.example.com.", "example.com."));
    try std.testing.expect(qiz.trace.isSubdomainOf("EXAMPLE.COM", "example.com."));
    try std.testing.expect(!qiz.trace.isSubdomainOf("badexample.com", "example.com"));
    try std.testing.expect(!qiz.trace.isSubdomainOf("example.net", "example.com"));
}
