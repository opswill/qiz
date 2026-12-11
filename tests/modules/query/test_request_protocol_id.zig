// DNS request transaction-id behavior tests by protocol.
const std = @import("std");
const qiz = @import("qiz");

test "doh and doq query ids are zero" {
    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "@https://dns.google/dns-query", "example.com" });
    defer doh.deinit(std.testing.allocator);
    const doh_packet = try qiz.query.build(std.testing.allocator, &doh);
    defer std.testing.allocator.free(doh_packet);
    try std.testing.expectEqual(@as(u16, 0), (try qiz.dns.parseHeader(doh_packet)).id);

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "@quic://dns.example", "example.com" });
    defer doq.deinit(std.testing.allocator);
    const doq_packet = try qiz.query.build(std.testing.allocator, &doq);
    defer std.testing.allocator.free(doq_packet);
    try std.testing.expectEqual(@as(u16, 0), (try qiz.dns.parseHeader(doq_packet)).id);
}
