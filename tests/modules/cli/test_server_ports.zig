// CLI server and port parsing tests.
const std = @import("std");
const qiz = @import("qiz");

test "explicit protocol rewrites only implicit server ports" {
    var dot = try qiz.cli.parse(std.testing.allocator, &.{ "@8.8.8.8", "qq.com", "aaaa", "-P", "dot" });
    defer dot.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.dot, dot.protocol);
    try std.testing.expectEqual(@as(u16, 853), dot.servers.items[0].port);

    var long_dot = try qiz.cli.parse(std.testing.allocator, &.{ "@8.8.8.8", "qq.com", "aaaa", "--dot" });
    defer long_dot.deinit(std.testing.allocator);
    try std.testing.expectEqual(qiz.options.Protocol.dot, long_dot.protocol);
    try std.testing.expectEqual(@as(u16, 853), long_dot.servers.items[0].port);

    var doq = try qiz.cli.parse(std.testing.allocator, &.{ "-P", "doq", "@8.8.8.8", "qq.com" });
    defer doq.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 853), doq.servers.items[0].port);

    var doh = try qiz.cli.parse(std.testing.allocator, &.{ "--doh", "@dns.google", "qq.com" });
    defer doh.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 443), doh.servers.items[0].port);

    var explicit = try qiz.cli.parse(std.testing.allocator, &.{ "@8.8.8.8:53", "qq.com", "aaaa", "-P", "dot" });
    defer explicit.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 53), explicit.servers.items[0].port);
}
