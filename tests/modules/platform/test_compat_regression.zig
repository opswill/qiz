// Regression tests for platform resolver config parsing and address formatting.
const std = @import("std");
const qiz = @import("qiz");

test "resolv.conf parser handles comments, deduplication, and address family filtering" {
    const sample =
        \\# leading comment
        \\; semicolon comment
        \\nameserver 1.1.1.1 # inline comment
        \\nameserver 1.1.1.1
        \\nameserver 2606:4700:4700::1111 ; ipv6 inline
        \\nameserver not-an-ip
        \\search example.com
        \\
    ;

    var all: std.ArrayList([]u8) = .empty;
    defer qiz.platform.resolver.deinitServers(std.testing.allocator, &all);
    try qiz.platform.resolver.parseResolvConf(std.testing.allocator, sample, .any, &all);
    try std.testing.expectEqual(@as(usize, 2), all.items.len);
    try std.testing.expectEqualStrings("1.1.1.1", all.items[0]);
    try std.testing.expectEqualStrings("2606:4700:4700::1111", all.items[1]);

    var v4: std.ArrayList([]u8) = .empty;
    defer qiz.platform.resolver.deinitServers(std.testing.allocator, &v4);
    try qiz.platform.resolver.parseResolvConf(std.testing.allocator, sample, .ipv4, &v4);
    try std.testing.expectEqual(@as(usize, 1), v4.items.len);
    try std.testing.expectEqualStrings("1.1.1.1", v4.items[0]);

    var v6: std.ArrayList([]u8) = .empty;
    defer qiz.platform.resolver.deinitServers(std.testing.allocator, &v6);
    try qiz.platform.resolver.parseResolvConf(std.testing.allocator, sample, .ipv6, &v6);
    try std.testing.expectEqual(@as(usize, 1), v6.items.len);
    try std.testing.expectEqualStrings("2606:4700:4700::1111", v6.items[0]);
}
