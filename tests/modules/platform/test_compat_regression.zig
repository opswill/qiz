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

test "resolv.conf search parser handles search/domain precedence, dedup, and ndots clamping" {
    const sample =
        \\# resolv.conf search directives
        \\domain legacy.local.
        \\search svc.cluster.local. cluster.local SVC.CLUSTER.LOCAL . # inline comment
        \\options timeout:2 ndots:5 attempts:3
        \\
    ;

    var cfg: qiz.platform.resolver.SystemSearchConfig = .{};
    defer cfg.deinit(std.testing.allocator);
    try qiz.platform.resolver.parseResolvConfSearch(std.testing.allocator, sample, &cfg);
    try std.testing.expectEqual(@as(u8, 5), cfg.ndots);
    try std.testing.expectEqual(@as(usize, 2), cfg.domains.items.len);
    try std.testing.expectEqualStrings("svc.cluster.local", cfg.domains.items[0]);
    try std.testing.expectEqualStrings("cluster.local", cfg.domains.items[1]);

    // Later domain directive replaces earlier search list; ndots > 15 clamps to 15.
    const override_sample =
        \\search first.example second.example
        \\domain only.example.
        \\options ndots:99
        \\
    ;
    var cfg2: qiz.platform.resolver.SystemSearchConfig = .{};
    defer cfg2.deinit(std.testing.allocator);
    try qiz.platform.resolver.parseResolvConfSearch(std.testing.allocator, override_sample, &cfg2);
    try std.testing.expectEqual(@as(u8, 15), cfg2.ndots);
    try std.testing.expectEqual(@as(usize, 1), cfg2.domains.items.len);
    try std.testing.expectEqualStrings("only.example", cfg2.domains.items[0]);

    // Malformed search domains (empty labels or labels > 63 bytes) are ignored.
    const dirty_sample = "search good.example bad..domain aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\n";
    var cfg3: qiz.platform.resolver.SystemSearchConfig = .{};
    defer cfg3.deinit(std.testing.allocator);
    try qiz.platform.resolver.parseResolvConfSearch(std.testing.allocator, dirty_sample, &cfg3);
    try std.testing.expectEqual(@as(usize, 1), cfg3.domains.items.len);
    try std.testing.expectEqualStrings("good.example", cfg3.domains.items[0]);
}

test "Windows SearchList parser splits commas and whitespace, deduplicates, and ignores malformed entries" {
    var cfg: qiz.platform.resolver.SystemSearchConfig = .{};
    defer cfg.deinit(std.testing.allocator);
    try qiz.platform.resolver.parseWindowsSearchList(
        std.testing.allocator,
        "prod.corp.local., corp.local, PROD.CORP.LOCAL, bad..entry, .",
        &cfg,
    );
    try std.testing.expectEqual(@as(usize, 2), cfg.domains.items.len);
    try std.testing.expectEqualStrings("prod.corp.local", cfg.domains.items[0]);
    try std.testing.expectEqualStrings("corp.local", cfg.domains.items[1]);
}
