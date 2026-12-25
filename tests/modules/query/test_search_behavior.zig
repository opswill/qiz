// Unit tests for search-list candidate expansion, NXDOMAIN detection, and CLI validation.
const std = @import("std");
const qiz = @import("qiz");

test "search candidate ordering follows ndots threshold and skips FQDN expansion" {
    const domains = [_][]const u8{ "svc.cluster.local", "cluster.local" };

    // 0 dots < ndots=2: try search domains first, then bare name.
    var short_list = try qiz.search_query.buildCandidates(std.testing.allocator, "redis", &domains, 2);
    defer short_list.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), short_list.items.items.len);
    try std.testing.expectEqualStrings("redis.svc.cluster.local", short_list.items.items[0]);
    try std.testing.expectEqualStrings("redis.cluster.local", short_list.items.items[1]);
    try std.testing.expectEqualStrings("redis", short_list.items.items[2]);

    // 2 dots >= ndots=2: try original name first, then search domains.
    var dotted_list = try qiz.search_query.buildCandidates(std.testing.allocator, "api.prod.example", &domains, 2);
    defer dotted_list.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), dotted_list.items.items.len);
    try std.testing.expectEqualStrings("api.prod.example", dotted_list.items.items[0]);
    try std.testing.expectEqualStrings("api.prod.example.svc.cluster.local", dotted_list.items.items[1]);
    try std.testing.expectEqualStrings("api.prod.example.cluster.local", dotted_list.items.items[2]);

    // Trailing dot FQDN is never expanded.
    var fqdn_list = try qiz.search_query.buildCandidates(std.testing.allocator, "redis.", &domains, 5);
    defer fqdn_list.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), fqdn_list.items.items.len);
    try std.testing.expectEqualStrings("redis.", fqdn_list.items.items[0]);

    // ndots=0 tries bare name first even with 0 dots.
    var zero_ndots = try qiz.search_query.buildCandidates(std.testing.allocator, "redis", &domains, 0);
    defer zero_ndots.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("redis", zero_ndots.items.items[0]);
    try std.testing.expectEqualStrings("redis.svc.cluster.local", zero_ndots.items.items[1]);
}

test "isNxdomainResponse distinguishes NXDOMAIN from NOERROR and SERVFAIL" {
    var nx: [12]u8 = .{ 0x12, 0x34, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(qiz.search_query.isNxdomainResponse(&nx));

    var ok: [12]u8 = .{ 0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(!qiz.search_query.isNxdomainResponse(&ok));

    var servfail: [12]u8 = .{ 0x12, 0x34, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(!qiz.search_query.isNxdomainResponse(&servfail));
}

test "CLI accepts --search and --ndots on query and rejects conflicts or other commands" {
    // --ndots implies --search.
    var implied = try qiz.cli.parse(std.testing.allocator, &.{ "redis", "--ndots", "3" });
    defer implied.deinit(std.testing.allocator);
    try std.testing.expect(implied.search);
    try std.testing.expectEqual(@as(?u8, 3), implied.ndots);
    try qiz.validate.options(&implied);

    // --ndots out of range fails.
    try std.testing.expectError(error.InvalidNdots, qiz.cli.parse(std.testing.allocator, &.{ "redis", "--ndots", "16" }));
    try std.testing.expectError(error.InvalidNdots, qiz.cli.parse(std.testing.allocator, &.{ "redis", "--ndots", "abc" }));

    // --search and --ndots can coexist in either order; --no-search was removed.
    var both1 = try qiz.cli.parse(std.testing.allocator, &.{ "redis", "--search", "--ndots", "2" });
    defer both1.deinit(std.testing.allocator);
    try std.testing.expect(both1.search);
    try std.testing.expectEqual(@as(?u8, 2), both1.ndots);
    try qiz.validate.options(&both1);

    var both2 = try qiz.cli.parse(std.testing.allocator, &.{ "redis", "--ndots", "2", "--search" });
    defer both2.deinit(std.testing.allocator);
    try std.testing.expect(both2.search);
    try std.testing.expectEqual(@as(?u8, 2), both2.ndots);
    try qiz.validate.options(&both2);

    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{ "redis", "--no-search" }));

    // Subcommands reject --search and --ndots.
    const subcommand_cases = [_][]const []const u8{
        &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--search" },
        &.{ "check", "example.com", "--search" },
        &.{ "verify", "@1.1.1.1", "example.com", "--ndots", "2" },
        &.{ "trace", "example.com", "--search" },
        &.{ "whois", "example.com", "--search" },
        &.{ "bench", "@1.1.1.1", "example.com", "--ndots", "1" },
    };
    for (subcommand_cases) |argv| {
        var opts = try qiz.cli.parse(std.testing.allocator, argv);
        defer opts.deinit(std.testing.allocator);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&opts));
    }
}
