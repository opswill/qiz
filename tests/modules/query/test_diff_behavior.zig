// CLI validation, comparison semantics, and local end-to-end tests for qiz diff.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeTcpDns = fake_dns.FakeTcpDns;
const FakeUdpDns = fake_dns.FakeUdpDns;

test "diff cli validates server count, compare sections, and heterogeneous protocols" {
    const a = std.testing.allocator;

    // Fewer than 2 servers is rejected.
    {
        var one = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "example.com" });
        defer one.deinit(a);
        try std.testing.expectError(error.MissingServer, qiz.validate.options(&one));
    }

    // Mixed protocols via URI schemes are allowed.
    {
        var mixed = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@https://dns.google/dns-query", "example.com", "--http2", "--compare=answer,flags", "--ttl-tolerance=5" });
        defer mixed.deinit(a);
        try qiz.validate.options(&mixed);
        try std.testing.expectEqual(qiz.options.Command.diff, mixed.command);
        try std.testing.expectEqual(qiz.options.Protocol.udp, mixed.servers.items[0].effectiveProtocol(mixed.protocol));
        try std.testing.expectEqual(qiz.options.Protocol.doh, mixed.servers.items[1].effectiveProtocol(mixed.protocol));
        try std.testing.expect(mixed.diff_compare.answer);
        try std.testing.expect(mixed.diff_compare.flags);
        try std.testing.expect(mixed.diff_compare.ttl);
        try std.testing.expectEqual(@as(u32, 5), mixed.diff_ttl_tolerance.?);
    }

    // Explicit -P conflicting with a server scheme is rejected.
    {
        var conflict = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@https://dns.google/dns-query", "--tcp", "example.com" });
        defer conflict.deinit(a);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&conflict));
    }

    // DoH options without any DoH server are rejected.
    {
        var no_doh = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "--http2", "example.com" });
        defer no_doh.deinit(a);
        try std.testing.expectError(error.ProtocolConflict, qiz.validate.options(&no_doh));
    }

    // Forbidden options on diff and diff options on other commands are rejected.
    try std.testing.expectError(error.MultipleTypesUnsupported, qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "-t", "A,AAAA" }));
    try std.testing.expectError(error.UnknownDiffCompare, qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--compare=bogus" }));

    {
        var q = try qiz.cli.parse(a, &.{ "@1.1.1.1", "example.com", "--compare=answer" });
        defer q.deinit(a);
        try std.testing.expectError(error.UnsupportedFeature, qiz.validate.options(&q));
    }
    {
        var short_diff = try qiz.cli.parse(a, &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--short" });
        defer short_diff.deinit(a);
        try std.testing.expectError(error.OutputConflict, qiz.validate.options(&short_diff));
    }
}

test "diff compares UDP and TCP servers concurrently and exits 0 when answers match" {
    const a = std.testing.allocator;
    var udp_srv: FakeUdpDns = .{};
    try udp_srv.init();
    defer udp_srv.deinit();
    var tcp_srv: FakeTcpDns = .{};
    try tcp_srv.init();
    defer tcp_srv.deinit();

    const udp_arg = try a.print("@udp://127.0.0.1:{d}", .{udp_srv.port});
    defer a.free(udp_arg);
    const tcp_arg = try a.print("@tcp://127.0.0.1:{d}", .{tcp_srv.port});
    defer a.free(tcp_arg);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, a, &.{ "diff", udp_arg, tcp_arg, "example.com", "A", "--retries=0", "--timeout=1000", "--json" }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
    defer parsed.deinit();
    const diff_obj = parsed.value.object.get("diff").?.object;
    try std.testing.expect(diff_obj.get("equal").?.bool);
    try std.testing.expect(diff_obj.get("all_succeeded").?.bool);
    const servers = diff_obj.get("servers").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    try std.testing.expectEqualStrings("udp", servers[0].object.get("server").?.object.get("protocol").?.string);
    try std.testing.expectEqualStrings("tcp", servers[1].object.get("server").?.object.get("protocol").?.string);
}

test "diff exits 1 when one server fails or returns a different answer" {
    const a = std.testing.allocator;
    var good: FakeTcpDns = .{};
    try good.init();
    defer good.deinit();
    const closed_port = try fake_dns.closedTcpPort();

    const good_arg = try a.print("@tcp://127.0.0.1:{d}", .{good.port});
    defer a.free(good_arg);
    const bad_arg = try a.print("@tcp://127.0.0.1:{d}", .{closed_port});
    defer a.free(bad_arg);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, a, &.{ "diff", good_arg, bad_arg, "example.com", "A", "--retries=0", "--timeout=500" }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expect(std.mem.find(u8, stdout.written(), "Status:   ERROR") != null);
}

test "diff evaluation ignores record order and TTL by default, and enforces ttl-tolerance" {
    const a = std.testing.allocator;
    const servers = try a.alloc(qiz.diff_types.ServerResult, 2);
    servers[0] = .{ .server_index = 0, .host = try a.dupe(u8, "1.1.1.1"), .port = 53, .protocol = .udp, .rcode = 0 };
    servers[1] = .{ .server_index = 1, .host = try a.dupe(u8, "8.8.8.8"), .port = 53, .protocol = .udp, .rcode = 0 };

    try servers[0].answers.append(a, .{
        .owner = try a.dupe(u8, "example.com"),
        .rtype = 1,
        .class = 1,
        .ttl = 300,
        .rdata_offset = 0,
        .rdata_len = 0,
        .canonical_rdata = try a.dupe(u8, &.{ 93, 184, 216, 34 }),
    });
    try servers[1].answers.append(a, .{
        .owner = try a.dupe(u8, "example.com"),
        .rtype = 1,
        .class = 1,
        .ttl = 290,
        .rdata_offset = 0,
        .rdata_len = 0,
        .canonical_rdata = try a.dupe(u8, &.{ 93, 184, 216, 34 }),
    });

    var diff: qiz.diff_types.DiffResult = .{
        .query_name = try a.dupe(u8, "example.com"),
        .qtype = 1,
        .qclass = 1,
        .compare = .{},
        .servers = servers,
    };
    defer diff.deinit(a);

    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(diff.equal);

    diff.compare.ttl = true;
    diff.ttl_tolerance = 5;
    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(!diff.equal);
    try std.testing.expect(!diff.ttl_equal);

    diff.ttl_tolerance = 15;
    qiz.diff_query.evaluate(&diff);
    try std.testing.expect(diff.equal);
    try std.testing.expect(diff.ttl_equal);
}
