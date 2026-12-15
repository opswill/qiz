// DNS request builder tests for EDNS option encoding.
const std = @import("std");
const qiz = @import("qiz");

test "request builder releases every allocation on EDNS allocation failure" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{
        "example.com", "--ecs=203.0.113.0/24", "--cookie=0102030405060708",
        "--nsid",      "--padding=128",        "--edns-option=65001:0102",
    });
    defer opts.deinit(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, buildWithAllocator, .{&opts});
}

fn buildWithAllocator(allocator: std.mem.Allocator, opts: *const qiz.options.Options) !void {
    const packet = try qiz.query.build(allocator, opts);
    defer allocator.free(packet);
}

test "edns options are included in query wire" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--dnssec", "--ecs=203.0.113.0/24", "--cookie=0102030405060708", "--nsid", "--padding=128", "--bufsize=1400", "--edns-option=65001:0102" });
    defer opts.deinit(std.testing.allocator);

    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);

    const dns = qiz.dns;
    const header = try dns.parseHeader(packet);
    try std.testing.expectEqual(@as(u16, 1), header.arcount);
    const edns = try dns.edns.parseEdnsFromPacket(packet, std.testing.allocator);
    defer edns.?.deinitView(std.testing.allocator);
    try std.testing.expect(edns.?.dnssec_ok);
    try std.testing.expectEqual(@as(u8, 0), edns.?.version);
    try std.testing.expectEqual(@as(u16, 1400), edns.?.udp_size);
    try std.testing.expect(dns.edns.hasEdnsOption(&edns.?, .CLIENT_SUBNET));
    try std.testing.expect(dns.edns.hasEdnsOption(&edns.?, .COOKIE));
    try std.testing.expect(dns.edns.hasEdnsOption(&edns.?, .NSID));
    try std.testing.expect(dns.edns.hasEdnsOption(&edns.?, .PADDING));
    try std.testing.expect(dns.edns.hasEdnsOption(&edns.?, dns.edns.OptionCode.fromU16(65001)));
}

test "ecs canonicalizes partial bytes and rejects malformed wire" {
    const dns = qiz.dns;
    const cases = [_]struct { cidr: []const u8, address: []const u8 }{
        .{ .cidr = "162.231.1.0/23", .address = &.{ 162, 231, 0 } },
        .{ .cidr = "2001:db8:0:ff::/57", .address = &.{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x80 } },
        .{ .cidr = "203.0.113.1/0", .address = &.{} },
    };
    for (cases) |case| {
        const ecs = try dns.edns.EcsOption.fromCidr(case.cidr, std.testing.allocator);
        defer std.testing.allocator.free(ecs.address);
        try std.testing.expectEqualSlices(u8, case.address, ecs.address);
    }

    try std.testing.expectError(error.InvalidEcs, dns.edns.EcsOption.parse(&.{ 0, 1, 23, 0, 162, 231, 1 }));
    try std.testing.expectError(error.InvalidEcs, dns.edns.EcsOption.parse(&.{ 0, 1, 24, 0, 162, 231 }));
    try std.testing.expectError(error.InvalidEcs, dns.edns.EcsOption.parse(&.{ 0, 3, 0, 0 }));
}

test "edns extended rcode is read without full option parsing" {
    var builder = qiz.dns.DnsPacketBuilder.init(std.testing.allocator);
    defer builder.deinit();
    var opt: qiz.dns.edns.EdnsOpt = .{
        .udp_size = 1232,
        .extended_rcode = 2,
        .version = 0,
        .dnssec_ok = false,
        .z = 0,
        .options = &.{},
    };
    try builder.addEdnsOpt(&opt);
    const packet = try builder.build();
    defer std.testing.allocator.free(packet);

    try std.testing.expectEqual(@as(?u8, 2), try qiz.dns.edns.extendedRcodeFromPacket(packet));
}

test "cookie optional value does not consume query name" {
    var auto = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie", "example.com" });
    defer auto.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", auto.name.?);
    try std.testing.expectEqualStrings("", auto.cookie.?);

    var explicit = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie=0102030405060708", "example.com" });
    defer explicit.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", explicit.name.?);
    try std.testing.expectEqualStrings("0102030405060708", explicit.cookie.?);

    var bad_hex = try qiz.cli.parse(std.testing.allocator, &.{ "--cookie=zzzzzzzzzzzzzzzz", "example.com" });
    defer bad_hex.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", bad_hex.name.?);
    try std.testing.expectError(error.InvalidCookie, qiz.query.build(std.testing.allocator, &bad_hex));
}

test "raw edns option rejects invalid hex at cli boundary" {
    try std.testing.expectError(error.InvalidEdnsOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--edns-option=65001:0" }));
    try std.testing.expectError(error.InvalidEdnsOption, qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--edns-option=65001:zz" }));
}

test "edns option length cannot overflow wire fields" {
    const data: [65532]u8 = @splat(0);
    var options = [_]qiz.dns.edns.EdnsOption{.{ .code = .PADDING, .data = &data }};
    var opt: qiz.dns.edns.EdnsOpt = .{ .udp_size = 1232, .extended_rcode = 0, .version = 0, .dnssec_ok = false, .z = 0, .options = &options };
    var builder = qiz.dns.DnsPacketBuilder.init(std.testing.allocator);
    defer builder.deinit();

    try std.testing.expectError(error.MessageTooLarge, builder.addEdnsOpt(&opt));
}

test "edns options cannot extend past OPT rdata" {
    const packet = [_]u8{
        0, 0, 0,  0,    0,   0, 0, 0, 0, 0, 0, 2,
        0, 0, 41, 4,    208, 0, 0, 0, 0, 0, 5, 0,
        8, 0, 2,  0xaa, 0,   0, 1, 0, 1, 0, 0, 0,
        0, 0, 4,  1,    2,   3, 4,
    };

    try std.testing.expectError(error.PacketTooShort, qiz.dns.edns.parseEdnsFromPacket(&packet, std.testing.allocator));
}

test "query builder enforces no-idn for file-fed names" {
    var opts: qiz.options.Options = .{ .name = "caf\xc3\xa9.example", .idn_enabled = false };
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.UnsupportedFeature, qiz.query.build(std.testing.allocator, &opts));
}

test "edns cookie and padding are validated while building query" {
    var bad_cookie_len: qiz.options.Options = .{ .name = "example.com", .cookie = "010203040506070809" };
    defer bad_cookie_len.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidCookie, qiz.query.build(std.testing.allocator, &bad_cookie_len));

    var bad_cookie_hex: qiz.options.Options = .{ .name = "example.com", .cookie = "zzzzzzzzzzzzzzzz" };
    defer bad_cookie_hex.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidCookie, qiz.query.build(std.testing.allocator, &bad_cookie_hex));

    var too_large: qiz.options.Options = .{ .name = "example.com", .padding = 40, .udp_size = 64 };
    defer too_large.deinit(std.testing.allocator);
    try std.testing.expectError(error.PaddingTooLarge, qiz.query.build(std.testing.allocator, &too_large));
}
