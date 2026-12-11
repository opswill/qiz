// DNS response validation regression tests.
const std = @import("std");
const qiz = @import("qiz");

test "response transaction id must match query id" {
    try qiz.execute.validateTransactionId(&.{ 0x12, 0x34 }, &.{ 0x12, 0x34, 0x80, 0x00 });
    try std.testing.expectError(error.TransactionIdMismatch, qiz.execute.validateTransactionId(&.{ 0x12, 0x34 }, &.{ 0x56, 0x78, 0x80, 0x00 }));
}

test "response question must match query" {
    const query = try questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);
    const ok = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(ok);
    const wrong_qr = try questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(wrong_qr);
    const wrong_name = try questionPacket(0x1234, 0x8180, "example.net", 1);
    defer std.testing.allocator.free(wrong_name);
    const wrong_type = try questionPacket(0x1234, 0x8180, "example.com", 28);
    defer std.testing.allocator.free(wrong_type);

    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, ok);
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, wrong_qr));
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, wrong_name));
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, wrong_type));
}

test "response header and sections must be complete" {
    const query = try questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);
    const response = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(response);

    response[2] = 0x88;
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response));
    response[2] = 0x81;
    response[5] = 2;
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response));
    response[5] = 1;
    response[7] = 1;
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response));
}

test "question matching preserves label boundaries and ignores ASCII case" {
    const query = try questionPacket(0x1234, 0x0100, "a.b", 1);
    defer std.testing.allocator.free(query);
    const response = try questionPacket(0x1234, 0x8180, "A.B", 1);
    defer std.testing.allocator.free(response);
    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response);

    // One label containing a dot is not the two-label name a.b.
    response[12] = 3;
    response[14] = '.';
    try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response));
}

test "resource record owner compression pointers are validated" {
    const query = try questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);
    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(std.testing.allocator);
    try response.appendSlice(std.testing.allocator, query);
    response.items[2] = 0x81;
    response.items[7] = 1;
    const owner = response.items.len;
    try response.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1 });
    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response.items);
    for ([_]u16{ @intCast(owner), @intCast(owner + 2), 0x3fff }) |ptr| {
        std.mem.writeInt(u16, response.items[owner..][0..2], 0xc000 | ptr, .big);
        try std.testing.expectError(error.InvalidDnsResponse, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response.items));
    }
}

test "decoded names enforce the 255 byte wire limit" {
    var packet: [257]u8 = @splat('a');
    for ([_]usize{ 0, 64, 128, 192 }) |offset| packet[offset] = 63;
    packet[256] = 0;
    var pos: usize = 0;
    try std.testing.expectError(error.InvalidDnsName, qiz.dns.reconstructName(&packet, &pos, std.testing.allocator));
    packet[192] = 61;
    packet[254] = 0;
    pos = 0;
    const valid = try qiz.dns.reconstructName(packet[0..255], &pos, std.testing.allocator);
    defer std.testing.allocator.free(valid);
    try std.testing.expectEqual(@as(usize, 255), pos);
}

test "valid backward compression chains are not limited to sixteen pointers" {
    var packet: [41]u8 = undefined;
    packet[0] = 0;
    for (0..20) |i| {
        const offset = 1 + i * 2;
        const target: u16 = if (i == 0) 0 else @intCast(offset - 2);
        std.mem.writeInt(u16, packet[offset..][0..2], 0xc000 | target, .big);
    }
    var pos: usize = 39;
    const text = try qiz.dns.reconstructName(&packet, &pos, std.testing.allocator);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqualStrings(".", text);
    try std.testing.expectEqual(@as(usize, 41), pos);
}

test "extended rcode parsing does not overflow section counts" {
    var packet: [12]u8 = @splat(0);
    std.mem.writeInt(u16, packet[6..8], 65535, .big);
    std.mem.writeInt(u16, packet[8..10], 1, .big);
    try std.testing.expectError(error.PacketTooShort, qiz.dns.edns.extendedRcodeFromPacket(&packet));
}

test "response payload cannot exceed dns wire limit" {
    const query = try questionPacket(0x1234, 0x0100, "example.com", 1);
    defer std.testing.allocator.free(query);
    const response = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(response);
    @memset(response, 0);
    response[0] = 0x12;
    response[1] = 0x34;

    try std.testing.expectError(error.PayloadTooLarge, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, response));
}

test "response cookie client value must match query" {
    const query = try questionPacketWithCookie(0x1234, 0x0100, "example.com", &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer std.testing.allocator.free(query);
    const ok = try questionPacketWithCookie(0x1234, 0x8180, "example.com", &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
    defer std.testing.allocator.free(ok);
    const mismatch = try questionPacketWithCookie(0x1234, 0x8180, "example.com", &.{ 8, 7, 6, 5, 4, 3, 2, 1 });
    defer std.testing.allocator.free(mismatch);

    try qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, ok);
    try std.testing.expectError(error.CookieMismatch, qiz.execute.validateResponseMatchesQuery(std.testing.allocator, query, mismatch));
}

fn questionPacket(id: u16, flags: u16, name: []const u8, qtype: u16) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, id);
    try appendInt(&packet, u16, flags);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try qiz.dns.name.appendWire(&packet, std.testing.allocator, name);
    try appendInt(&packet, u16, qtype);
    try appendInt(&packet, u16, 1);
    return packet.toOwnedSlice(std.testing.allocator);
}

fn questionPacketWithCookie(id: u16, flags: u16, name: []const u8, cookie: []const u8) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, id);
    try appendInt(&packet, u16, flags);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    try qiz.dns.name.appendWire(&packet, std.testing.allocator, name);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try packet.append(std.testing.allocator, 0);
    try appendInt(&packet, u16, 41);
    try appendInt(&packet, u16, 1232);
    try appendInt(&packet, u32, 0);
    try appendInt(&packet, u16, @as(u16, @intCast(cookie.len + 4)));
    try appendEdnsOption(&packet, 10, cookie);
    return packet.toOwnedSlice(std.testing.allocator);
}

fn appendEdnsOption(packet: *std.ArrayList(u8), code: u16, data: []const u8) !void {
    try appendInt(packet, u16, code);
    try appendInt(packet, u16, @intCast(data.len));
    try packet.appendSlice(std.testing.allocator, data);
}

fn appendInt(packet: *std.ArrayList(u8), comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, buf[0..], value, .big);
    try packet.appendSlice(std.testing.allocator, &buf);
}
