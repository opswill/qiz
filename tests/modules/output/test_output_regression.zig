// Regression tests for RR text formatting (SVCB, NSEC3, malformed fallback), JSON escaping, and OOM safety.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const appendInt = fake_dns.appendInt;

fn buildSingleAnswerPacket(rtype: u16, rdata: []const u8) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try qiz.dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, rtype);
    try appendInt(&packet, u16, 1);
    try packet.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c });
    try appendInt(&packet, u16, rtype);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u32, 60);
    try appendInt(&packet, u16, @intCast(rdata.len));
    try packet.appendSlice(std.testing.allocator, rdata);
    return packet.toOwnedSlice(std.testing.allocator);
}

test "SVCB mandatory prints SvcParamKey names and dohpath key 7" {
    var svcb: std.ArrayList(u8) = .empty;
    defer svcb.deinit(std.testing.allocator);
    try appendInt(&svcb, u16, 1); // priority
    try svcb.append(std.testing.allocator, 0); // target "."
    // key 0 (mandatory) = [1 (alpn), 3 (port), 7 (dohpath)]
    try appendInt(&svcb, u16, 0);
    try appendInt(&svcb, u16, 6);
    try appendInt(&svcb, u16, 1);
    try appendInt(&svcb, u16, 3);
    try appendInt(&svcb, u16, 7);
    // key 7 (dohpath) = "/dns-query"
    try appendInt(&svcb, u16, 7);
    try appendInt(&svcb, u16, 2);
    try svcb.appendSlice(std.testing.allocator, &.{ 0x2f, 0x61 });

    const packet = try buildSingleAnswerPacket(64, svcb.items);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 64, .output = .short };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("1 . mandatory=alpn,port,dohpath dohpath=\"/a\"\n", out.written());
}

test "SVCB ech prints base64 and additional RR types format text instead of hex" {
    // SVCB with key 5 (ech) = { 0x01, 0x02, 0x03 } -> AQID
    {
        var svcb: std.ArrayList(u8) = .empty;
        defer svcb.deinit(std.testing.allocator);
        try appendInt(&svcb, u16, 1);
        try svcb.append(std.testing.allocator, 0);
        try appendInt(&svcb, u16, 5);
        try appendInt(&svcb, u16, 3);
        try svcb.appendSlice(std.testing.allocator, &.{ 1, 2, 3 });
        const packet = try buildSingleAnswerPacket(65, svcb.items);
        defer std.testing.allocator.free(packet);
        var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 65, .output = .short };
        defer opts.deinit(std.testing.allocator);
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
        try std.testing.expectEqualStrings("1 . ech=AQID\n", out.written());
    }

    // DNAME (39)
    {
        var dname: std.ArrayList(u8) = .empty;
        defer dname.deinit(std.testing.allocator);
        try qiz.dns.name.appendWire(&dname, std.testing.allocator, "target.example");
        const packet = try buildSingleAnswerPacket(39, dname.items);
        defer std.testing.allocator.free(packet);
        var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 39, .output = .short };
        defer opts.deinit(std.testing.allocator);
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
        try std.testing.expectEqualStrings("target.example.\n", out.written());
    }

    // HINFO (13), SPF (99), CDS (59), CDNSKEY (60), SMIMEA (53)
    const cases = [_]struct { rtype: u16, rdata: []const u8, expected: []const u8 }{
        .{ .rtype = 13, .rdata = &.{ 3, 'x', '8', '6', 5, 'L', 'i', 'n', 'u', 'x' }, .expected = "\"x86\" \"Linux\"\n" },
        .{ .rtype = 99, .rdata = &.{ 7, 'v', '=', 's', 'p', 'f', '1', ' ' }, .expected = "\"v=spf1 \"\n" },
        .{ .rtype = 59, .rdata = &.{ 0x00, 0x2a, 13, 2, 0xab, 0xcd }, .expected = "42 13 2 abcd\n" },
        .{ .rtype = 60, .rdata = &.{ 0x01, 0x01, 3, 13, 1, 2, 3 }, .expected = "257 3 13 AQID\n" },
        .{ .rtype = 53, .rdata = &.{ 3, 1, 1, 0xde, 0xad }, .expected = "3 1 1 dead\n" },
    };
    for (cases) |tc| {
        const packet = try buildSingleAnswerPacket(tc.rtype, tc.rdata);
        defer std.testing.allocator.free(packet);
        var opts: qiz.options.Options = .{ .name = "example.com", .qtype = tc.rtype, .output = .short };
        defer opts.deinit(std.testing.allocator);
        var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
        try std.testing.expectEqualStrings(tc.expected, out.written());
    }
}

test "RRSIG formats modern UTC timestamps including leap years" {
    // 2024-02-29 23:59:59 UTC = 1709251199, 2025-01-01 00:00:00 UTC = 1735689600
    var rrsig: std.ArrayList(u8) = .empty;
    defer rrsig.deinit(std.testing.allocator);
    try appendInt(&rrsig, u16, 1);
    try rrsig.appendSlice(std.testing.allocator, &.{ 13, 2 });
    try appendInt(&rrsig, u32, 300);
    try appendInt(&rrsig, u32, 1735689600);
    try appendInt(&rrsig, u32, 1709251199);
    try appendInt(&rrsig, u16, 99);
    try qiz.dns.name.appendWire(&rrsig, std.testing.allocator, "example.com");
    try rrsig.appendSlice(std.testing.allocator, &.{ 1, 2, 3 });
    const packet = try buildSingleAnswerPacket(46, rrsig.items);
    defer std.testing.allocator.free(packet);
    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 46, .output = .short };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("A 13 2 300 20250101000000 20240229235959 99 example.com. AQID\n", out.written());
}

test "NSEC3 formats next hashed owner name in unpadded Base32hex" {
    // alg=1, flags=0, iter=0, salt_len=0, hash_len=5, hash="hello" (0x68 0x65 0x6c 0x6c 0x6f) -> Base32hex "D1IMOR3F"
    const nsec3 = [_]u8{ 1, 0, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o' };
    const packet = try buildSingleAnswerPacket(50, &nsec3);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 50, .output = .short };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("1 0 0 - D1IMOR3F\n", out.written());
}

test "malformed TXT and SVCB fall back cleanly to RFC 3597 hex without partial output" {
    // Truncated second TXT string: "ok" followed by declared length 5 with only 1 byte.
    const bad_txt = [_]u8{ 2, 'o', 'k', 5, 'x' };
    const txt_packet = try buildSingleAnswerPacket(16, &bad_txt);
    defer std.testing.allocator.free(txt_packet);

    var txt_opts: qiz.options.Options = .{ .name = "example.com", .qtype = 16, .output = .short };
    defer txt_opts.deinit(std.testing.allocator);
    var txt_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer txt_out.deinit();
    try qiz.output.printResponse(&txt_out.writer, std.testing.allocator, &txt_opts, .udp, 0, txt_packet, txt_packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("\\# 5 02 6f 6b 05 78\n", txt_out.written());

    // SVCB priority 1, target ".", then a truncated SvcParam header (key 1, len 4, only 1 value byte).
    const bad_svcb = [_]u8{ 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x04, 0xaa };
    const svcb_packet = try buildSingleAnswerPacket(64, &bad_svcb);
    defer std.testing.allocator.free(svcb_packet);

    var svcb_opts: qiz.options.Options = .{ .name = "example.com", .qtype = 64, .output = .short };
    defer svcb_opts.deinit(std.testing.allocator);
    var svcb_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer svcb_out.deinit();
    try qiz.output.printResponse(&svcb_out.writer, std.testing.allocator, &svcb_opts, .udp, 0, svcb_packet, svcb_packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("\\# 8 00 01 00 00 01 00 04 aa\n", svcb_out.written());
}

test "unknown RR types format as RFC 3597 TYPE<n> and \\# <len> <hex> including empty RDATA" {
    const unknown_rdata = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    const packet = try buildSingleAnswerPacket(65280, &unknown_rdata);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 65280, .output = .human };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });
    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    try qiz.output.printResponse(&human_out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
    try std.testing.expect(std.mem.indexOf(u8, human_out.written(), "TYPE65280") != null);
    try std.testing.expect(std.mem.indexOf(u8, human_out.written(), "\\# 4 de ad be ef") != null);

    var short_opts: qiz.options.Options = .{ .name = "example.com", .qtype = 65280, .output = .short };
    defer short_opts.deinit(std.testing.allocator);
    var short_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer short_out.deinit();
    try qiz.output.printResponse(&short_out.writer, std.testing.allocator, &short_opts, .udp, 0, packet, packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("\\# 4 de ad be ef\n", short_out.written());

    const empty_packet = try buildSingleAnswerPacket(65280, &.{});
    defer std.testing.allocator.free(empty_packet);
    var empty_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer empty_out.deinit();
    try qiz.output.printResponse(&empty_out.writer, std.testing.allocator, &short_opts, .udp, 0, empty_packet, empty_packet, 1, 0, .http1, null);
    try std.testing.expectEqualStrings("\\# 0\n", empty_out.written());
}

test "JSON output remains valid RFC 8259 with control bytes and invalid UTF-8" {
    const packet = try buildSingleAnswerPacket(16, &.{ 4, 'a', 0x7f, 0xff, 'b' });
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 16, .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const response_obj = parsed.value.object.get("response").?.object;
    const flags = response_obj.get("flags").?.object;
    try std.testing.expect(flags.contains("aa"));
    try std.testing.expect(flags.contains("tc"));
    try std.testing.expect(flags.contains("rd"));
    try std.testing.expect(flags.contains("cd"));
    const answer_data = response_obj.get("sections").?.object.get("answer").?.array.items[0].object.get("data").?.string;
    try std.testing.expect(answer_data.len > 0);
    try std.testing.expect(std.mem.find(u8, answer_data, "a") != null);
    try std.testing.expect(std.mem.find(u8, answer_data, "b") != null);
}

test "human printResponse cleans up cleanly on allocation failure" {
    const packet = try buildSingleAnswerPacket(1, &.{ 1, 2, 3, 4 });
    defer std.testing.allocator.free(packet);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, renderHumanCheck, .{packet});
}

fn renderHumanCheck(allocator: std.mem.Allocator, packet: []const u8) !void {
    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 1 };
    defer opts.deinit(allocator);
    try opts.servers.append(allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });
    var discard_buf: [128]u8 = undefined;
    var out: std.Io.Writer.Discarding = .init(&discard_buf);
    try qiz.output.printResponse(&out.writer, allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, null);
}

test "single query --json emits structured JSON error on transport failure" {
    const port = try fake_dns.closedTcpPort();
    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{port});
    defer std.testing.allocator.free(server_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    const code = try qiz.app.run(std.testing.io, std.testing.allocator, &.{
        server_arg, "example.com", "A", "--tcp", "--json", "--proxy", "socks5://127.0.0.1:1", "--retries=0", "--timeout=500ms",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expect(std.mem.endsWith(u8, stdout.written(), "\n"));

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, stdout.written(), .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("example.com", obj.get("query").?.object.get("name").?.string);
    const server_obj = obj.get("server").?.object;
    try std.testing.expectEqualStrings("tcp", server_obj.get("protocol").?.string);
    const proxy_obj = server_obj.get("proxy").?.object;
    try std.testing.expectEqualStrings("socks5", proxy_obj.get("scheme").?.string);
    try std.testing.expectEqualStrings("127.0.0.1", proxy_obj.get("address").?.string);
    try std.testing.expectEqual(@as(i64, 1), proxy_obj.get("port").?.integer);
    try std.testing.expectEqual(false, proxy_obj.get("auth").?.bool);
    try std.testing.expect(obj.get("error").?.object.get("code").?.string.len > 0);
    try std.testing.expect(obj.get("error").?.object.get("message").?.string.len > 0);

    // Pre-network request build failure reports retries=0 even when --retries > 0.
    var build_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer build_out.deinit();
    var build_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer build_err.deinit();
    const build_code = try qiz.app.run(std.testing.io, std.testing.allocator, &.{
        server_arg, "a..b.example", "A", "--json", "--retries=3",
    }, &build_out.writer, &build_err.writer);
    try std.testing.expectEqual(@as(u8, 1), build_code);
    const build_parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, build_out.written(), .{});
    defer build_parsed.deinit();
    try std.testing.expectEqual(@as(i64, 0), build_parsed.value.object.get("timing").?.object.get("retries").?.integer);
}
