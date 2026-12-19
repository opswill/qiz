// Output formatter behavior tests for dig-like and JSON modes.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const appendEdnsOption = fake_dns.appendEdnsOption;
const appendInt = fake_dns.appendInt;
const questionPacket = fake_dns.questionPacket;

test "human output formats modern rdata without network" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 4);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 65);
    try appendInt(&packet, u16, 1);

    var svcb: std.ArrayList(u8) = .empty;
    defer svcb.deinit(std.testing.allocator);
    try appendInt(&svcb, u16, 1);
    try svcb.append(std.testing.allocator, 0);
    try appendInt(&svcb, u16, 1);
    try appendInt(&svcb, u16, 3);
    try svcb.appendSlice(std.testing.allocator, &.{ 2, 'h', '2' });
    try appendInt(&svcb, u16, 3);
    try appendInt(&svcb, u16, 2);
    try appendInt(&svcb, u16, 443);
    try appendAnswer(&packet, 65, svcb.items);

    try appendAnswer(&packet, 48, &.{ 0x01, 0x01, 0x03, 0x0d, 0x01, 0x02, 0x03 });

    var rrsig: std.ArrayList(u8) = .empty;
    defer rrsig.deinit(std.testing.allocator);
    try appendInt(&rrsig, u16, 65);
    try rrsig.appendSlice(std.testing.allocator, &.{ 13, 2 });
    try appendInt(&rrsig, u32, 300);
    try appendInt(&rrsig, u32, 123);
    try appendInt(&rrsig, u32, 100);
    try appendInt(&rrsig, u16, 42);
    try dns.name.appendWire(&rrsig, std.testing.allocator, "example.com");
    try rrsig.appendSlice(std.testing.allocator, &.{ 4, 5, 6 });
    try appendAnswer(&packet, 46, rrsig.items);
    try appendAnswer(&packet, 28, &.{ 0x20, 0x01, 0x05, 0x00, 0xd9, 0x37, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30 });

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 65 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "dns.example", .host = "dns.example", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, "192.0.2.53");
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "alpn=\"h2\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "port=443") != null);
    try std.testing.expect(std.mem.find(u8, text, "example.com.") != null);
    try std.testing.expect(std.mem.find(u8, text, "via 192.0.2.53:53 UDP, 1 ms") != null);
    const first_line = text[0..std.mem.findScalar(u8, text, '\n').?];
    try std.testing.expect(std.mem.find(u8, first_line, "response") == null);
    try std.testing.expect(std.mem.find(u8, first_line, " B") == null);
    try std.testing.expect(std.mem.find(u8, text, "1m") != null);
    try std.testing.expect(std.mem.find(u8, text, "HTTPS") != null);
    try std.testing.expect(std.mem.find(u8, text, "DNSKEY") != null);
    try std.testing.expect(std.mem.find(u8, text, "257 3 13 AQID") != null);
    try std.testing.expect(std.mem.find(u8, text, "RRSIG") != null);
    try std.testing.expect(std.mem.find(u8, text, "HTTPS 13 2 300 19700101000203 19700101000140 42 example.com. BAUG") != null);
    try std.testing.expect(std.mem.find(u8, text, "2001:500:d937::30") != null);
    try std.testing.expect(std.mem.find(u8, text, "2001:500:d937:0:0:0:0:30") == null);
}

test "human output compresses resolved ipv6 server address" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com" };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "dns.example", .host = "dns.example", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet, packet, 1, 0, .http1, "2400:3200:baba:0:0:0:0:1");
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "via [2400:3200:baba::1]:53 UDP") != null);
    try std.testing.expect(std.mem.find(u8, text, "2400:3200:baba:0:0:0:0:1") == null);
}

test "json output includes edns option details" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);

    var options: std.ArrayList(u8) = .empty;
    defer options.deinit(std.testing.allocator);
    try appendEdnsOption(&options, 8, &.{ 0, 1, 24, 0, 203, 0, 113 });
    try appendEdnsOption(&options, 10, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
    try appendEdnsOption(&options, 3, "node-a");
    try appendEdnsOption(&options, 15, &.{ 0, 15, 'b', 'l', 'o', 'c', 'k', 'e', 'd' });
    try appendEdnsOption(&options, 12, &.{ 0, 0, 0 });
    try appendEdnsOption(&options, 65001, &.{ 1, 2 });

    try packet.append(std.testing.allocator, 0);
    try appendInt(&packet, u16, 41);
    try appendInt(&packet, u16, 1232);
    try appendInt(&packet, u32, 0);
    try appendInt(&packet, u16, @intCast(options.items.len));
    try packet.appendSlice(std.testing.allocator, options.items);

    var opts: qiz.options.Options = .{ .name = "example.com", .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"options\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"name\":\"ecs\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"address\":\"203.0.113.0\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"hex\":\"6e6f64652d61\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"text\":\"node-a\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"ede_code\":15") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"client\":\"0102030405060708\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"length\":3") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"code\":65001") != null);

    var human_opts: qiz.options.Options = .{ .name = "example.com" };
    defer human_opts.deinit(std.testing.allocator);
    try human_opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    try qiz.output.printResponse(&human_out.writer, std.testing.allocator, &human_opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const human_text = try human_out.toOwnedSlice();
    defer std.testing.allocator.free(human_text);
    try std.testing.expect(std.mem.find(u8, human_text, "EDNS: v0, UDP 1232, ECS: 203.0.113.0/24 scope/0, COOKIE: client=0102030405060708 server=090a, NSID: hex=6e6f64652d61 text=\"node-a\", EDE 15 (Blocked): blocked, PADDING: 3 B, OPT65001: 0102\n") != null);

    var query: std.ArrayList(u8) = .empty;
    defer query.deinit(std.testing.allocator);
    try appendInt(&query, u16, 0x5678);
    try appendInt(&query, u16, 0x0000);
    try appendInt(&query, u16, 1);
    try appendInt(&query, u16, 0);
    try appendInt(&query, u16, 0);
    try appendInt(&query, u16, 1);
    try dns.name.appendWire(&query, std.testing.allocator, "example.com");
    try appendInt(&query, u16, 1);
    try appendInt(&query, u16, 1);
    try query.append(std.testing.allocator, 0);
    try appendInt(&query, u16, 41);
    try appendInt(&query, u16, 512);
    try appendInt(&query, u32, 0x8000);
    try appendInt(&query, u16, 11);
    try appendInt(&query, u16, 8);
    try appendInt(&query, u16, 7);
    try query.appendSlice(std.testing.allocator, &.{ 0, 1, 24, 0, 198, 51, 100 });

    human_opts.verbose = true;
    var verbose_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer verbose_out.deinit();
    try qiz.output.printResponse(&verbose_out.writer, std.testing.allocator, &human_opts, .udp, 0, query.items, packet.items, 1, 0, .http1, null);
    const verbose_text = try verbose_out.toOwnedSlice();
    defer std.testing.allocator.free(verbose_text);
    try std.testing.expect(std.mem.find(u8, verbose_text, "Counts: question=1, answer=0, authority=0, additional=1 (OPT only)") != null);
    try std.testing.expect(std.mem.find(u8, verbose_text, "Request: v0, UDP 512, DO=true") != null);
    try std.testing.expect(std.mem.find(u8, verbose_text, "Request options\nECS: 198.51.100.0/24 scope/0") != null);
    try std.testing.expect(std.mem.find(u8, verbose_text, "Response: v0, UDP 1232, DO=false") != null);
    try std.testing.expect(std.mem.find(u8, verbose_text, "Response options") != null);
    try std.testing.expect(std.mem.find(u8, verbose_text, "ECS status: response mismatch") != null);
}

test "json output includes response sections" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try appendAnswer(&packet, 1, &.{ 1, 2, 3, 4 });

    var opts: qiz.options.Options = .{ .name = "example.com", .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"sections\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"answer\":[{\"name\":\"example.com\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"type\":\"A\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"class\":\"IN\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"ttl\":60") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"data\":\"1.2.3.4\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"address\":\"1.2.3.4\"") != null);
}

test "verbose output expands soa and txt record details" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 2);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 6);
    try appendInt(&packet, u16, 1);

    var soa: std.ArrayList(u8) = .empty;
    defer soa.deinit(std.testing.allocator);
    try dns.name.appendWire(&soa, std.testing.allocator, "ns1.example.com");
    try dns.name.appendWire(&soa, std.testing.allocator, "hostmaster.example.com");
    try appendInt(&soa, u32, 2026072301);
    try appendInt(&soa, u32, 3600);
    try appendInt(&soa, u32, 600);
    try appendInt(&soa, u32, 1209600);
    try appendInt(&soa, u32, 300);
    try appendAnswer(&packet, 6, soa.items);
    try appendAnswer(&packet, 16, &.{ 3, 'o', 'n', 'e', 3, 't', 'w', 'o' });

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 6, .verbose = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "SOA\nPrimary NS: ns1.example.com.") != null);
    try std.testing.expect(std.mem.find(u8, text, "Refresh:    3600s (1h)") != null);
    try std.testing.expect(std.mem.find(u8, text, "TXT\nString 1: \"one\"\nString 2: \"two\"") != null);
}

test "output uses full edns extended rcode" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x1234);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try packet.append(std.testing.allocator, 0);
    try appendInt(&packet, u16, 41);
    try appendInt(&packet, u16, 1232);
    try appendInt(&packet, u32, @as(u32, 1) << 24);
    try appendInt(&packet, u16, 0);

    var human_opts: qiz.options.Options = .{ .name = "example.com" };
    defer human_opts.deinit(std.testing.allocator);
    try human_opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    try qiz.output.printResponse(&human_out.writer, std.testing.allocator, &human_opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const human_text = try human_out.toOwnedSlice();
    defer std.testing.allocator.free(human_text);
    try std.testing.expect(std.mem.find(u8, human_text, "-> BADVERS") != null);

    var json_opts: qiz.options.Options = .{ .name = "example.com", .output = .json, .json_requested = true };
    defer json_opts.deinit(std.testing.allocator);
    try json_opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var json_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_out.deinit();
    try qiz.output.printResponse(&json_out.writer, std.testing.allocator, &json_opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const json_text = try json_out.toOwnedSlice();
    defer std.testing.allocator.free(json_text);
    try std.testing.expect(std.mem.find(u8, json_text, "\"rcode\":\"BADVERS\"") != null);
}

test "json output includes doh http metadata" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .protocol = .doh, .output = .json, .json_requested = true, .doh_method = .get, .http_version = .http1 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "https://dns.google/custom", .host = "dns.google", .port = 443, .doh_path = "/custom" });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .doh, 0, packet, packet, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"protocol\":\"doh\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"tls\":{\"server_name\":\"dns.google\",\"insecure\":false,\"ca_file\":false}") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"http\":{\"version\":\"1.1\",\"method\":\"get\",\"path\":\"/custom\"}") != null);
}

test "json output reports negotiated doh version" {
    const packet = try questionPacket(0, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .protocol = .doh, .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "https://dns.google/dns-query", .host = "dns.google", .port = 443 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .doh, 0, packet, packet, 1, 0, .http2, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "\"http\":{\"version\":\"2\"") != null);
}

test "json output includes dot tls metadata" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{
        .name = "example.com",
        .protocol = .dot,
        .output = .json,
        .json_requested = true,
        .tls_server_name = "cloudflare-dns.com",
        .insecure = true,
        .tls_ca_file = "/tmp/ca.pem",
    };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 853 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .dot, 0, packet, packet, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"tls\":{\"server_name\":\"cloudflare-dns.com\",\"insecure\":true,\"ca_file\":true}") != null);
}

test "json output includes doq tls metadata" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .protocol = .doq, .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "dns.example", .host = "dns.example", .port = 853 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .doq, 0, packet, packet, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"tls\":{\"server_name\":\"dns.example\",\"insecure\":false,\"ca_file\":false}") != null);
}

test "json output includes socks5 proxy metadata" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{
        .name = "example.com",
        .protocol = .dot,
        .output = .json,
        .json_requested = true,
        .proxy = .{ .host = "127.0.0.1", .port = 1080, .username = "u", .password = "p" },
    };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 853 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .dot, 0, packet, packet, 1, 0, .http1, null);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "\"proxy\":{\"scheme\":\"socks5\",\"address\":\"127.0.0.1\",\"port\":1080,\"auth\":true}") != null);
}

test "verbose output groups large TLS SAN lists and simplifies compact SANs" {
    const packet = try questionPacket(0x1234, 0x8180, "example.com", 1);
    defer std.testing.allocator.free(packet);

    var opts: qiz.options.Options = .{ .name = "example.com", .protocol = .dot, .verbose = true };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "223.5.5.5", .host = "223.5.5.5", .port = 853 });

    const compact_diag: qiz.diagnostics.QueryDiagnostics = .{
        .tls = .{
            .version = @constCast("TLSv1.3"),
            .cipher = @constCast("TLS_AES_128_GCM_SHA256"),
            .cert_subject = @constCast("CN=*.alidns.com, O=阿里巴巴（中国）网络技术有限公司, C=CN"),
            .cert_not_after = @constCast("2027-01-02 12:41:15 UTC"),
            .cert_san = @constCast("DNS:localhost, IP Address:127.0.0.1"),
        },
    };
    var compact_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer compact_out.deinit();
    try qiz.output.printResponseWithDiagnostics(&compact_out.writer, std.testing.allocator, &opts, .dot, 0, packet, packet, 5, 0, .http1, "223.5.5.5", &compact_diag);
    try std.testing.expect(std.mem.find(u8, compact_out.written(), "TLS cert SAN: DNS:localhost, IP:127.0.0.1\n") != null);
    try std.testing.expect(std.mem.find(u8, compact_out.written(), "TLS cert valid until: 2027-01-02 12:41:15 UTC\n") != null);

    const large_diag: qiz.diagnostics.QueryDiagnostics = .{
        .tls = .{
            .cert_san = @constCast("DNS:*.alidns.com, IP Address:223.5.5.5, IP Address:223.6.6.6, IP Address:2400:3200:0:0:0:0:0:1, IP Address:47.103.166.57, DNS:alidns.com"),
        },
    };
    var large_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer large_out.deinit();
    try qiz.output.printResponseWithDiagnostics(&large_out.writer, std.testing.allocator, &opts, .dot, 0, packet, packet, 5, 0, .http1, "223.5.5.5", &large_diag);
    try std.testing.expect(std.mem.find(u8, large_out.written(), "TLS cert SAN (6):\n") != null);
    try std.testing.expect(std.mem.find(u8, large_out.written(), "  DNS (2): *.alidns.com, alidns.com\n") != null);
    try std.testing.expect(std.mem.find(u8, large_out.written(), "  IP (4): 223.5.5.5, 223.6.6.6, 2400:3200::1, 47.103.166.57\n") != null);
}

test "output formats RP, LOC, CERT, OPENPGPKEY, CSYNC, and ZONEMD records" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x2222);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 6);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try qiz.dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 255);
    try appendInt(&packet, u16, 1);

    // 1. RP (17)
    var rp_rdata: std.ArrayList(u8) = .empty;
    defer rp_rdata.deinit(std.testing.allocator);
    try qiz.dns.name.appendWire(&rp_rdata, std.testing.allocator, "admin.example.com");
    try qiz.dns.name.appendWire(&rp_rdata, std.testing.allocator, "info.example.com");
    try appendAnswer(&packet, 17, rp_rdata.items);

    // 2. LOC (29): 0 0 0.000 N 0 0 0.000 E 0.00m 1.00m 10000.00m 10.00m
    var loc_rdata: [16]u8 = @splat(0);
    loc_rdata[1] = 0x12; // 1 * 10^2 cm = 1.00m
    loc_rdata[2] = 0x16; // 1 * 10^6 cm = 10000.00m
    loc_rdata[3] = 0x13; // 1 * 10^3 cm = 10.00m
    std.mem.writeInt(u32, loc_rdata[4..8], 0x8000_0000, .big);
    std.mem.writeInt(u32, loc_rdata[8..12], 0x8000_0000, .big);
    std.mem.writeInt(u32, loc_rdata[12..16], 10_000_000, .big);
    try appendAnswer(&packet, 29, &loc_rdata);

    // 3. CERT (37)
    try appendAnswer(&packet, 37, &.{ 0, 1, 0x12, 0x34, 8, 'A', 'B', 'C' });

    // 4. OPENPGPKEY (61)
    try appendAnswer(&packet, 61, "hello");

    // 5. CSYNC (62): serial=100, flags=3, bitmap for A (1) and NS (2)
    try appendAnswer(&packet, 62, &.{ 0, 0, 0, 100, 0, 3, 0, 1, 0x60 });

    // 6. ZONEMD (63): serial=20260101, scheme=1, hash=1, digest=deadbeef
    try appendAnswer(&packet, 63, &.{ 0x01, 0x35, 0x26, 0x15, 1, 1, 0xde, 0xad, 0xbe, 0xef });

    var opts: qiz.options.Options = .{ .name = "example.com", .qtype = 255 };
    defer opts.deinit(std.testing.allocator);
    try opts.servers.append(std.testing.allocator, .{ .original = "1.1.1.1", .host = "1.1.1.1", .port = 53 });

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.output.printResponse(&out.writer, std.testing.allocator, &opts, .udp, 0, packet.items, packet.items, 1, 0, .http1, null);
    const text = out.written();

    try std.testing.expect(std.mem.find(u8, text, "admin.example.com. info.example.com.") != null);
    try std.testing.expect(std.mem.find(u8, text, "0 0 0.000 N 0 0 0.000 E 0.00m 1.00m 10000.00m 10.00m") != null);
    try std.testing.expect(std.mem.find(u8, text, "1 4660 8 QUJD") != null);
    try std.testing.expect(std.mem.find(u8, text, "aGVsbG8=") != null);
    try std.testing.expect(std.mem.find(u8, text, "100 3 A NS") != null);
    try std.testing.expect(std.mem.find(u8, text, "20260373 1 1 deadbeef") != null);
}

test "output formats extended EDNS0 options and JSON verbose diagnostics" {
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(std.testing.allocator);

    try appendInt(&packet, u16, 0x3333);
    try appendInt(&packet, u16, 0x8180);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    try qiz.dns.name.appendWire(&packet, std.testing.allocator, "example.com");
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);

    // OPT with DAU(5), TCP_KEEPALIVE(11), REPORT_CHANNEL(18)
    var opt_rdata: std.ArrayList(u8) = .empty;
    defer opt_rdata.deinit(std.testing.allocator);
    // DAU = [8, 13, 15]
    try appendInt(&opt_rdata, u16, 5);
    try appendInt(&opt_rdata, u16, 3);
    try opt_rdata.appendSlice(std.testing.allocator, &.{ 8, 13, 15 });
    // TCP_KEEPALIVE = 300 (30.0s)
    try appendInt(&opt_rdata, u16, 11);
    try appendInt(&opt_rdata, u16, 2);
    try appendInt(&opt_rdata, u16, 300);
    // REPORT_CHANNEL = "report.example.com."
    var rc_wire: std.ArrayList(u8) = .empty;
    defer rc_wire.deinit(std.testing.allocator);
    try qiz.dns.name.appendWire(&rc_wire, std.testing.allocator, "report.example.com");
    try appendInt(&opt_rdata, u16, 18);
    try appendInt(&opt_rdata, u16, @intCast(rc_wire.items.len));
    try opt_rdata.appendSlice(std.testing.allocator, rc_wire.items);

    try packet.append(std.testing.allocator, 0);
    try appendInt(&packet, u16, 41);
    try appendInt(&packet, u16, 1232);
    try appendInt(&packet, u32, 0);
    try appendInt(&packet, u16, @intCast(opt_rdata.items.len));
    try packet.appendSlice(std.testing.allocator, opt_rdata.items);

    // Human mode
    var human_opts: qiz.options.Options = .{ .name = "example.com" };
    defer human_opts.deinit(std.testing.allocator);
    try human_opts.servers.append(std.testing.allocator, .{ .original = "dns.example", .host = "dns.example", .port = 443 });

    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    try qiz.output.printResponse(&human_out.writer, std.testing.allocator, &human_opts, .doh, 0, packet.items, packet.items, 12, 0, .http2, "198.51.100.1");
    try std.testing.expect(std.mem.find(u8, human_out.written(), "DAU: 8,13,15") != null);
    try std.testing.expect(std.mem.find(u8, human_out.written(), "KEEPALIVE: 30.0s") != null);
    try std.testing.expect(std.mem.find(u8, human_out.written(), "REPORT-CHANNEL: report.example.com.") != null);

    // JSON + verbose diagnostics
    var json_opts: qiz.options.Options = .{
        .name = "example.com",
        .protocol = .doh,
        .output = .json,
        .json_requested = true,
        .verbose = true,
    };
    defer json_opts.deinit(std.testing.allocator);
    try json_opts.servers.append(std.testing.allocator, .{ .original = "https://dns.example/dns-query", .host = "dns.example", .port = 443 });

    var diag: qiz.diagnostics.QueryDiagnostics = .{
        .timing = .{ .connect_ms = 3, .tls_ms = 7, .query_ms = 2 },
        .tls = .{
            .version = @constCast("TLSv1.3"),
            .alpn = @constCast("h2"),
        },
        .http = .{ .status = 200 },
    };
    var json_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_out.deinit();
    try qiz.output.printResponseWithDiagnostics(&json_out.writer, std.testing.allocator, &json_opts, .doh, 0, packet.items, packet.items, 12, 0, .http2, "198.51.100.1", &diag);

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json_out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings("198.51.100.1", root.get("server").?.object.get("resolved_ip").?.string);
    const diag_obj = root.get("diagnostics").?.object;
    try std.testing.expectEqual(@as(i64, 3), diag_obj.get("timing").?.object.get("connect_ms").?.integer);
    try std.testing.expectEqualStrings("TLSv1.3", diag_obj.get("tls").?.object.get("version").?.string);
    try std.testing.expectEqualStrings("h2", diag_obj.get("tls").?.object.get("alpn").?.string);
    try std.testing.expectEqual(@as(i64, 200), diag_obj.get("http").?.object.get("status").?.integer);
    const edns_opts = root.get("edns").?.object.get("options").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), edns_opts.len);
    try std.testing.expectEqualStrings("dau", edns_opts[0].object.get("name").?.string);
    try std.testing.expectEqual(@as(i64, 30000), edns_opts[1].object.get("timeout_ms").?.integer);
    try std.testing.expectEqualStrings("report.example.com", edns_opts[2].object.get("agent_domain").?.string);
}

fn appendAnswer(packet: *std.ArrayList(u8), rtype: u16, rdata: []const u8) !void {
    try packet.appendSlice(std.testing.allocator, &.{ 0xc0, 0x0c });
    try appendInt(packet, u16, rtype);
    try appendInt(packet, u16, 1);
    try appendInt(packet, u32, 60);
    try appendInt(packet, u16, @intCast(rdata.len));
    try packet.appendSlice(std.testing.allocator, rdata);
}

fn appendNamedRecord(packet: *std.ArrayList(u8), owner: []const u8, rtype: u16, ttl: u32, rdata: []const u8) !void {
    try qiz.dns.name.appendWire(packet, std.testing.allocator, owner);
    try appendInt(packet, u16, rtype);
    try appendInt(packet, u16, 1);
    try appendInt(packet, u32, ttl);
    try appendInt(packet, u16, @intCast(rdata.len));
    try packet.appendSlice(std.testing.allocator, rdata);
}
