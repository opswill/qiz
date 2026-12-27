// Offline end-to-end integration tests for `qiz check` binary against local UDP/TCP mock DNS servers.
const std = @import("std");
const host = @import("host_io");
const net = @import("test_net");
const paths = @import("test_paths");

const io = std.testing.io;
const a = std.testing.allocator;

fn runQiz(args: []const []const u8) !std.process.RunResult {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(a);
    try argv.append(a, paths.binary);
    try argv.appendSlice(a, args);
    return host.capture(a, io, .{
        .argv = argv.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
}

fn freeResult(result: std.process.RunResult) void {
    a.free(result.stdout);
    a.free(result.stderr);
}

const EdnsMode = enum {
    echo_opt,
    formerr_on_opt,
    ignore_opt,
};

const MockBehavior = enum {
    root_authoritative,
    wrong_parent_referral,
};

const MockConfig = struct {
    behavior: MockBehavior = .root_authoritative,
    edns_mode: EdnsMode = .echo_opt,
    ns_name: []const u8 = "127.0.0.1",
    tcp_soa: enum { valid, empty, truncated } = .valid,
};

fn encodeWireName(text: []const u8, buf: *[255]u8) ![]const u8 {
    if (text.len == 0 or std.mem.eql(u8, text, ".")) {
        buf[0] = 0;
        return buf[0..1];
    }
    const trimmed = if (std.mem.endsWith(u8, text, ".")) text[0 .. text.len - 1] else text;
    var out_len: usize = 0;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidDnsName;
        buf[out_len] = @intCast(label.len);
        out_len += 1;
        for (label) |c| {
            buf[out_len] = std.ascii.toLower(c);
            out_len += 1;
        }
    }
    buf[out_len] = 0;
    out_len += 1;
    return buf[0..out_len];
}

fn appendU16(out: *std.ArrayList(u8), allocator: std.mem.Allocator, val: u16) !void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, val, .big);
    try out.appendSlice(allocator, &b);
}

fn appendU32(out: *std.ArrayList(u8), allocator: std.mem.Allocator, val: u32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, val, .big);
    try out.appendSlice(allocator, &b);
}

fn buildMockResponse(allocator: std.mem.Allocator, req: []const u8, cfg: MockConfig) ![]u8 {
    if (req.len < 12) return error.InvalidQuery;
    const id = std.mem.readInt(u16, req[0..2], .big);
    const arcount = std.mem.readInt(u16, req[10..12], .big);
    const has_edns_req = arcount > 0;

    // Locate end of QNAME and QTYPE.
    var pos: usize = 12;
    while (pos < req.len and req[pos] != 0) {
        const len = req[pos];
        pos += 1 + len;
    }
    if (pos + 5 > req.len) return error.InvalidQuery;
    const qname_wire = req[12 .. pos + 1];
    const qtype = std.mem.readInt(u16, req[pos + 1 ..][0..2], .big);
    const qclass = std.mem.readInt(u16, req[pos + 3 ..][0..2], .big);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    if (cfg.edns_mode == .formerr_on_opt and has_edns_req) {
        try appendU16(&out, allocator, id);
        try appendU16(&out, allocator, 0x8001); // QR=1, RCODE=FORMERR
        try appendU16(&out, allocator, 1); // QDCOUNT
        try appendU16(&out, allocator, 0); // ANCOUNT
        try appendU16(&out, allocator, 0); // NSCOUNT
        try appendU16(&out, allocator, 0); // ARCOUNT
        try out.appendSlice(allocator, qname_wire);
        try appendU16(&out, allocator, qtype);
        try appendU16(&out, allocator, qclass);
        return out.toOwnedSlice(allocator);
    }

    const include_opt = has_edns_req and cfg.edns_mode == .echo_opt;

    if (cfg.behavior == .wrong_parent_referral) {
        // Return a referral for "example.test" even when queried for "sub.example.test".
        var owner_buf: [255]u8 = undefined;
        const owner_wire = try encodeWireName("example.test", &owner_buf);
        var ns_buf: [255]u8 = undefined;
        const ns_wire = try encodeWireName("ns1.example.test", &ns_buf);

        try appendU16(&out, allocator, id);
        try appendU16(&out, allocator, 0x8000); // QR=1, AA=0, NOERROR
        try appendU16(&out, allocator, 1); // QDCOUNT
        try appendU16(&out, allocator, 0); // ANCOUNT
        try appendU16(&out, allocator, 1); // NSCOUNT
        try appendU16(&out, allocator, if (include_opt) 2 else 1); // ARCOUNT (glue + optional OPT)
        try out.appendSlice(allocator, qname_wire);
        try appendU16(&out, allocator, qtype);
        try appendU16(&out, allocator, qclass);

        // Authority NS: example.test NS ns1.example.test
        try out.appendSlice(allocator, owner_wire);
        try appendU16(&out, allocator, 2);
        try appendU16(&out, allocator, 1);
        try appendU32(&out, allocator, 300);
        try appendU16(&out, allocator, @intCast(ns_wire.len));
        try out.appendSlice(allocator, ns_wire);

        // Additional A: ns1.example.test A 192.0.2.1
        try out.appendSlice(allocator, ns_wire);
        try appendU16(&out, allocator, 1);
        try appendU16(&out, allocator, 1);
        try appendU32(&out, allocator, 300);
        try appendU16(&out, allocator, 4);
        try out.appendSlice(allocator, &.{ 192, 0, 2, 1 });

        if (include_opt) {
            try out.append(allocator, 0); // root owner
            try appendU16(&out, allocator, 41); // OPT
            try appendU16(&out, allocator, 1232);
            try appendU32(&out, allocator, 0);
            try appendU16(&out, allocator, 0);
        }
        return out.toOwnedSlice(allocator);
    }

    // root_authoritative: respond authoritatively for NS (type 2) and SOA (type 6).
    try appendU16(&out, allocator, id);
    try appendU16(&out, allocator, 0x8400); // QR=1, AA=1, NOERROR
    try appendU16(&out, allocator, 1); // QDCOUNT
    try appendU16(&out, allocator, 1); // ANCOUNT
    try appendU16(&out, allocator, 0); // NSCOUNT
    try appendU16(&out, allocator, if (include_opt) 1 else 0); // ARCOUNT
    try out.appendSlice(allocator, qname_wire);
    try appendU16(&out, allocator, qtype);
    try appendU16(&out, allocator, qclass);

    if (qtype == 2) {
        var ns_buf: [255]u8 = undefined;
        const ns_wire = try encodeWireName(cfg.ns_name, &ns_buf);
        try out.appendSlice(allocator, qname_wire);
        try appendU16(&out, allocator, 2);
        try appendU16(&out, allocator, 1);
        try appendU32(&out, allocator, 300);
        try appendU16(&out, allocator, @intCast(ns_wire.len));
        try out.appendSlice(allocator, ns_wire);
    } else {
        var mname_buf: [255]u8 = undefined;
        const mname_wire = try encodeWireName("ns1.root.test", &mname_buf);
        var rname_buf: [255]u8 = undefined;
        const rname_wire = try encodeWireName("hostmaster.root.test", &rname_buf);
        const rdlen: u16 = @intCast(mname_wire.len + rname_wire.len + 20);
        try out.appendSlice(allocator, qname_wire);
        try appendU16(&out, allocator, 6); // SOA
        try appendU16(&out, allocator, 1);
        try appendU32(&out, allocator, 300);
        try appendU16(&out, allocator, rdlen);
        try out.appendSlice(allocator, mname_wire);
        try out.appendSlice(allocator, rname_wire);
        try appendU32(&out, allocator, 2026122401); // serial
        try appendU32(&out, allocator, 3600);
        try appendU32(&out, allocator, 600);
        try appendU32(&out, allocator, 86400);
        try appendU32(&out, allocator, 300);
    }

    if (include_opt) {
        try out.append(allocator, 0);
        try appendU16(&out, allocator, 41);
        try appendU16(&out, allocator, 1232);
        try appendU32(&out, allocator, 0);
        try appendU16(&out, allocator, 0);
    }

    return out.toOwnedSlice(allocator);
}

const ServerState = struct {
    pair: net.UdpTcpPair,
    cfg: MockConfig,
    udp_task: ?net.Task = null,
    tcp_task: ?net.Task = null,

    fn init(cfg: MockConfig) !ServerState {
        return .{
            .pair = try net.bindUdpTcpPair(),
            .cfg = cfg,
        };
    }

    fn start(self: *ServerState) !void {
        errdefer self.stop();
        self.udp_task = try io.concurrent(serveUdp, .{ &self.pair.udp, self.cfg });
        self.tcp_task = try io.concurrent(serveTcp, .{ &self.pair.tcp, self.cfg });
    }

    fn stop(self: *ServerState) void {
        net.stop(&self.udp_task);
        net.stop(&self.tcp_task);
        self.pair.udp.close(io);
        self.pair.tcp.deinit(io);
    }
};

fn serveUdp(sock: *const std.Io.net.Socket, cfg: MockConfig) anyerror!void {
    var buf: [2048]u8 = undefined;
    while (true) {
        const msg = net.receiveTimeout(sock, &buf, 200) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => return,
            else => if (net.isPeerGone(err)) continue else return err,
        };
        const resp = buildMockResponse(a, msg.data, cfg) catch continue;
        defer a.free(resp);
        sock.send(io, &msg.from, resp) catch {};
    }
}

fn serveTcp(server: *std.Io.net.Server, cfg: MockConfig) anyerror!void {
    while (true) {
        var stream = net.accept(server, 200) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => return,
            else => return err,
        };
        defer stream.close(io);

        var rbuf: [2048]u8 = undefined;
        var reader = stream.reader(io, &rbuf);
        var len_bytes: [2]u8 = undefined;
        reader.interface.readSliceAll(&len_bytes) catch continue;
        const msg_len = std.mem.readInt(u16, &len_bytes, .big);
        if (msg_len == 0 or msg_len > 2048) continue;
        const req = a.alloc(u8, msg_len) catch continue;
        defer a.free(req);
        reader.interface.readSliceAll(req) catch continue;

        const resp = buildMockResponse(a, req, cfg) catch continue;
        defer a.free(resp);
        // Keep the root SOA question but return authoritative NOERROR with no records.
        if (cfg.tcp_soa == .truncated) resp[2] |= 0x02;
        const payload = if (cfg.tcp_soa == .empty) blk: {
            @memset(resp[6..12], 0);
            break :blk resp[0..17];
        } else resp;
        var wbuf: [2048]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        var out_len: [2]u8 = undefined;
        std.mem.writeInt(u16, &out_len, @intCast(payload.len), .big);
        writer.interface.writeAll(&out_len) catch continue;
        writer.interface.writeAll(payload) catch continue;
        writer.interface.flush() catch continue;
    }
}

test "check offline: root zone with custom non-53 --root port succeeds with EDNS and TCP" {
    var srv = try ServerState.init(.{
        .behavior = .root_authoritative,
        .edns_mode = .echo_opt,
        .ns_name = "127.0.0.1",
    });
    defer srv.stop();
    try srv.start();

    const root_arg = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{srv.pair.port});
    defer a.free(root_arg);

    const res = try runQiz(&.{ "check", ".", "--root", root_arg, "--json", "--retries", "3" });
    defer freeResult(res);

    // Single root server -> WARN (ns_redundancy), exit 0.
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
    defer parsed.deinit();
    const check_obj = parsed.value.object.get("check").?.object;
    try std.testing.expectEqualStrings("warn", check_obj.get("status").?.string);

    const probes = check_obj.get("probes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), probes.len);
    const p = probes[0].object;
    try std.testing.expectEqual(@as(i64, srv.pair.port), p.get("port").?.integer);
    try std.testing.expect(p.get("reachable").?.bool);
    try std.testing.expect(p.get("aa").?.bool);
    try std.testing.expect(p.get("tcp_ok").?.bool);
    try std.testing.expect(p.get("edns_ok").?.bool);
    try std.testing.expectEqual(@as(i64, 2026122401), p.get("soa_serial").?.integer);
}

test "check offline: EDNS FORMERR falls back to plain DNS and reports edns_support WARN (exit 0)" {
    var srv = try ServerState.init(.{
        .behavior = .root_authoritative,
        .edns_mode = .formerr_on_opt,
        .ns_name = "127.0.0.1",
    });
    defer srv.stop();
    try srv.start();

    const root_arg = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{srv.pair.port});
    defer a.free(root_arg);

    const res = try runQiz(&.{ "check", ".", "--root", root_arg, "--json" });
    defer freeResult(res);

    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
    defer parsed.deinit();
    const check_obj = parsed.value.object.get("check").?.object;
    try std.testing.expectEqualStrings("warn", check_obj.get("status").?.string);

    const probes = check_obj.get("probes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), probes.len);
    const p = probes[0].object;
    try std.testing.expect(p.get("reachable").?.bool);
    try std.testing.expect(p.get("aa").?.bool);
    try std.testing.expect(!p.get("edns_ok").?.bool);
    try std.testing.expectEqual(@as(i64, 1), p.get("edns_rcode").?.integer);
    try std.testing.expect(p.get("tcp_ok").?.bool);
    try std.testing.expectEqual(@as(i64, 2026122401), p.get("soa_serial").?.integer);
}

test "check offline: server ignoring EDNS OPT RR is flagged as edns_ok=false WARN" {
    var srv = try ServerState.init(.{
        .behavior = .root_authoritative,
        .edns_mode = .ignore_opt,
        .ns_name = "127.0.0.1",
    });
    defer srv.stop();
    try srv.start();

    const root_arg = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{srv.pair.port});
    defer a.free(root_arg);

    const res = try runQiz(&.{ "check", ".", "--root", root_arg, "--json" });
    defer freeResult(res);

    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
    defer parsed.deinit();
    const probes = parsed.value.object.get("check").?.object.get("probes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), probes.len);
    try std.testing.expect(!probes[0].object.get("edns_ok").?.bool);
}

test "check offline: --parent returning non-matching referral owner fails delegation cleanly" {
    var srv = try ServerState.init(.{
        .behavior = .wrong_parent_referral,
        .edns_mode = .echo_opt,
    });
    defer srv.stop();
    try srv.start();

    const parent_arg = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{srv.pair.port});
    defer a.free(parent_arg);

    const res = try runQiz(&.{ "check", "sub.example.test", "--parent", parent_arg, "--json" });
    defer freeResult(res);

    try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
    defer parsed.deinit();
    const check_obj = parsed.value.object.get("check").?.object;
    try std.testing.expectEqualStrings("fail", check_obj.get("status").?.string);
    try std.testing.expect(check_obj.get("parent_zone") == null);
    try std.testing.expectEqual(@as(usize, 0), check_obj.get("probes").?.array.items.len);
}

test "check offline: invalid CLI arguments and invalid zone names exit 2" {
    const cases = [_]struct { args: []const []const u8, needle: []const u8 }{
        .{ .args = &.{"check"}, .needle = "missing zone name" },
        .{ .args = &.{ "check", "example.com", "--doh-path", "/dns-query" }, .needle = "TLS or DoH" },
        .{ .args = &.{ "check", "example.com", "--bind", "127.0.0.1", "--parent", "2001:db8::1" }, .needle = "AddressFamilyConflict" },
        .{ .args = &.{ "check", "bad..zone" }, .needle = "Invalid" },
    };
    for (cases) |tc| {
        const res = try runQiz(tc.args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stderr, tc.needle) != null);
    }
}

test "check counts actual attempts across concurrent endpoints and distinguishes exhausted budget" {
    var x = try ServerState.init(.{});
    defer x.stop();
    try x.start();
    var y = try ServerState.init(.{});
    defer y.stop();
    try y.start();
    const r1 = try a.print("127.0.0.1:{d}", .{x.pair.port});
    defer a.free(r1);
    const r2 = try a.print("127.0.0.1:{d}", .{y.pair.port});
    defer a.free(r2);
    for ([_][]const u8{ "6", "1" }, [_]i64{ 6, 1 }) |limit, sent| {
        const res = try runQiz(&.{ "check", ".", "-4", "-R", r1, "-R", r2, "--max-queries", limit, "--json" });
        defer freeResult(res);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
        defer parsed.deinit();
        const result = parsed.value.object.get("check").?.object;
        try std.testing.expectEqual(sent, result.get("queries_sent").?.integer);
        try std.testing.expectEqual(@as(usize, 2), result.get("probes").?.array.items.len);
        if (sent == 6) {
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
            for (result.get("probes").?.array.items) |probe| try std.testing.expect(probe.object.get("tcp_ok").?.bool);
        } else {
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
            try std.testing.expect(std.mem.find(u8, res.stdout, "QueryLimitExceeded") != null);
            try std.testing.expect(std.mem.find(u8, res.stdout, "unreachable") == null);
        }
    }
}

test "check rejects empty and truncated authoritative TCP SOA despite valid UDP SOA" {
    for ([_]MockConfig{ .{ .tcp_soa = .empty }, .{ .tcp_soa = .truncated } }, [_][]const u8{ "MissingSOA", "TruncatedDnsResponse" }) |cfg, expected| {
        var srv = try ServerState.init(cfg);
        defer srv.stop();
        try srv.start();
        const root = try a.print("127.0.0.1:{d}", .{srv.pair.port});
        defer a.free(root);
        const res = try runQiz(&.{ "check", ".", "-R", root, "--json" });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
        defer parsed.deinit();
        const probe = parsed.value.object.get("check").?.object.get("probes").?.array.items[0].object;
        try std.testing.expect(!probe.get("tcp_ok").?.bool);
        try std.testing.expectEqualStrings(expected, probe.get("tcp_error").?.string);
        try std.testing.expectEqual(@as(i64, 2026122401), probe.get("soa_serial").?.integer);
    }
}

test "check preserves completed UDP SOA when only TCP runs out of budget" {
    var srv = try ServerState.init(.{});
    defer srv.stop();
    try srv.start();
    const root = try a.print("127.0.0.1:{d}", .{srv.pair.port});
    defer a.free(root);
    const res = try runQiz(&.{ "check", ".", "-4", "-R", root, "--max-queries", "2", "--json" });
    defer freeResult(res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
    try std.testing.expect(std.mem.find(u8, res.stdout, "agree on SOA serial") != null);
    try std.testing.expect(std.mem.find(u8, res.stdout, "TCP SOA checks incomplete") != null);
}
