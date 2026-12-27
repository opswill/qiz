// Iterative trace referral, custom root bootstrap, and bailiwick validation tests.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const net = fake_dns.net;
const io = std.testing.io;

test "trace ignores out-of-bailiwick additional addresses" {
    const packet = [_]u8{
        0x00, 0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
        0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0d, 0x02, 'n',  's',  0x04, 'e',  'v',  'i',
        'l',  0x03, 'n',  'e',  't',  0x00, 0x02, 'n',  's',  0x04, 'e',  'v',
        'i',  'l',  0x03, 'n',  'e',  't',  0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 1,    2,    3,    4,
    };

    var servers = try qiz.trace.referralServers(std.testing.allocator, &packet);
    defer qiz.trace.freeServerList(std.testing.allocator, &servers);
    try std.testing.expectEqual(@as(usize, 0), servers.items.len);
}

test "trace referral parser ignores NS records belonging to another owner" {
    var pkt: std.ArrayList(u8) = .empty;
    defer pkt.deinit(std.testing.allocator);
    // Header: QR=1, QD=1, AN=0, NS=2, AR=2
    try pkt.appendSlice(std.testing.allocator, &.{ 0x00, 0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02 });
    // Question: app.example.com. A IN
    try appendWireName(&pkt, std.testing.allocator, "app.example.com");
    try pkt.appendSlice(std.testing.allocator, &.{ 0x00, 0x01, 0x00, 0x01 });
    // Authority 1: example.com. NS ns1.example.com.
    try appendNameRr(&pkt, std.testing.allocator, "example.com", 2, 300, "ns1.example.com");
    // Authority 2 (different owner): other.example.com. NS ns2.example.com.
    try appendNameRr(&pkt, std.testing.allocator, "other.example.com", 2, 300, "ns2.example.com");
    // Additional 1: ns1.example.com. A 198.51.100.1
    try appendARr(&pkt, std.testing.allocator, "ns1.example.com", 300, .{ 198, 51, 100, 1 });
    // Additional 2: ns2.example.com. A 198.51.100.2 (must be ignored because ns2 belonged to another owner)
    try appendARr(&pkt, std.testing.allocator, "ns2.example.com", 300, .{ 198, 51, 100, 2 });

    var servers = try qiz.trace.referralServers(std.testing.allocator, pkt.items);
    defer qiz.trace.freeServerList(std.testing.allocator, &servers);
    try std.testing.expectEqual(@as(usize, 1), servers.items.len);
    try std.testing.expectEqualStrings("198.51.100.1", servers.items[0].host);
}

fn appendWireName(out: *std.ArrayList(u8), allocator: std.mem.Allocator, name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".")) {
        try out.append(allocator, 0);
        return;
    }
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        if (label.len == 0) continue;
        try out.append(allocator, @intCast(label.len));
        try out.appendSlice(allocator, label);
    }
    try out.append(allocator, 0);
}

fn appendRrHeader(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, rtype: u16, ttl: u32, rdlen: u16) !void {
    try appendWireName(out, allocator, owner);
    try out.appendSlice(allocator, &.{
        @intCast(rtype >> 8),         @intCast(rtype & 0xff),
        0x00,                         0x01,
        @intCast((ttl >> 24) & 0xff), @intCast((ttl >> 16) & 0xff),
        @intCast((ttl >> 8) & 0xff),  @intCast(ttl & 0xff),
        @intCast(rdlen >> 8),         @intCast(rdlen & 0xff),
    });
}

fn appendARr(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, ttl: u32, ip: [4]u8) !void {
    try appendRrHeader(out, allocator, owner, 1, ttl, 4);
    try out.appendSlice(allocator, &ip);
}

fn appendNameRr(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, rtype: u16, ttl: u32, target: []const u8) !void {
    var rdata: std.ArrayList(u8) = .empty;
    defer rdata.deinit(allocator);
    try appendWireName(&rdata, allocator, target);
    try appendRrHeader(out, allocator, owner, rtype, ttl, @intCast(rdata.items.len));
    try out.appendSlice(allocator, rdata.items);
}

fn appendSoaRr(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, ttl: u32, mname: []const u8, rname: []const u8) !void {
    var rdata: std.ArrayList(u8) = .empty;
    defer rdata.deinit(allocator);
    try appendWireName(&rdata, allocator, mname);
    try appendWireName(&rdata, allocator, rname);
    // serial=1, refresh=3600, retry=600, expire=86400, minimum=300
    try rdata.appendSlice(allocator, &.{
        0, 0, 0,    1,
        0, 0, 0x0e, 0x10,
        0, 0, 0x02, 0x58,
        0, 1, 0x51, 0x80,
        0, 0, 0x01, 0x2c,
    });
    try appendRrHeader(out, allocator, owner, 6, ttl, @intCast(rdata.items.len));
    try out.appendSlice(allocator, rdata.items);
}

fn appendTxtRr(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, ttl: u32, text: []const u8) !void {
    try appendRrHeader(out, allocator, owner, 16, ttl, @intCast(text.len + 1));
    try out.append(allocator, @intCast(text.len));
    try out.appendSlice(allocator, text);
}

fn questionEndOffset(query: []const u8) !usize {
    if (query.len < 12) return error.PacketTooShort;
    var pos: usize = 12;
    while (true) {
        if (pos >= query.len) return error.PacketTooShort;
        const len = query[pos];
        pos += 1;
        if (len == 0) break;
        pos += len;
    }
    if (pos + 4 > query.len) return error.PacketTooShort;
    return pos + 4;
}

fn buildCustomPacket(
    allocator: std.mem.Allocator,
    query: []const u8,
    flags_hi: u8,
    flags_lo: u8,
    ancount: u16,
    nscount: u16,
    arcount: u16,
    sections: []const u8,
) ![]u8 {
    const qend = try questionEndOffset(query);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, query[0..qend]);
    out.items[2] = flags_hi;
    out.items[3] = flags_lo;
    out.items[4] = 0;
    out.items[5] = 1;
    out.items[6] = @intCast(ancount >> 8);
    out.items[7] = @intCast(ancount & 0xff);
    out.items[8] = @intCast(nscount >> 8);
    out.items[9] = @intCast(nscount & 0xff);
    out.items[10] = @intCast(arcount >> 8);
    out.items[11] = @intCast(arcount & 0xff);
    try out.appendSlice(allocator, sections);
    return out.toOwnedSlice(allocator);
}

fn buildTraceUdpResponse(buf: []u8, query: []const u8, rcode: u4, ip: ?[4]u8) ![]const u8 {
    if (query.len < 12) return error.PacketTooShort;
    var pos: usize = 12;
    while (true) {
        if (pos >= query.len) return error.PacketTooShort;
        const len = query[pos];
        pos += 1;
        if (len == 0) break;
        pos += len;
    }
    if (pos + 4 > query.len) return error.PacketTooShort;
    pos += 4;
    if (pos + 16 > buf.len) return error.PacketTooShort;
    @memcpy(buf[0..pos], query[0..pos]);
    // QR=1, AA=1, RD=0 (preserve trace iterative semantics)
    buf[2] = 0x84;
    buf[3] = @as(u8, rcode);
    @memset(buf[6..12], 0);
    if (ip) |addr| {
        buf[7] = 1; // ANCOUNT = 1
        const rr = [_]u8{
            0xc0,    0x0c,
            0x00,    0x01,
            0x00,    0x01,
            0x00,    0x00,
            0x00,    0x3c,
            0x00,    0x04,
            addr[0], addr[1],
            addr[2], addr[3],
        };
        @memcpy(buf[pos .. pos + rr.len], &rr);
        return buf[0 .. pos + rr.len];
    }
    return buf[0..pos];
}

test "trace --root queries custom starting root and fails over across multiple roots" {
    var bad_sock = try net.bindUdp(0);
    defer bad_sock.close(io);
    const bad_port = bad_sock.address.getPort();

    var good_sock = try net.bindUdp(0);
    defer good_sock.close(io);
    const good_port = good_sock.address.getPort();

    const State = struct {
        sock: *std.Io.net.Socket,
        rcode: u4,
        ip: ?[4]u8,
        saw_rd_zero: std.atomic.Value(bool) = .init(false),
        hits: std.atomic.Value(u32) = .init(0),

        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                var resp: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                if (msg.data.len >= 4 and (msg.data[2] & 0x01) == 0) {
                    self.saw_rd_zero.store(true, .release);
                }
                _ = self.hits.fetchAdd(1, .monotonic);
                const payload = try buildTraceUdpResponse(&resp, msg.data, self.rcode, self.ip);
                self.sock.send(io, &msg.from, payload) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };

    var bad_state: State = .{ .sock = &bad_sock, .rcode = 2, .ip = null }; // SERVFAIL
    var good_state: State = .{ .sock = &good_sock, .rcode = 0, .ip = .{ 198, 51, 100, 77 } };
    var bad_task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&bad_state});
    defer net.stop(&bad_task);
    var good_task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&good_state});
    defer net.stop(&good_task);

    const bad_root = try std.testing.allocator.print("127.0.0.1:{d}", .{bad_port});
    defer std.testing.allocator.free(bad_root);
    const good_root = try std.testing.allocator.print("127.0.0.1:{d}", .{good_port});
    defer std.testing.allocator.free(good_root);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    const exit_code = try qiz.app.run(
        io,
        std.testing.allocator,
        &.{ "trace", "internal.test", "A", "--root", bad_root, "--root", good_root, "--verbose", "--retries=0", "--timeout=2000ms" },
        &stdout.writer,
        &stderr.writer,
    );
    try std.testing.expectEqual(@as(u8, 0), exit_code);
    try std.testing.expectEqual(@as(u32, 1), bad_state.hits.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), good_state.hits.load(.acquire));
    try std.testing.expect(bad_state.saw_rd_zero.load(.acquire));
    try std.testing.expect(good_state.saw_rd_zero.load(.acquire));

    const out = stdout.written();
    const expected_bootstrap = try std.testing.allocator.print("Bootstrap: 2 custom roots ({s}, {s})", .{ bad_root, good_root });
    defer std.testing.allocator.free(expected_bootstrap);
    try std.testing.expect(std.mem.find(u8, out, expected_bootstrap) != null);
    try std.testing.expect(std.mem.find(u8, out, "Custom roots\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "authoritative answer (AA)") != null);
    try std.testing.expect(std.mem.find(u8, out, "198.51.100.77") != null);

    // Single custom root omits redundant Custom roots list in -v; >3 roots summarizes preview with +N more.
    {
        var single_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer single_out.deinit();
        var single_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer single_err.deinit();
        const code = try qiz.app.run(
            io,
            std.testing.allocator,
            &.{ "trace", "internal.test", "A", "--root", good_root, "--verbose", "--retries=0", "--timeout=2000ms" },
            &single_out.writer,
            &single_err.writer,
        );
        try std.testing.expectEqual(@as(u8, 0), code);
        const expected_single = try std.testing.allocator.print("Bootstrap: custom root {s}\n", .{good_root});
        defer std.testing.allocator.free(expected_single);
        try std.testing.expect(std.mem.find(u8, single_out.written(), expected_single) != null);
        try std.testing.expect(std.mem.find(u8, single_out.written(), "Custom roots\n") == null);
    }
    {
        var many_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer many_out.deinit();
        var many_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer many_err.deinit();
        const code = try qiz.app.run(
            io,
            std.testing.allocator,
            &.{ "trace", "internal.test", "A", "--root", bad_root, "--root", bad_root, "--root", bad_root, "--root", good_root, "--retries=0", "--timeout=2000ms" },
            &many_out.writer,
            &many_err.writer,
        );
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expect(std.mem.find(u8, many_out.written(), "Bootstrap: 4 custom roots (") != null);
        try std.testing.expect(std.mem.find(u8, many_out.written(), ", +1 more)\n") != null);
    }
}

const StaticUdpServer = struct {
    sock: std.Io.net.Socket = undefined,
    port: u16 = 0,
    flags_hi: u8 = 0x84,
    flags_lo: u8 = 0x00,
    ancount: u16 = 0,
    nscount: u16 = 0,
    arcount: u16 = 0,
    sections: []const u8 = &.{},
    drop_first_n: u32 = 0,
    hits: std.atomic.Value(u32) = .init(0),
    task: ?net.Task = null,

    fn start(self: *StaticUdpServer) !void {
        self.sock = try net.bindUdp(0);
        errdefer self.sock.close(io);
        self.port = self.sock.address.getPort();
        self.task = try std.Io.concurrent(io, serve, .{self});
    }

    fn stopAndClose(self: *StaticUdpServer) void {
        net.stop(&self.task);
        self.sock.close(io);
    }

    fn serve(self: *StaticUdpServer) anyerror!void {
        while (true) {
            var req: [512]u8 = undefined;
            const msg = self.sock.receive(io, &req) catch |err| {
                if (net.isPeerGone(err)) continue;
                return err;
            };
            const hit = self.hits.fetchAdd(1, .monotonic) + 1;
            if (hit <= self.drop_first_n) continue;
            const resp = try buildCustomPacket(
                std.heap.page_allocator,
                msg.data,
                self.flags_hi,
                self.flags_lo,
                self.ancount,
                self.nscount,
                self.arcount,
                self.sections,
            );
            defer std.heap.page_allocator.free(resp);
            self.sock.send(io, &msg.from, resp) catch |err| {
                if (net.isPeerGone(err)) continue;
                return err;
            };
        }
    }
};

test "trace fails over on FORMERR and NOTIMP and exits non-zero on error status or timeout" {
    var formerr_srv: StaticUdpServer = .{ .flags_hi = 0x80, .flags_lo = 1 }; // FORMERR
    try formerr_srv.start();
    defer formerr_srv.stopAndClose();

    var notimp_srv: StaticUdpServer = .{ .flags_hi = 0x80, .flags_lo = 4 }; // NOTIMP
    try notimp_srv.start();
    defer notimp_srv.stopAndClose();

    var ok_sections: std.ArrayList(u8) = .empty;
    defer ok_sections.deinit(std.testing.allocator);
    try appendARr(&ok_sections, std.testing.allocator, "app.internal.test", 60, .{ 198, 51, 100, 88 });
    var ok_srv: StaticUdpServer = .{ .flags_hi = 0x84, .flags_lo = 0, .ancount = 1, .sections = ok_sections.items };
    try ok_srv.start();
    defer ok_srv.stopAndClose();

    const r1 = try std.testing.allocator.print("127.0.0.1:{d}", .{formerr_srv.port});
    defer std.testing.allocator.free(r1);
    const r2 = try std.testing.allocator.print("127.0.0.1:{d}", .{notimp_srv.port});
    defer std.testing.allocator.free(r2);
    const r3 = try std.testing.allocator.print("127.0.0.1:{d}", .{ok_srv.port});
    defer std.testing.allocator.free(r3);

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "app.internal.test", "A", "--root", r1, "--root", r2, "--root", r3, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expectEqual(@as(u32, 1), formerr_srv.hits.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), notimp_srv.hits.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), ok_srv.hits.load(.acquire));
        try std.testing.expect(std.mem.find(u8, stdout.written(), "198.51.100.88") != null);
    }

    // Only FORMERR root -> exits 1 with stopped status.
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "app.internal.test", "A", "--root", r1, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "Trace stopped: status FORMERR (1 queries)\n") != null);
    }

    // Silent server -> timeout exits 1.
    var silent_srv: StaticUdpServer = .{ .drop_first_n = 10 };
    try silent_srv.start();
    defer silent_srv.stopAndClose();
    const silent_root = try std.testing.allocator.print("127.0.0.1:{d}", .{silent_srv.port});
    defer std.testing.allocator.free(silent_root);
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "app.internal.test", "A", "--root", silent_root, "--retries=0", "--timeout=100ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "\nTrace stopped: timeout\n") != null);
    }
}

test "trace authoritative NXDOMAIN shows CNAME answers and SOA authority and exits 0" {
    var sections: std.ArrayList(u8) = .empty;
    defer sections.deinit(std.testing.allocator);
    try appendNameRr(&sections, std.testing.allocator, "alias.internal.test", 5, 300, "missing.internal.test");
    try appendSoaRr(&sections, std.testing.allocator, "internal.test", 3600, "ns1.internal.test", "hostmaster.internal.test");
    try appendTxtRr(&sections, std.testing.allocator, "internal.test", 300, "non-soa-authority");

    var auth_srv: StaticUdpServer = .{
        .flags_hi = 0x84, // QR=1, AA=1
        .flags_lo = 3, // NXDOMAIN
        .ancount = 1,
        .nscount = 2,
        .sections = sections.items,
    };
    try auth_srv.start();
    defer auth_srv.stopAndClose();
    const auth_root = try std.testing.allocator.print("127.0.0.1:{d}", .{auth_srv.port});
    defer std.testing.allocator.free(auth_root);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    const code = try qiz.app.run(io, std.testing.allocator, &.{
        "trace", "alias.internal.test", "A", "--root", auth_root, "--retries=0", "--timeout=1000ms",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    const out = stdout.written();
    try std.testing.expect(std.mem.find(u8, out, "Result: NXDOMAIN, authoritative (AA)\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "Answers (1)\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "missing.internal.test.") != null);
    try std.testing.expect(std.mem.find(u8, out, "Authority (1)\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "SOA") != null);
    try std.testing.expect(std.mem.find(u8, out, "non-soa-authority") == null);
    try std.testing.expect(std.mem.find(u8, out, "Trace complete: 1 queries, authoritative NXDOMAIN\n") != null);

    // Non-authoritative NXDOMAIN exits 1.
    var non_auth_srv: StaticUdpServer = .{
        .flags_hi = 0x80, // QR=1, AA=0
        .flags_lo = 3, // NXDOMAIN
        .ancount = 1,
        .nscount = 2,
        .sections = sections.items,
    };
    try non_auth_srv.start();
    defer non_auth_srv.stopAndClose();
    const non_auth_root = try std.testing.allocator.print("127.0.0.1:{d}", .{non_auth_srv.port});
    defer std.testing.allocator.free(non_auth_root);
    var non_auth_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer non_auth_out.deinit();
    var non_auth_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer non_auth_err.deinit();
    const non_auth_code = try qiz.app.run(io, std.testing.allocator, &.{
        "trace", "alias.internal.test", "A", "--root", non_auth_root, "--retries=0", "--timeout=1000ms",
    }, &non_auth_out.writer, &non_auth_err.writer);
    try std.testing.expectEqual(@as(u8, 1), non_auth_code);
    try std.testing.expect(std.mem.find(u8, non_auth_out.written(), "Trace stopped: status NXDOMAIN (1 queries)\n") != null);
}

test "trace authoritative NODATA displays only SOA from authority in default mode" {
    var sections: std.ArrayList(u8) = .empty;
    defer sections.deinit(std.testing.allocator);
    try appendSoaRr(&sections, std.testing.allocator, "internal.test", 3600, "ns1.internal.test", "hostmaster.internal.test");
    try appendTxtRr(&sections, std.testing.allocator, "internal.test", 300, "extra-authority-rr");

    var srv: StaticUdpServer = .{
        .flags_hi = 0x84, // QR=1, AA=1
        .flags_lo = 0,
        .ancount = 0,
        .nscount = 2,
        .sections = sections.items,
    };
    try srv.start();
    defer srv.stopAndClose();
    const root = try std.testing.allocator.print("127.0.0.1:{d}", .{srv.port});
    defer std.testing.allocator.free(root);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    const code = try qiz.app.run(io, std.testing.allocator, &.{
        "trace", "app.internal.test", "MX", "--root", root, "--retries=0", "--timeout=1000ms",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    const out = stdout.written();
    try std.testing.expect(std.mem.find(u8, out, "Result: NOERROR, authoritative NODATA (AA)\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "Authority (1)\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "ns1.internal.test.") != null);
    try std.testing.expect(std.mem.find(u8, out, "extra-authority-rr") == null);
    try std.testing.expect(std.mem.find(u8, out, "Trace complete: 1 queries, authoritative response\n") != null);
}

test "trace notes unfollowed cross-zone CNAME only when requested qtype is absent" {
    var cname_only: std.ArrayList(u8) = .empty;
    defer cname_only.deinit(std.testing.allocator);
    try appendNameRr(&cname_only, std.testing.allocator, "www.internal.test", 5, 300, "cdn.other.test");

    var cname_only_srv: StaticUdpServer = .{
        .flags_hi = 0x84,
        .flags_lo = 0,
        .ancount = 1,
        .sections = cname_only.items,
    };
    try cname_only_srv.start();
    defer cname_only_srv.stopAndClose();
    const cname_root = try std.testing.allocator.print("127.0.0.1:{d}", .{cname_only_srv.port});
    defer std.testing.allocator.free(cname_root);

    // Query A -> CNAME only: prints unfollowed note.
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "www.internal.test", "A", "--root", cname_root, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "   Note: CNAME target cdn.other.test. was not followed\n") != null);
    }

    // Query CNAME explicitly -> no unfollowed note.
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "www.internal.test", "CNAME", "--root", cname_root, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "was not followed") == null);
    }

    // Query A -> CNAME + A in same response: no unfollowed note.
    var cname_and_a: std.ArrayList(u8) = .empty;
    defer cname_and_a.deinit(std.testing.allocator);
    try appendNameRr(&cname_and_a, std.testing.allocator, "www.internal.test", 5, 300, "web.internal.test");
    try appendARr(&cname_and_a, std.testing.allocator, "web.internal.test", 300, .{ 198, 51, 100, 44 });
    var both_srv: StaticUdpServer = .{
        .flags_hi = 0x84,
        .flags_lo = 0,
        .ancount = 2,
        .sections = cname_and_a.items,
    };
    try both_srv.start();
    defer both_srv.stopAndClose();
    const both_root = try std.testing.allocator.print("127.0.0.1:{d}", .{both_srv.port});
    defer std.testing.allocator.free(both_root);
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "www.internal.test", "A", "--root", both_root, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "was not followed") == null);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "198.51.100.44") != null);
    }
}

test "trace handles non-authoritative answer with authority NS and non-authoritative CNAME referral" {
    // 1. Recursive/intercepted AA=0, RA=1 response containing both Answer A and cached Authority NS.
    var intercepted_sections: std.ArrayList(u8) = .empty;
    defer intercepted_sections.deinit(std.testing.allocator);
    try appendARr(&intercepted_sections, std.testing.allocator, "app.internal.test", 60, .{ 203, 0, 113, 10 });
    try appendNameRr(&intercepted_sections, std.testing.allocator, "internal.test", 2, 300, "ns1.internal.test");

    var intercepted_srv: StaticUdpServer = .{
        .flags_hi = 0x80, // QR=1, AA=0
        .flags_lo = 0x80, // RA=1, NOERROR
        .ancount = 1,
        .nscount = 1,
        .sections = intercepted_sections.items,
    };
    try intercepted_srv.start();
    defer intercepted_srv.stopAndClose();
    const intercepted_root = try std.testing.allocator.print("127.0.0.1:{d}", .{intercepted_srv.port});
    defer std.testing.allocator.free(intercepted_root);

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "app.internal.test", "A", "--root", intercepted_root, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);
        const out = stdout.written();
        try std.testing.expect(std.mem.find(u8, out, "Warning: non-authoritative response from delegated server\n") != null);
        try std.testing.expect(std.mem.find(u8, out, "203.0.113.10") != null);
        try std.testing.expect(std.mem.find(u8, out, "Trace stopped: non-authoritative answer; recursive resolver or DNS interception\n") != null);
    }

    // 2. Non-authoritative CNAME + cross-zone NS referral (AA=0, RA=0).
    var cname_ref_sections: std.ArrayList(u8) = .empty;
    defer cname_ref_sections.deinit(std.testing.allocator);
    try appendNameRr(&cname_ref_sections, std.testing.allocator, "alias.internal.test", 5, 300, "target.other.test");
    try appendNameRr(&cname_ref_sections, std.testing.allocator, "other.test", 2, 300, "ns1.other.test");

    var cname_ref_srv: StaticUdpServer = .{
        .flags_hi = 0x80, // QR=1, AA=0
        .flags_lo = 0x00, // RA=0, NOERROR
        .ancount = 1,
        .nscount = 1,
        .sections = cname_ref_sections.items,
    };
    try cname_ref_srv.start();
    defer cname_ref_srv.stopAndClose();
    const cname_ref_root = try std.testing.allocator.print("127.0.0.1:{d}", .{cname_ref_srv.port});
    defer std.testing.allocator.free(cname_ref_root);

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "alias.internal.test", "A", "--root", cname_ref_root, "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);
        const out = stdout.written();
        try std.testing.expect(std.mem.find(u8, out, "non-authoritative CNAME referral to other.test.\n") != null);
        try std.testing.expect(std.mem.find(u8, out, "   Note: CNAME target target.other.test. was not followed\n") != null);
        try std.testing.expect(std.mem.find(u8, out, "target.other.test.") != null);
        try std.testing.expect(std.mem.find(u8, out, "Trace stopped: non-authoritative CNAME referral (target not followed)\n") != null);
    }
}

test "trace reports UDP to TCP fallback, retries, and single blank line spacing" {
    // 1. Referral followed by max-queries stop checks single blank line separation and exit 1.
    var ref_sections: std.ArrayList(u8) = .empty;
    defer ref_sections.deinit(std.testing.allocator);
    try appendNameRr(&ref_sections, std.testing.allocator, "internal.test", 2, 300, "ns1.internal.test");
    try appendARr(&ref_sections, std.testing.allocator, "ns1.internal.test", 300, .{ 198, 51, 100, 53 });
    var ref_srv: StaticUdpServer = .{
        .flags_hi = 0x80,
        .flags_lo = 0x00,
        .ancount = 0,
        .nscount = 1,
        .arcount = 1,
        .sections = ref_sections.items,
    };
    try ref_srv.start();
    defer ref_srv.stopAndClose();
    const ref_root = try std.testing.allocator.print("127.0.0.1:{d}", .{ref_srv.port});
    defer std.testing.allocator.free(ref_root);
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const code = try qiz.app.run(io, std.testing.allocator, &.{
            "trace", "app.internal.test", "A", "--root", ref_root, "--max-queries=1", "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);
        const out = stdout.written();
        try std.testing.expect(std.mem.find(u8, out, "\n\n\n") == null);
        try std.testing.expect(std.mem.find(u8, out, "Next: ns1.internal.test [198.51.100.53]\n\nTrace stopped: max queries reached\n") != null);
    }

    // 2. UDP drop once (retry) -> TC=1 -> TCP fallback with verbose diagnostics.
    const pair = try net.bindUdpTcpPair();
    var udp_sock = pair.udp;
    var tcp_listener = pair.tcp;
    const bound_port = pair.port;
    defer udp_sock.close(io);
    defer tcp_listener.deinit(io);

    const UdpTruncServer = struct {
        sock: *std.Io.net.Socket,
        hits: std.atomic.Value(u32) = .init(0),
        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const hit = self.hits.fetchAdd(1, .monotonic) + 1;
                if (hit == 1) continue; // force 1 UDP retry before answering with TC=1
                const resp = try buildCustomPacket(std.heap.page_allocator, msg.data, 0x86, 0x00, 0, 0, 0, &.{}); // QR=1, AA=1, TC=1
                defer std.heap.page_allocator.free(resp);
                self.sock.send(io, &msg.from, resp) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };
    const TcpAuthServer = struct {
        listener: *std.Io.net.Server,
        fn serve(self: *@This()) anyerror!void {
            const stream = try self.listener.accept(io);
            defer stream.close(io);
            var len_buf: [2]u8 = undefined;
            try net.readAll(stream, &len_buf);
            const qlen = std.mem.readInt(u16, &len_buf, .big);
            const qbuf = try std.heap.page_allocator.alloc(u8, qlen);
            defer std.heap.page_allocator.free(qbuf);
            try net.readAll(stream, qbuf);
            var sec: std.ArrayList(u8) = .empty;
            defer sec.deinit(std.heap.page_allocator);
            try appendARr(&sec, std.heap.page_allocator, "app.internal.test", 60, .{ 198, 51, 100, 77 });
            const resp = try buildCustomPacket(std.heap.page_allocator, qbuf, 0x84, 0x00, 1, 0, 0, sec.items);
            defer std.heap.page_allocator.free(resp);
            var hdr: [2]u8 = undefined;
            std.mem.writeInt(u16, &hdr, @intCast(resp.len), .big);
            try net.writeAll(stream, &hdr);
            try net.writeAll(stream, resp);
        }
    };

    var udp_state: UdpTruncServer = .{ .sock = &udp_sock };
    var tcp_state: TcpAuthServer = .{ .listener = &tcp_listener };
    var udp_task: ?net.Task = try std.Io.concurrent(io, UdpTruncServer.serve, .{&udp_state});
    defer net.stop(&udp_task);
    var tcp_task: ?net.Task = try std.Io.concurrent(io, TcpAuthServer.serve, .{&tcp_state});
    defer net.stop(&tcp_task);

    const fallback_root = try std.testing.allocator.print("127.0.0.1:{d}", .{bound_port});
    defer std.testing.allocator.free(fallback_root);
    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    const code = try qiz.app.run(io, std.testing.allocator, &.{
        "trace", "app.internal.test", "A", "--root", fallback_root, "--verbose", "--retries=1", "--timeout=500ms",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    const out = stdout.written();
    try std.testing.expect(std.mem.find(u8, out, "Transport: UDP -> TCP\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "TCP fallback: yes\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "Retries: 1\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "Connect: ") != null);
    try std.testing.expect(std.mem.find(u8, out, "198.51.100.77") != null);
}

test "IterativeResolver fails over across roots and stops at parent on DS referral" {
    const a = std.testing.allocator;

    // 1. Failing root (SERVFAIL) -> healthy authoritative root
    var servfail_srv: StaticUdpServer = .{ .flags_hi = 0x80, .flags_lo = 2 };
    try servfail_srv.start();
    defer servfail_srv.stopAndClose();

    // Parent returns AA=0 with Authority NS for `child.test.` (non-authoritative referral to child itself).
    // For qtype == DS (43) on `child.test.`, IterativeResolver MUST NOT follow referral to `child.test.`!
    var ds_ref_sec: std.ArrayList(u8) = .empty;
    defer ds_ref_sec.deinit(a);
    try appendNameRr(&ds_ref_sec, a, "child.test", 2, 300, "ns1.child.test");
    try appendARr(&ds_ref_sec, a, "ns1.child.test", 300, .{ 198, 51, 100, 53 });
    var parent_srv: StaticUdpServer = .{
        .flags_hi = 0x80, // QR=1, AA=0
        .flags_lo = 0, // NOERROR
        .nscount = 1,
        .arcount = 1,
        .sections = ds_ref_sec.items,
    };
    try parent_srv.start();
    defer parent_srv.stopAndClose();

    const r_bad = try a.print("127.0.0.1:{d}", .{servfail_srv.port});
    defer a.free(r_bad);
    const r_ok = try a.print("127.0.0.1:{d}", .{parent_srv.port});
    defer a.free(r_ok);

    var opts = try qiz.cli.parse(a, &.{
        "verify", "--iterative", "--root", r_bad, "--root", r_ok, "child.test", "DS", "--retries=0", "--timeout=1000ms",
    });
    defer opts.deinit(a);

    var iter = try qiz.iterative.IterativeResolver.init(a, &opts);
    defer iter.deinit();

    var remaining: u32 = 10;
    const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromMilliseconds(5000), .clock = .awake });
    var budget: qiz.execute.Budget = .{
        .io = io,
        .remaining_requests = &remaining,
        .deadline = deadline,
    };

    var out = try iter.resolve(io, &opts, &budget, null, "child.test.", 43, false, null, null);
    defer out.deinit(a);

    try std.testing.expectEqual(@as(u32, 1), servfail_srv.hits.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), parent_srv.hits.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), budget.requests_sent);
    try std.testing.expectEqual(parent_srv.port, out.server_port);
}

test "trace --json outputs structured delegation hop, authoritative answers, and stop states" {
    const a = std.testing.allocator;

    // 1. Referral hop with NS + glue followed by max_queries_reached.
    {
        var ref_sections: std.ArrayList(u8) = .empty;
        defer ref_sections.deinit(a);
        try appendNameRr(&ref_sections, a, "internal.test", 2, 300, "ns1.internal.test");
        try appendNameRr(&ref_sections, a, "internal.test", 2, 300, "ns2.internal.test");
        try appendARr(&ref_sections, a, "ns1.internal.test", 300, .{ 198, 51, 100, 53 });
        var ref_srv: StaticUdpServer = .{
            .flags_hi = 0x80,
            .flags_lo = 0x00,
            .ancount = 0,
            .nscount = 2,
            .arcount = 1,
            .sections = ref_sections.items,
        };
        try ref_srv.start();
        defer ref_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{ref_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "app.internal.test", "A", "--root", root, "--max-queries=1", "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(false, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("max_queries_reached", obj.get("outcome").?.string);
        try std.testing.expectEqualStrings("max queries reached", obj.get("reason").?.string);
        try std.testing.expect(obj.get("error").? == .null);

        const query_obj = obj.get("query").?.object;
        try std.testing.expectEqualStrings("app.internal.test", query_obj.get("name").?.string);
        try std.testing.expectEqualStrings("A", query_obj.get("type").?.string);
        try std.testing.expectEqualStrings("IN", query_obj.get("class").?.string);
        const query_flags = query_obj.get("flags").?.object;
        try std.testing.expectEqual(false, query_flags.get("rd").?.bool);
        try std.testing.expectEqual(false, query_flags.get("cd").?.bool);
        try std.testing.expectEqual(false, query_flags.get("ad").?.bool);

        const bootstrap = obj.get("bootstrap").?.object;
        try std.testing.expectEqualStrings("custom_roots", bootstrap.get("mode").?.string);
        try std.testing.expectEqual(@as(i64, 1), bootstrap.get("server_count").?.integer);
        try std.testing.expectEqual(@as(i64, 1), bootstrap.get("address_count").?.integer);
        try std.testing.expectEqual(@as(usize, 1), bootstrap.get("servers").?.array.items.len);

        const hops = obj.get("hops").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), hops.len);
        const hop0 = hops[0].object;
        try std.testing.expectEqual(@as(i64, 1), hop0.get("step").?.integer);
        try std.testing.expectEqualStrings(".", hop0.get("zone").?.string);
        try std.testing.expectEqualStrings("127.0.0.1", hop0.get("server").?.object.get("address").?.string);
        try std.testing.expectEqual(@as(i64, ref_srv.port), hop0.get("server").?.object.get("port").?.integer);
        try std.testing.expectEqualStrings("udp", hop0.get("server").?.object.get("protocol").?.string);
        try std.testing.expectEqualStrings("referral", hop0.get("result").?.object.get("kind").?.string);
        try std.testing.expectEqual(false, hop0.get("result").?.object.get("authoritative").?.bool);

        const deleg = hop0.get("delegation").?.object;
        try std.testing.expectEqualStrings("internal.test.", deleg.get("zone").?.string);
        try std.testing.expectEqual(@as(usize, 2), deleg.get("ns_names").?.array.items.len);
        try std.testing.expectEqualStrings("ns1.internal.test", deleg.get("ns_names").?.array.items[0].string);
        try std.testing.expectEqualStrings("ns2.internal.test", deleg.get("ns_names").?.array.items[1].string);
        try std.testing.expectEqual(@as(usize, 1), deleg.get("addresses").?.array.items.len);
        const next_srv = deleg.get("next").?.object;
        try std.testing.expectEqualStrings("ns1.internal.test", next_srv.get("name").?.string);
        try std.testing.expectEqualStrings("198.51.100.53", next_srv.get("address").?.string);
        try std.testing.expectEqual(@as(i64, 53), next_srv.get("port").?.integer);
        try std.testing.expectEqual(false, deleg.get("resolved_via_system").?.bool);

        const resp = hop0.get("response").?.object;
        try std.testing.expectEqualStrings("NOERROR", resp.get("rcode").?.string);
        try std.testing.expectEqual(@as(i64, 0), resp.get("answer_count").?.integer);
        try std.testing.expectEqual(@as(usize, 2), resp.get("sections").?.object.get("authority").?.array.items.len);
        try std.testing.expectEqual(@as(usize, 1), resp.get("sections").?.object.get("additional").?.array.items.len);

        const stats = obj.get("stats").?.object;
        try std.testing.expectEqual(@as(i64, 1), stats.get("queries").?.integer);
        try std.testing.expectEqual(@as(i64, 1), stats.get("hops").?.integer);
    }

    // 2. Authoritative answer with unfollowed CNAME + authoritative NXDOMAIN.
    {
        var cname_sections: std.ArrayList(u8) = .empty;
        defer cname_sections.deinit(a);
        try appendNameRr(&cname_sections, a, "www.internal.test", 5, 300, "cdn.other.test");
        var cname_srv: StaticUdpServer = .{
            .flags_hi = 0x84,
            .flags_lo = 0,
            .ancount = 1,
            .sections = cname_sections.items,
        };
        try cname_srv.start();
        defer cname_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{cname_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "www.internal.test", "A", "--root", root, "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(true, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("authoritative_answer", obj.get("outcome").?.string);
        try std.testing.expect(obj.get("reason").? == .null);
        const hop0 = obj.get("hops").?.array.items[0].object;
        try std.testing.expectEqual(@as(i64, 1), hop0.get("response").?.object.get("answer_count").?.integer);
        try std.testing.expectEqualStrings("authoritative_answer", hop0.get("result").?.object.get("kind").?.string);
        try std.testing.expectEqualStrings("cdn.other.test", hop0.get("result").?.object.get("cname_not_followed").?.string);
    }

    // 3. Authoritative NXDOMAIN with SOA authority.
    {
        var nx_sections: std.ArrayList(u8) = .empty;
        defer nx_sections.deinit(a);
        try appendSoaRr(&nx_sections, a, "internal.test", 3600, "ns1.internal.test", "hostmaster.internal.test");
        var nx_srv: StaticUdpServer = .{
            .flags_hi = 0x84,
            .flags_lo = 3,
            .nscount = 1,
            .sections = nx_sections.items,
        };
        try nx_srv.start();
        defer nx_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{nx_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "missing.internal.test", "A", "--root", root, "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(true, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("authoritative_nxdomain", obj.get("outcome").?.string);
        const hop0 = obj.get("hops").?.array.items[0].object;
        try std.testing.expectEqualStrings("NXDOMAIN", hop0.get("response").?.object.get("rcode").?.string);
        try std.testing.expectEqual(@as(usize, 1), hop0.get("response").?.object.get("sections").?.object.get("authority").?.array.items.len);
    }

    // 4. Timeout before any hop succeeds produces valid JSON with error object and empty hops.
    {
        var silent_srv: StaticUdpServer = .{ .drop_first_n = 10 };
        try silent_srv.start();
        defer silent_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{silent_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "app.internal.test", "A", "--root", root, "--retries=0", "--timeout=100ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(false, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("timeout", obj.get("outcome").?.string);
        try std.testing.expectEqualStrings("timeout", obj.get("reason").?.string);
        try std.testing.expectEqualStrings("Timeout", obj.get("error").?.object.get("code").?.string);
        try std.testing.expectEqual(@as(usize, 0), obj.get("hops").?.array.items.len);
    }

    // 5. Non-authoritative CNAME referral and SERVFAIL error_rcode.
    {
        var cname_ref: std.ArrayList(u8) = .empty;
        defer cname_ref.deinit(a);
        try appendNameRr(&cname_ref, a, "alias.internal.test", 5, 300, "target.other.test");
        try appendNameRr(&cname_ref, a, "other.test", 2, 300, "ns1.other.test");
        var srv: StaticUdpServer = .{
            .flags_hi = 0x80,
            .flags_lo = 0x00,
            .ancount = 1,
            .nscount = 1,
            .sections = cname_ref.items,
        };
        try srv.start();
        defer srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "alias.internal.test", "A", "--root", root, "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(false, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("non_authoritative_cname_referral", obj.get("outcome").?.string);
        const hop0 = obj.get("hops").?.array.items[0].object;
        try std.testing.expectEqualStrings("target.other.test", hop0.get("result").?.object.get("cname_not_followed").?.string);
        try std.testing.expectEqualStrings("other.test.", hop0.get("delegation").?.object.get("zone").?.string);
        try std.testing.expect(hop0.get("delegation").?.object.get("next").? == .null);
    }

    // 6. --cd/--ad and --proxy are reflected in JSON output.
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "app.internal.test", "A", "--root", "127.0.0.1:1", "--cd", "--ad", "--proxy", "socks5://127.0.0.1:1", "--retries=0", "--timeout=100ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const qflags = obj.get("query").?.object.get("flags").?.object;
        try std.testing.expectEqual(false, qflags.get("rd").?.bool);
        try std.testing.expectEqual(true, qflags.get("cd").?.bool);
        try std.testing.expectEqual(true, qflags.get("ad").?.bool);
        const proxy = obj.get("proxy").?.object;
        try std.testing.expectEqualStrings("socks5", proxy.get("scheme").?.string);
        try std.testing.expectEqualStrings("127.0.0.1", proxy.get("address").?.string);
        try std.testing.expectEqual(@as(i64, 1), proxy.get("port").?.integer);
        try std.testing.expectEqual(false, proxy.get("auth").?.bool);
    }
}

test "trace --follow-cname restarts iterative trace and detects CNAME loops" {
    const a = std.testing.allocator;

    // 1. Cross-zone CNAME followed to an authoritative A answer.
    const DynamicCnameServer = struct {
        sock: std.Io.net.Socket = undefined,
        port: u16 = 0,
        task: ?net.Task = null,
        loop_mode: bool = false,

        fn start(self: *@This()) !void {
            self.sock = try net.bindUdp(0);
            self.port = self.sock.address.getPort();
            self.task = try std.Io.concurrent(io, serve, .{self});
        }

        fn stopAndClose(self: *@This()) void {
            net.stop(&self.task);
            self.sock.close(io);
        }

        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                if (msg.data.len < 12) continue;
                var qpos: usize = 12;
                var qbuf: [255]u8 = undefined;
                const qname = qiz.dns.reconstructNameInto(msg.data, &qpos, &qbuf) catch continue;
                if (qpos + 4 > msg.data.len) continue;
                const qend = qpos + 4;

                var resp: std.ArrayList(u8) = .empty;
                defer resp.deinit(std.heap.smp_allocator);
                try resp.appendSlice(std.heap.smp_allocator, msg.data[0..2]);
                try resp.appendSlice(std.heap.smp_allocator, &.{ 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0 });
                try resp.appendSlice(std.heap.smp_allocator, msg.data[12..qend]);

                if (std.ascii.eqlIgnoreCase(qname, "alias.example.test")) {
                    try appendNameRr(&resp, std.heap.smp_allocator, "alias.example.test", 5, 300, "target.other.test");
                } else if (self.loop_mode) {
                    try appendNameRr(&resp, std.heap.smp_allocator, "target.other.test", 5, 300, "alias.example.test");
                } else {
                    try appendARr(&resp, std.heap.smp_allocator, "target.other.test", 300, .{ 198, 51, 100, 99 });
                }

                self.sock.send(io, &msg.from, resp.items) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };

    var srv: DynamicCnameServer = .{};
    try srv.start();
    defer srv.stopAndClose();
    const root = try a.print("127.0.0.1:{d}", .{srv.port});
    defer a.free(root);

    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "alias.example.test", "A", "--root", root, "--follow-cname", "--retries=0", "--timeout=1000ms",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "Following CNAME target target.other.test.") != null);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "198.51.100.99") != null);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "Trace complete: 2 queries") != null);
    }

    // 1b. JSON mode reports cname_followed (not cname_not_followed) on the followed hop.
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "alias.example.test", "A", "--root", root, "--follow-cname", "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 0), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(true, obj.get("complete").?.bool);
        const hops = obj.get("hops").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), hops.len);
        const res0 = hops[0].object.get("result").?.object;
        try std.testing.expectEqualStrings("target.other.test", res0.get("cname_followed").?.string);
        try std.testing.expect(res0.get("cname_not_followed") == null);
    }

    // 2. CNAME loop is detected and terminates with exit code 1 and outcome cname_loop in JSON.
    srv.loop_mode = true;
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "alias.example.test", "A", "--root", root, "--follow-cname", "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try std.testing.expectEqual(false, obj.get("complete").?.bool);
        try std.testing.expectEqualStrings("cname_loop", obj.get("outcome").?.string);
    }
}

fn appendAaaaRr(out: *std.ArrayList(u8), allocator: std.mem.Allocator, owner: []const u8, ttl: u32, ip: [16]u8) !void {
    try appendRrHeader(out, allocator, owner, 28, ttl, 16);
    try out.appendSlice(allocator, &ip);
}

test "trace --bind IPv4 filters AAAA glue from referrals without -4" {
    const a = std.testing.allocator;
    var ref_sections: std.ArrayList(u8) = .empty;
    defer ref_sections.deinit(a);
    try appendNameRr(&ref_sections, a, "internal.test", 2, 300, "ns1.internal.test");
    try appendAaaaRr(&ref_sections, a, "ns1.internal.test", 300, .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 });
    try appendARr(&ref_sections, a, "ns1.internal.test", 300, .{ 198, 51, 100, 53 });

    var srv: StaticUdpServer = .{
        .flags_hi = 0x80,
        .flags_lo = 0x00,
        .nscount = 1,
        .arcount = 2,
        .sections = ref_sections.items,
    };
    try srv.start();
    defer srv.stopAndClose();
    const root = try a.print("127.0.0.1:{d}", .{srv.port});
    defer a.free(root);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();
    const code = try qiz.app.run(io, a, &.{
        "trace", "app.internal.test", "A", "--bind", "127.0.0.1", "--root", root, "--max-queries=1", "--retries=0", "--timeout=1000ms", "--json",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
    defer parsed.deinit();
    const deleg = parsed.value.object.get("hops").?.array.items[0].object.get("delegation").?.object;
    const addrs = deleg.get("addresses").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), addrs.len);
    try std.testing.expectEqualStrings("198.51.100.53", addrs[0].object.get("address").?.string);
}

test "trace pre-validates DNS name and padding errors with exit code 2 and empty stdout" {
    const a = std.testing.allocator;
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(io, a, &.{
            "trace", "example.com", "--padding", "1220", "--json",
        }, &stdout.writer, &stderr.writer));
        try std.testing.expectEqual(@as(usize, 0), stdout.written().len);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "PaddingTooLarge") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "see 'qiz trace -h'") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(io, a, &.{
            "trace", "bad..name", "--json",
        }, &stdout.writer, &stderr.writer));
        try std.testing.expectEqual(@as(usize, 0), stdout.written().len);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "InvalidDnsName") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(io, a, &.{"trace"}, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "missing query name") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "--file") == null);
    }
}

test "trace --max-queries counts retries strictly" {
    const a = std.testing.allocator;
    var silent_srv: StaticUdpServer = .{ .drop_first_n = 10 };
    try silent_srv.start();
    defer silent_srv.stopAndClose();
    const root = try a.print("127.0.0.1:{d}", .{silent_srv.port});
    defer a.free(root);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();
    const code = try qiz.app.run(io, a, &.{
        "trace", "app.internal.test", "A", "--root", root, "--max-queries=1", "--retries=3", "--timeout=100ms", "--json",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(u32, 1), silent_srv.hits.load(.acquire));

    const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("max_queries_reached", parsed.value.object.get("outcome").?.string);
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("stats").?.object.get("queries").?.integer);
}

test "trace classifies non-authoritative empty response as no_delegation and stops DS self-referral" {
    const a = std.testing.allocator;

    // 1. AA=0, AN=0, NS=0 -> no_delegation (not no_usable_glue).
    {
        var empty_srv: StaticUdpServer = .{ .flags_hi = 0x80, .flags_lo = 0x00 };
        try empty_srv.start();
        defer empty_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{empty_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "app.internal.test", "A", "--root", root, "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("no_delegation", parsed.value.object.get("outcome").?.string);
        try std.testing.expect(parsed.value.object.get("hops").?.array.items[0].object.get("delegation") == null);
    }

    // 2. DS query receiving AA=0 referral to qname itself stops instead of querying child zone.
    {
        var ds_ref_sec: std.ArrayList(u8) = .empty;
        defer ds_ref_sec.deinit(a);
        try appendNameRr(&ds_ref_sec, a, "child.test", 2, 300, "ns1.child.test");
        try appendARr(&ds_ref_sec, a, "ns1.child.test", 300, .{ 198, 51, 100, 53 });
        var ds_srv: StaticUdpServer = .{
            .flags_hi = 0x80,
            .flags_lo = 0x00,
            .nscount = 1,
            .arcount = 1,
            .sections = ds_ref_sec.items,
        };
        try ds_srv.start();
        defer ds_srv.stopAndClose();
        const root = try a.print("127.0.0.1:{d}", .{ds_srv.port});
        defer a.free(root);

        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        const code = try qiz.app.run(io, a, &.{
            "trace", "child.test", "DS", "--root", root, "--retries=0", "--timeout=1000ms", "--json",
        }, &stdout.writer, &stderr.writer);
        try std.testing.expectEqual(@as(u8, 1), code);

        const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("no_delegation_progress", parsed.value.object.get("outcome").?.string);
        try std.testing.expectEqual(@as(usize, 1), parsed.value.object.get("hops").?.array.items.len);
    }
}

test "trace --root resolves glueless NS via custom root and preserves session cookie and hop qname" {
    const a = std.testing.allocator;

    const GluelessAndCookieServer = struct {
        sock: std.Io.net.Socket = undefined,
        port: u16 = 0,
        task: ?net.Task = null,
        cookie1: [8]u8 = @splat(0),
        cookie2: [8]u8 = @splat(0),
        cookie_hits: std.atomic.Value(u32) = .init(0),

        fn start(self: *@This()) !void {
            self.sock = try net.bindUdp(0);
            self.port = self.sock.address.getPort();
            self.task = try std.Io.concurrent(io, serve, .{self});
        }

        fn stopAndClose(self: *@This()) void {
            net.stop(&self.task);
            self.sock.close(io);
        }

        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                if (msg.data.len < 12) continue;
                if (qiz.dns.edns.findOptionData(msg.data, .COOKIE) catch null) |cdata| {
                    if (cdata.len >= 8) {
                        const hit = self.cookie_hits.fetchAdd(1, .monotonic);
                        if (hit == 0) @memcpy(&self.cookie1, cdata[0..8]);
                        if (hit == 1) @memcpy(&self.cookie2, cdata[0..8]);
                    }
                }
                var qpos: usize = 12;
                var qbuf: [255]u8 = undefined;
                const qname = qiz.dns.reconstructNameInto(msg.data, &qpos, &qbuf) catch continue;
                if (qpos + 4 > msg.data.len) continue;
                const qend = qpos + 4;

                var resp: std.ArrayList(u8) = .empty;
                defer resp.deinit(std.heap.smp_allocator);
                try resp.appendSlice(std.heap.smp_allocator, msg.data[0..2]);

                if (std.ascii.eqlIgnoreCase(qname, "app.internal.test")) {
                    // Glueless referral to external NS.
                    try resp.appendSlice(std.heap.smp_allocator, &.{ 0x80, 0x00, 0, 1, 0, 0, 0, 1, 0, 0 });
                    try resp.appendSlice(std.heap.smp_allocator, msg.data[12..qend]);
                    try appendNameRr(&resp, std.heap.smp_allocator, "internal.test", 2, 300, "ns1.external.test");
                } else if (std.ascii.eqlIgnoreCase(qname, "ns1.external.test")) {
                    try resp.appendSlice(std.heap.smp_allocator, &.{ 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0 });
                    try resp.appendSlice(std.heap.smp_allocator, msg.data[12..qend]);
                    try appendARr(&resp, std.heap.smp_allocator, "ns1.external.test", 300, .{ 198, 51, 100, 66 });
                } else {
                    try resp.appendSlice(std.heap.smp_allocator, &.{ 0x84, 0x03, 0, 1, 0, 0, 0, 0, 0, 0 });
                    try resp.appendSlice(std.heap.smp_allocator, msg.data[12..qend]);
                }

                self.sock.send(io, &msg.from, resp.items) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };

    var srv: GluelessAndCookieServer = .{};
    try srv.start();
    defer srv.stopAndClose();
    const root = try a.print("127.0.0.1:{d}", .{srv.port});
    defer a.free(root);

    var stdout: std.Io.Writer.Allocating = .init(a);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(a);
    defer stderr.deinit();
    const code = try qiz.app.run(io, a, &.{
        "trace", "app.internal.test", "A", "--root", root, "-4", "--cookie", "--max-queries=2", "--retries=0", "--timeout=1000ms", "--json",
    }, &stdout.writer, &stderr.writer);
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(u32, 2), srv.cookie_hits.load(.acquire));
    try std.testing.expectEqualSlices(u8, &srv.cookie1, &srv.cookie2);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, stdout.written(), .{});
    defer parsed.deinit();
    const hop0 = parsed.value.object.get("hops").?.array.items[0].object;
    try std.testing.expectEqualStrings("app.internal.test", hop0.get("qname").?.string);
    const deleg = hop0.get("delegation").?.object;
    try std.testing.expectEqual(false, deleg.get("resolved_via_system").?.bool);
    try std.testing.expectEqualStrings("198.51.100.66", deleg.get("addresses").?.array.items[0].object.get("address").?.string);
}

test "NS address answers are restricted to the requested owner and type" {
    const a = std.testing.allocator;
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(a);
    try packet.appendSlice(a, "\x00\x01\x84\x00\x00\x00\x00\x03\x00\x00\x00\x00");
    try appendARr(&packet, a, "other.test", 30, .{ 192, 0, 2, 99 });
    try appendARr(&packet, a, "NS.test", 30, .{ 192, 0, 2, 1 });
    try appendAaaaRr(&packet, a, "ns.test", 30, @splat(0));
    var ips: std.ArrayList([]u8) = .empty;
    defer {
        for (ips.items) |ip| a.free(ip);
        ips.deinit(a);
    }
    try qiz.iterative.extractAnswerIps(a, packet.items, "ns.test.", 1, &ips);
    try std.testing.expectEqual(@as(usize, 1), ips.items.len);
    try std.testing.expectEqualStrings("192.0.2.1", ips.items[0]);
}

test "response classification distinguishes referrals and alias NODATA" {
    const a = std.testing.allocator;
    const query = "\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
    var records: std.ArrayList(u8) = .empty;
    defer records.deinit(a);
    try appendNameRr(&records, a, "a", 2, 10, "ns.test");
    const referral = try buildCustomPacket(a, query, 0x80, 0, 0, 1, 0, records.items);
    defer a.free(referral);
    try std.testing.expect(!(try qiz.dns.response_validation.validateAndParse(referral, query)).isNegative());
    records.clearRetainingCapacity();
    try appendNameRr(&records, a, "a", 5, 10, "b.test");
    try appendSoaRr(&records, a, "test", 10, "ns.test", "mail.test");
    const nodata = try buildCustomPacket(a, query, 0x84, 0, 1, 1, 0, records.items);
    defer a.free(nodata);
    try std.testing.expect((try qiz.dns.response_validation.validateAndParse(nodata, query)).isNegative());
}

fn runCheckWithAllocator(allocator: std.mem.Allocator, opts: *const qiz.options.Options) !void {
    var result = try qiz.check_query.run(io, allocator, opts);
    defer result.deinit(allocator);
}

test "check allocation failures release zone and joined worker results once" {
    var server: StaticUdpServer = .{};
    try server.start();
    defer server.stopAndClose();
    const a = std.testing.allocator;
    const root = try a.print("127.0.0.1:{d}", .{server.port});
    defer a.free(root);
    var opts = try qiz.cli.parse(a, &.{ "check", ".", "-R", root, "--no-tcp-check", "--no-edns-check" });
    defer opts.deinit(a);
    try qiz.validate.options(&opts);
    try std.testing.checkAllAllocationFailures(a, runCheckWithAllocator, .{&opts});
}

fn traceWithAllocator(allocator: std.mem.Allocator, opts: *const qiz.options.Options) !void {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    _ = try qiz.trace.run(io, allocator, opts, &out.writer);
}

test "trace releases the query packet exactly once on allocation failures" {
    var server: StaticUdpServer = .{};
    try server.start();
    defer server.stopAndClose();
    const a = std.testing.allocator;
    const root = try a.print("127.0.0.1:{d}", .{server.port});
    defer a.free(root);
    var opts = try qiz.cli.parse(a, &.{ "trace", "example.test", "-R", root, "--retries=0" });
    defer opts.deinit(a);
    try qiz.validate.options(&opts);
    try std.testing.checkAllAllocationFailures(a, traceWithAllocator, .{&opts});
}
