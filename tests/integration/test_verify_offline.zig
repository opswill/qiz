// Offline end-to-end integration tests for `qiz verify` binary against a local signed DNS hierarchy.
const std = @import("std");
const host = @import("host_io");
const net = @import("test_net");
const paths = @import("test_paths");

const io = std.testing.io;
const a = std.testing.allocator;
const Ed = std.crypto.sign.Ed25519;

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

fn countLabels(wire: []const u8) u8 {
    var n: u8 = 0;
    var p: usize = 0;
    while (p < wire.len and wire[p] != 0) {
        n += 1;
        p += 1 + wire[p];
    }
    return n;
}

fn computeKeyTag(rdata: []const u8) u16 {
    var ac: u32 = 0;
    for (rdata, 0..) |b, i| {
        if ((i & 1) == 1) ac += b else ac += @as(u32, b) << 8;
    }
    ac += (ac >> 16) & 0xffff;
    return @truncate(ac);
}

const SignedZone = struct {
    name_buf: [255]u8 = undefined,
    name_len: usize = 0,
    kp: Ed.KeyPair,
    dnskey_rdata: [36]u8,
    key_tag: u16,

    fn init(text: []const u8) !SignedZone {
        var z: SignedZone = .{
            .kp = Ed.KeyPair.generate(io),
            .dnskey_rdata = undefined,
            .key_tag = 0,
        };
        const w = try encodeWireName(text, &z.name_buf);
        z.name_len = w.len;
        std.mem.writeInt(u16, z.dnskey_rdata[0..2], 257, .big);
        z.dnskey_rdata[2] = 3;
        z.dnskey_rdata[3] = 15;
        @memcpy(z.dnskey_rdata[4..], &z.kp.public_key.toBytes());
        z.key_tag = computeKeyTag(&z.dnskey_rdata);
        return z;
    }

    fn wire(self: *const SignedZone) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    fn dsRdata(self: *const SignedZone, out: *[36]u8) []const u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(self.wire());
        h.update(&self.dnskey_rdata);
        var dig: [32]u8 = undefined;
        h.final(&dig);
        std.mem.writeInt(u16, out[0..2], self.key_tag, .big);
        out[2] = 15;
        out[3] = 2;
        @memcpy(out[4..36], &dig);
        return out[0..36];
    }

    fn dsRecordText(self: *const SignedZone, zone_text: []const u8) ![]u8 {
        var ds_buf: [36]u8 = undefined;
        const rd = self.dsRdata(&ds_buf);
        var out: std.Io.Writer.Allocating = .init(a);
        errdefer out.deinit();
        try out.writer.print("{s} IN DS {d} 15 2 ", .{ zone_text, self.key_tag });
        for (rd[4..]) |b| try out.writer.print("{x:0>2}", .{b});
        return out.toOwnedSlice();
    }

    fn signSingle(self: *const SignedZone, owner_wire: []const u8, rtype: u16, ttl: u32, inc: u32, exp: u32, rdata: []const u8) ![]u8 {
        const labels = countLabels(owner_wire);
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(a);

        try appendU16(&msg, rtype);
        try msg.append(a, 15);
        try msg.append(a, labels);
        try appendU32(&msg, ttl);
        try appendU32(&msg, exp);
        try appendU32(&msg, inc);
        try appendU16(&msg, self.key_tag);
        try msg.appendSlice(a, self.wire());
        const prefix_len = msg.items.len;

        try msg.appendSlice(a, owner_wire);
        try appendU16(&msg, rtype);
        try appendU16(&msg, 1);
        try appendU32(&msg, ttl);
        try appendU16(&msg, @intCast(rdata.len));
        try msg.appendSlice(a, rdata);

        const sig = (try self.kp.sign(msg.items, null)).toBytes();
        const out = try a.alloc(u8, prefix_len + sig.len);
        @memcpy(out[0..prefix_len], msg.items[0..prefix_len]);
        @memcpy(out[prefix_len..], &sig);
        return out;
    }
};

fn appendU16(out: *std.ArrayList(u8), v: u16) !void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    try out.appendSlice(a, &b);
}

fn appendU32(out: *std.ArrayList(u8), v: u32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try out.appendSlice(a, &b);
}

const RrSpec = struct {
    owner: []const u8,
    rtype: u16,
    ttl: u32 = 300,
    rdata: []const u8,
};

fn buildDnsReply(query: []const u8, rcode: u4, tc: bool, ans: []const RrSpec, auth: []const RrSpec, client_cookie: ?[8]u8) ![]u8 {
    if (query.len < 12) return error.PacketTooShort;
    var qend: usize = 12;
    while (qend < query.len and query[qend] != 0) : (qend += 1 + query[qend]) {}
    qend += 1 + 4;
    if (qend > query.len) return error.PacketTooShort;

    var pkt: std.ArrayList(u8) = .empty;
    errdefer pkt.deinit(a);
    try pkt.appendSlice(a, query[0..2]); // ID
    const req_flags = std.mem.readInt(u16, query[2..4], .big);
    const tc_bit: u16 = if (tc) 0x0200 else 0;
    // Mirror authoritative iterative queries (RD=0 -> AA=1, RD=0, RA=0) vs recursive queries (RD=1 -> RD=1, RA=1).
    const base_flags: u16 = if ((req_flags & 0x0100) == 0) 0x8400 else 0x8180;
    try appendU16(&pkt, base_flags | tc_bit | @as(u16, rcode));
    try appendU16(&pkt, 1);
    try appendU16(&pkt, if (tc) 0 else @intCast(ans.len));
    try appendU16(&pkt, if (tc) 0 else @intCast(auth.len));
    try appendU16(&pkt, if (tc) 0 else 1); // OPT
    try pkt.appendSlice(a, query[12..qend]);

    if (!tc) {
        for (ans) |rr| {
            try pkt.appendSlice(a, rr.owner);
            try appendU16(&pkt, rr.rtype);
            try appendU16(&pkt, 1);
            try appendU32(&pkt, rr.ttl);
            try appendU16(&pkt, @intCast(rr.rdata.len));
            try pkt.appendSlice(a, rr.rdata);
        }
        for (auth) |rr| {
            try pkt.appendSlice(a, rr.owner);
            try appendU16(&pkt, rr.rtype);
            try appendU16(&pkt, 1);
            try appendU32(&pkt, rr.ttl);
            try appendU16(&pkt, @intCast(rr.rdata.len));
            try pkt.appendSlice(a, rr.rdata);
        }
        // OPT with DO=1 (+ echoed cookie if query sent one)
        try pkt.append(a, 0);
        try appendU16(&pkt, 41);
        try appendU16(&pkt, 1232);
        try appendU32(&pkt, 0x0000_8000);
        if (client_cookie) |ck| {
            try appendU16(&pkt, 4 + 16);
            try appendU16(&pkt, 10); // COOKIE
            try appendU16(&pkt, 16);
            try pkt.appendSlice(a, &ck);
            const srv_cookie: [8]u8 = @splat(0x5a);
            try pkt.appendSlice(a, &srv_cookie);
        } else {
            try appendU16(&pkt, 0);
        }
    }

    return pkt.toOwnedSlice(a);
}

fn parseQuestionInfo(query: []const u8) !struct { name_wire: []const u8, qtype: u16, has_ecs: bool, cookie: ?[8]u8 } {
    if (query.len < 12) return error.PacketTooShort;
    var p: usize = 12;
    while (p < query.len and query[p] != 0) {
        const l = query[p];
        p += 1 + l;
    }
    if (p + 5 > query.len) return error.PacketTooShort;
    const name_wire = query[12 .. p + 1];
    const qtype = std.mem.readInt(u16, query[p + 1 ..][0..2], .big);
    p += 5;

    var has_ecs = false;
    var cookie: ?[8]u8 = null;
    const arcount = std.mem.readInt(u16, query[10..12], .big);
    for (0..arcount) |_| {
        while (p < query.len and query[p] != 0) : (p += 1 + query[p]) {}
        p += 1;
        if (p + 10 > query.len) break;
        const rt = std.mem.readInt(u16, query[p..][0..2], .big);
        const rdlen = std.mem.readInt(u16, query[p + 8 ..][0..2], .big);
        p += 10;
        if (p + rdlen > query.len) break;
        const rdata = query[p .. p + rdlen];
        p += rdlen;
        if (rt == 41) {
            var op: usize = 0;
            while (op + 4 <= rdata.len) {
                const code = std.mem.readInt(u16, rdata[op..][0..2], .big);
                const len = std.mem.readInt(u16, rdata[op + 2 ..][0..2], .big);
                op += 4;
                if (op + len > rdata.len) break;
                if (code == 8) has_ecs = true;
                if (code == 10 and len >= 8) cookie = rdata[op..][0..8].*;
                op += len;
            }
        }
    }
    return .{ .name_wire = name_wire, .qtype = qtype, .has_ecs = has_ecs, .cookie = cookie };
}

fn wireEqlIgnoreCase(x: []const u8, y: []const u8) bool {
    if (x.len != y.len) return false;
    for (x, y) |cx, cy| {
        if (std.ascii.toLower(cx) != std.ascii.toLower(cy)) return false;
    }
    return true;
}

fn makeNsecRdata(next_text: []const u8, types_list: []const u16) ![]u8 {
    var nbuf: [255]u8 = undefined;
    const nw = try encodeWireName(next_text, &nbuf);
    var map: [32]u8 = @splat(0);
    var max_byte: usize = 0;
    for (types_list) |t| {
        const bi: usize = @as(usize, @intCast(t & 0xff)) >> 3;
        map[bi] |= @as(u8, 0x80) >> @intCast(t & 7);
        if (bi + 1 > max_byte) max_byte = bi + 1;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, nw);
    try out.append(a, 0);
    try out.append(a, @intCast(max_byte));
    try out.appendSlice(a, map[0..max_byte]);
    return out.toOwnedSlice(a);
}

test "qiz verify end-to-end offline suite covers SECURE, NXDOMAIN, INSECURE, BOGUS, INDETERMINATE, TCP fallback, ECS/Cookie scoping, XML anchors, and exit codes 0/1/2" {
    const inc: u32 = 1700000000;
    const exp: u32 = 1900000000;

    const z_root = try SignedZone.init(".");
    const z_test = try SignedZone.init("test.");
    const z_signed = try SignedZone.init("signed.test.");
    const z_bogus = try SignedZone.init("bogus.test.");

    const root_anchor_str = try z_root.dsRecordText(".");
    defer a.free(root_anchor_str);

    // Pre-build signed payloads
    const root_dk_sig = try z_root.signSingle(z_root.wire(), 48, 300, inc, exp, &z_root.dnskey_rdata);
    defer a.free(root_dk_sig);
    var test_ds_buf: [36]u8 = undefined;
    const test_ds = z_test.dsRdata(&test_ds_buf);
    const test_ds_sig = try z_root.signSingle(z_test.wire(), 43, 300, inc, exp, test_ds);
    defer a.free(test_ds_sig);
    const test_dk_sig = try z_test.signSingle(z_test.wire(), 48, 300, inc, exp, &z_test.dnskey_rdata);
    defer a.free(test_dk_sig);

    var signed_ds_buf: [36]u8 = undefined;
    const signed_ds = z_signed.dsRdata(&signed_ds_buf);
    const signed_ds_sig = try z_test.signSingle(z_signed.wire(), 43, 300, inc, exp, signed_ds);
    defer a.free(signed_ds_sig);
    const signed_dk_sig = try z_signed.signSingle(z_signed.wire(), 48, 300, inc, exp, &z_signed.dnskey_rdata);
    defer a.free(signed_dk_sig);

    // bogus.test. has mismatched DS digest signed by test.
    var bogus_ds_buf: [36]u8 = undefined;
    _ = z_bogus.dsRdata(&bogus_ds_buf);
    bogus_ds_buf[10] ^= 0xff; // corrupt digest
    const bogus_ds_sig = try z_test.signSingle(z_bogus.wire(), 43, 300, inc, exp, &bogus_ds_buf);
    defer a.free(bogus_ds_sig);
    const bogus_dk_sig = try z_bogus.signSingle(z_bogus.wire(), 48, 300, inc, exp, &z_bogus.dnskey_rdata);
    defer a.free(bogus_dk_sig);

    // www.signed.test. A
    var www_buf: [255]u8 = undefined;
    const www_wire = try encodeWireName("www.signed.test.", &www_buf);
    const www_ip = [_]u8{ 198, 51, 100, 77 };
    const www_sig = try z_signed.signSingle(www_wire, 1, 300, inc, exp, &www_ip);
    defer a.free(www_sig);

    // tc.signed.test. A (forces UDP TC=1 -> TCP fallback)
    var tc_buf: [255]u8 = undefined;
    const tc_wire = try encodeWireName("tc.signed.test.", &tc_buf);
    const tc_ip = [_]u8{ 198, 51, 100, 88 };
    const tc_sig = try z_signed.signSingle(tc_wire, 1, 300, inc, exp, &tc_ip);
    defer a.free(tc_sig);

    // missing.signed.test. NXDOMAIN (NSEC proof)
    var miss_buf: [255]u8 = undefined;
    const miss_wire = try encodeWireName("missing.signed.test.", &miss_buf);
    const nx_n1 = try makeNsecRdata("a.signed.test.", &.{ 2, 6, 46, 47, 48 });
    defer a.free(nx_n1);
    const nx_n1_sig = try z_signed.signSingle(z_signed.wire(), 47, 300, inc, exp, nx_n1);
    defer a.free(nx_n1_sig);
    var a_owner_buf: [255]u8 = undefined;
    const a_owner_wire = try encodeWireName("a.signed.test.", &a_owner_buf);
    const nx_n2 = try makeNsecRdata("z.signed.test.", &.{ 1, 46, 47 });
    defer a.free(nx_n2);
    const nx_n2_sig = try z_signed.signSingle(a_owner_wire, 47, 300, inc, exp, nx_n2);
    defer a.free(nx_n2_sig);

    // unsigned.test. DS NODATA (unsigned delegation NSEC: NS without SOA/DS)
    var uns_buf: [255]u8 = undefined;
    const uns_wire = try encodeWireName("unsigned.test.", &uns_buf);
    var uns_host_buf: [255]u8 = undefined;
    const uns_host_wire = try encodeWireName("app.unsigned.test.", &uns_host_buf);
    const uns_nsec = try makeNsecRdata("z.test.", &.{ 2, 46, 47 });
    defer a.free(uns_nsec);
    const uns_nsec_sig = try z_test.signSingle(uns_wire, 47, 300, inc, exp, uns_nsec);
    defer a.free(uns_nsec_sig);

    // bad.bogus.test. A
    var bad_buf: [255]u8 = undefined;
    const bad_wire = try encodeWireName("bad.bogus.test.", &bad_buf);
    const bad_sig = try z_bogus.signSingle(bad_wire, 1, 300, inc, exp, &www_ip);
    defer a.free(bad_sig);

    const ServerState = struct {
        udp_sock: *std.Io.net.Socket,
        tcp_server: *std.Io.net.Server,
        z_root: *const SignedZone,
        z_test: *const SignedZone,
        z_signed: *const SignedZone,
        z_bogus: *const SignedZone,
        root_dk_sig: []const u8,
        test_ds: []const u8,
        test_ds_sig: []const u8,
        test_dk_sig: []const u8,
        signed_ds: []const u8,
        signed_ds_sig: []const u8,
        signed_dk_sig: []const u8,
        bogus_ds: []const u8,
        bogus_ds_sig: []const u8,
        bogus_dk_sig: []const u8,
        www_wire: []const u8,
        www_ip: [4]u8,
        www_sig: []const u8,
        tc_wire: []const u8,
        tc_ip: [4]u8,
        tc_sig: []const u8,
        miss_wire: []const u8,
        nx_n1: []const u8,
        nx_n1_sig: []const u8,
        a_owner_wire: []const u8,
        nx_n2: []const u8,
        nx_n2_sig: []const u8,
        uns_wire: []const u8,
        uns_host_wire: []const u8,
        uns_nsec: []const u8,
        uns_nsec_sig: []const u8,
        bad_wire: []const u8,
        bad_sig: []const u8,

        ecs_on_target: std.atomic.Value(u32) = .init(0),
        ecs_on_chain: std.atomic.Value(u32) = .init(0),
        cookie_mu: std.Io.Mutex = .init,
        cookie_queries: std.atomic.Value(u32) = .init(0),
        cookie_mismatches: std.atomic.Value(u32) = .init(0),
        cookie_seen: bool = false,
        first_cookie: [8]u8 = @splat(0),
        rd0_queries: std.atomic.Value(u32) = .init(0),
        rd0_cd_nonzero: std.atomic.Value(u32) = .init(0),

        fn respond(self: *@This(), req: []const u8, is_udp: bool) ![]u8 {
            const req_flags = std.mem.readInt(u16, req[2..4], .big);
            if ((req_flags & 0x0100) == 0) {
                _ = self.rd0_queries.fetchAdd(1, .monotonic);
                if ((req_flags & 0x0010) != 0) _ = self.rd0_cd_nonzero.fetchAdd(1, .monotonic);
            }
            const q = try parseQuestionInfo(req);
            if (q.has_ecs) {
                if (q.qtype == 43 or q.qtype == 48) {
                    _ = self.ecs_on_chain.fetchAdd(1, .monotonic);
                } else {
                    _ = self.ecs_on_target.fetchAdd(1, .monotonic);
                }
            }
            if (q.cookie) |ck| {
                self.cookie_mu.lockUncancelable(io);
                defer self.cookie_mu.unlock(io);
                _ = self.cookie_queries.fetchAdd(1, .monotonic);
                if (!self.cookie_seen) {
                    self.first_cookie = ck;
                    self.cookie_seen = true;
                } else if (!std.mem.eql(u8, &self.first_cookie, &ck)) {
                    _ = self.cookie_mismatches.fetchAdd(1, .monotonic);
                }
            }

            if (q.qtype == 48 and wireEqlIgnoreCase(q.name_wire, self.z_root.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_root.wire(), .rtype = 48, .rdata = &self.z_root.dnskey_rdata },
                    .{ .owner = self.z_root.wire(), .rtype = 46, .rdata = self.root_dk_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 43 and wireEqlIgnoreCase(q.name_wire, self.z_test.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_test.wire(), .rtype = 43, .rdata = self.test_ds },
                    .{ .owner = self.z_test.wire(), .rtype = 46, .rdata = self.test_ds_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 48 and wireEqlIgnoreCase(q.name_wire, self.z_test.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_test.wire(), .rtype = 48, .rdata = &self.z_test.dnskey_rdata },
                    .{ .owner = self.z_test.wire(), .rtype = 46, .rdata = self.test_dk_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 43 and wireEqlIgnoreCase(q.name_wire, self.z_signed.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_signed.wire(), .rtype = 43, .rdata = self.signed_ds },
                    .{ .owner = self.z_signed.wire(), .rtype = 46, .rdata = self.signed_ds_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 48 and wireEqlIgnoreCase(q.name_wire, self.z_signed.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_signed.wire(), .rtype = 48, .rdata = &self.z_signed.dnskey_rdata },
                    .{ .owner = self.z_signed.wire(), .rtype = 46, .rdata = self.signed_dk_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 43 and wireEqlIgnoreCase(q.name_wire, self.z_bogus.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_bogus.wire(), .rtype = 43, .rdata = self.bogus_ds },
                    .{ .owner = self.z_bogus.wire(), .rtype = 46, .rdata = self.bogus_ds_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 48 and wireEqlIgnoreCase(q.name_wire, self.z_bogus.wire())) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.z_bogus.wire(), .rtype = 48, .rdata = &self.z_bogus.dnskey_rdata },
                    .{ .owner = self.z_bogus.wire(), .rtype = 46, .rdata = self.bogus_dk_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 43 and wireEqlIgnoreCase(q.name_wire, self.uns_wire)) {
                return buildDnsReply(req, 0, false, &.{}, &.{
                    .{ .owner = self.uns_wire, .rtype = 47, .rdata = self.uns_nsec },
                    .{ .owner = self.uns_wire, .rtype = 46, .rdata = self.uns_nsec_sig },
                }, q.cookie);
            }
            if (q.qtype == 1 and wireEqlIgnoreCase(q.name_wire, self.www_wire)) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.www_wire, .rtype = 1, .rdata = &self.www_ip },
                    .{ .owner = self.www_wire, .rtype = 46, .rdata = self.www_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 1 and wireEqlIgnoreCase(q.name_wire, self.tc_wire)) {
                if (is_udp) return buildDnsReply(req, 0, true, &.{}, &.{}, q.cookie);
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.tc_wire, .rtype = 1, .rdata = &self.tc_ip },
                    .{ .owner = self.tc_wire, .rtype = 46, .rdata = self.tc_sig },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 1 and wireEqlIgnoreCase(q.name_wire, self.miss_wire)) {
                return buildDnsReply(req, 3, false, &.{}, &.{
                    .{ .owner = self.z_signed.wire(), .rtype = 47, .rdata = self.nx_n1 },
                    .{ .owner = self.z_signed.wire(), .rtype = 46, .rdata = self.nx_n1_sig },
                    .{ .owner = self.a_owner_wire, .rtype = 47, .rdata = self.nx_n2 },
                    .{ .owner = self.a_owner_wire, .rtype = 46, .rdata = self.nx_n2_sig },
                }, q.cookie);
            }
            if (q.qtype == 1 and wireEqlIgnoreCase(q.name_wire, self.uns_host_wire)) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.uns_host_wire, .rtype = 1, .rdata = &self.www_ip },
                }, &.{}, q.cookie);
            }
            if (q.qtype == 1 and wireEqlIgnoreCase(q.name_wire, self.bad_wire)) {
                return buildDnsReply(req, 0, false, &.{
                    .{ .owner = self.bad_wire, .rtype = 1, .rdata = &self.www_ip },
                    .{ .owner = self.bad_wire, .rtype = 46, .rdata = self.bad_sig },
                }, &.{}, q.cookie);
            }
            return buildDnsReply(req, 2, false, &.{}, &.{}, q.cookie); // SERVFAIL
        }

        fn serveUdp(self: *@This()) anyerror!void {
            while (true) {
                var req: [2048]u8 = undefined;
                const msg = self.udp_sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const resp = try self.respond(msg.data, true);
                defer a.free(resp);
                self.udp_sock.send(io, &msg.from, resp) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }

        fn serveTcp(self: *@This()) anyerror!void {
            while (true) {
                var stream = try self.tcp_server.accept(io);
                defer stream.close(io);
                var len_buf: [2]u8 = undefined;
                net.readAll(stream, &len_buf) catch continue;
                const req_len = std.mem.readInt(u16, &len_buf, .big);
                const req = a.alloc(u8, req_len) catch continue;
                defer a.free(req);
                net.readAll(stream, req) catch continue;
                const resp = self.respond(req, false) catch continue;
                defer a.free(resp);
                var out_len: [2]u8 = undefined;
                std.mem.writeInt(u16, &out_len, @intCast(resp.len), .big);
                net.writeAll(stream, &out_len) catch continue;
                net.writeAll(stream, resp) catch continue;
            }
        }
    };

    // Bind UDP and TCP on the same port so UDP TC=1 -> TCP fallback hits the same port.
    const pair = try net.bindUdpTcpPair();
    var tcp_srv = pair.tcp;
    var udp_sock = pair.udp;
    const port = pair.port;
    defer tcp_srv.deinit(io);
    defer udp_sock.close(io);

    var state = ServerState{
        .udp_sock = &udp_sock,
        .tcp_server = &tcp_srv,
        .z_root = &z_root,
        .z_test = &z_test,
        .z_signed = &z_signed,
        .z_bogus = &z_bogus,
        .root_dk_sig = root_dk_sig,
        .test_ds = test_ds,
        .test_ds_sig = test_ds_sig,
        .test_dk_sig = test_dk_sig,
        .signed_ds = signed_ds,
        .signed_ds_sig = signed_ds_sig,
        .signed_dk_sig = signed_dk_sig,
        .bogus_ds = &bogus_ds_buf,
        .bogus_ds_sig = bogus_ds_sig,
        .bogus_dk_sig = bogus_dk_sig,
        .www_wire = www_wire,
        .www_ip = www_ip,
        .www_sig = www_sig,
        .tc_wire = tc_wire,
        .tc_ip = tc_ip,
        .tc_sig = tc_sig,
        .miss_wire = miss_wire,
        .nx_n1 = nx_n1,
        .nx_n1_sig = nx_n1_sig,
        .a_owner_wire = a_owner_wire,
        .nx_n2 = nx_n2,
        .nx_n2_sig = nx_n2_sig,
        .uns_wire = uns_wire,
        .uns_host_wire = uns_host_wire,
        .uns_nsec = uns_nsec,
        .uns_nsec_sig = uns_nsec_sig,
        .bad_wire = bad_wire,
        .bad_sig = bad_sig,
    };

    var udp_task: ?net.Task = try std.Io.concurrent(io, ServerState.serveUdp, .{&state});
    defer net.stop(&udp_task);
    var tcp_task: ?net.Task = try std.Io.concurrent(io, ServerState.serveTcp, .{&state});
    defer net.stop(&tcp_task);

    const server_arg = try a.print("@127.0.0.1:{d}", .{port});
    defer a.free(server_arg);

    // 1. SECURE (NOERROR) + ECS scoping + Cookie session reuse + JSON Schema v1
    {
        const res = try runQiz(&.{
            "verify",
            server_arg,
            "www.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--ecs=203.0.113.0/24",
            "--cookie",
            "--json",
            "-v",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("SECURE", parsed.value.object.get("status").?.string);
        try std.testing.expectEqualStrings("NOERROR", parsed.value.object.get("response").?.object.get("rcode").?.string);
        try std.testing.expectEqualStrings("198.51.100.77", parsed.value.object.get("answer").?.array.items[0].object.get("data").?.string);
        try std.testing.expect(state.ecs_on_target.load(.monotonic) >= 1);
        try std.testing.expectEqual(@as(u32, 0), state.ecs_on_chain.load(.monotonic));
        try std.testing.expect(state.cookie_queries.load(.monotonic) >= 2);
        try std.testing.expectEqual(@as(u32, 0), state.cookie_mismatches.load(.monotonic));
    }

    {
        const before = state.ecs_on_target.load(.monotonic);
        const res = try runQiz(&.{ "verify", server_arg, "www.signed.test", "--no-default-anchors", "--trust-anchor", root_anchor_str, "--edns-option=8:00011800cb0071", "--retries=0" });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
        try std.testing.expect(state.ecs_on_target.load(.monotonic) > before);
        try std.testing.expectEqual(@as(u32, 0), state.ecs_on_chain.load(.monotonic));
    }

    // 2. UDP TC=1 -> automatic TCP fallback succeeds; --max-queries=1 stops BEFORE TCP fallback!
    {
        const ok = try runQiz(&.{
            "verify",
            server_arg,
            "tc.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(ok);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, ok.term);
        try std.testing.expect(std.mem.find(u8, ok.stdout, "-> SECURE (NOERROR)") != null);
        try std.testing.expect(std.mem.find(u8, ok.stdout, "198.51.100.88") != null);

        const limited = try runQiz(&.{
            "verify",
            server_arg,
            "tc.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--max-queries=1",
            "--json",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(limited);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, limited.term);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, limited.stdout, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("ERROR", parsed.value.object.get("status").?.string);
        try std.testing.expectEqualStrings("QUERY_LIMIT_EXCEEDED", parsed.value.object.get("reason").?.string);

        const no_fb = try runQiz(&.{
            "verify",
            server_arg,
            "tc.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--no-tcp-fallback",
            "--json",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(no_fb);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, no_fb.term);
        const no_fb_parsed = try std.json.parseFromSlice(std.json.Value, a, no_fb.stdout, .{});
        defer no_fb_parsed.deinit();
        const err_obj = no_fb_parsed.value.object.get("error").?.object;
        try std.testing.expect(std.mem.find(u8, err_obj.get("message").?.string, "truncated DNS response (TC=1)") != null);
    }

    // 3. SECURE (NXDOMAIN) -> exit code 0
    {
        const res = try runQiz(&.{
            "verify",
            server_arg,
            "missing.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stdout, "-> SECURE (NXDOMAIN)") != null);
        try std.testing.expect(std.mem.find(u8, res.stdout, "Proof: authenticated denial of existence (NSEC)") != null);
    }

    // 4. INSECURE (UNSIGNED_DELEGATION) -> exit code 0
    {
        const res = try runQiz(&.{
            "verify",
            server_arg,
            "app.unsigned.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--json",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("INSECURE", parsed.value.object.get("status").?.string);
        try std.testing.expectEqualStrings("UNSIGNED_DELEGATION", parsed.value.object.get("reason").?.string);
    }

    // 5. BOGUS (DS_MISMATCH) -> exit code 1
    {
        const res = try runQiz(&.{
            "verify",
            server_arg,
            "bad.bogus.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stdout, "-> BOGUS (NOERROR)") != null);
        try std.testing.expect(std.mem.find(u8, res.stdout, "Reason: DS_MISMATCH") != null);
    }

    // 6. --verify-time past expiration -> BOGUS (RRSIG_EXPIRED) + prints Query time & Verification time
    {
        const res = try runQiz(&.{
            "verify",
            server_arg,
            "www.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor",
            root_anchor_str,
            "--verify-time=2035-01-01T00:00:00Z",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stdout, "Reason: RRSIG_EXPIRED") != null);
        try std.testing.expect(std.mem.find(u8, res.stdout, "Query time: ") != null);
        try std.testing.expect(std.mem.find(u8, res.stdout, "Verification time: 2035-01-01T00:00:00Z") != null);
    }

    // 7. --trust-anchor-file with IANA XML (valid and expired -> INDETERMINATE)
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var ds_buf: [36]u8 = undefined;
        const rd = z_root.dsRdata(&ds_buf);
        var dig_hex: [64]u8 = undefined;
        const hex_chars = "0123456789ABCDEF";
        for (rd[4..], 0..) |b, idx| {
            dig_hex[idx * 2] = hex_chars[b >> 4];
            dig_hex[idx * 2 + 1] = hex_chars[b & 0x0f];
        }
        const xml_content = try a.print(
            \\<?xml version="1.0" encoding="UTF-8"?>
            \\<TrustAnchor id="mock">
            \\  <Zone>.</Zone>
            \\  <KeyDigest id="k1" validFrom="2020-01-01T00:00:00+00:00" validUntil="2025-01-01T00:00:00+00:00">
            \\    <KeyTag>{d}</KeyTag>
            \\    <Algorithm>15</Algorithm>
            \\    <DigestType>2</DigestType>
            \\    <Digest>{s}</Digest>
            \\  </KeyDigest>
            \\</TrustAnchor>
            \\
        , .{ z_root.key_tag, dig_hex });
        defer a.free(xml_content);
        try tmp.dir.writeFile(io, .{ .sub_path = "anchors.xml", .data = xml_content });
        const full_path = try tmp.dir.realPathFileAlloc(io, "anchors.xml", a);
        defer a.free(full_path);

        // At 2024-06-01 (inside XML validFrom..validUntil) -> SECURE
        const ok_xml = try runQiz(&.{
            "verify",
            server_arg,
            "www.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor-file",
            full_path,
            "--verify-time=2024-06-01T00:00:00Z",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(ok_xml);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, ok_xml.term);
        try std.testing.expect(std.mem.find(u8, ok_xml.stdout, "-> SECURE (NOERROR)") != null);

        // At 2026-06-01 (after XML validUntil) -> INDETERMINATE (NO_TRUST_ANCHOR), exit 1
        const exp_xml = try runQiz(&.{
            "verify",
            server_arg,
            "www.signed.test",
            "A",
            "--no-default-anchors",
            "--trust-anchor-file",
            full_path,
            "--verify-time=2026-06-01T00:00:00Z",
            "--json",
            "--retries=0",
            "--timeout=2000ms",
        });
        defer freeResult(exp_xml);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, exp_xml.term);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, exp_xml.stdout, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("INDETERMINATE", parsed.value.object.get("status").?.string);
        try std.testing.expectEqualStrings("NO_TRUST_ANCHOR", parsed.value.object.get("reason").?.string);
    }

    // 8. Phase 2: --iterative --root with BIND 9 trust-anchors file (SECURE, INSECURE, BOGUS) + RD=0/CD=0 verification
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var ds_buf: [36]u8 = undefined;
        const rd = z_root.dsRdata(&ds_buf);
        var dig_hex: [64]u8 = undefined;
        const hex_chars = "0123456789ABCDEF";
        for (rd[4..], 0..) |b, idx| {
            dig_hex[idx * 2] = hex_chars[b >> 4];
            dig_hex[idx * 2 + 1] = hex_chars[b & 0x0f];
        }
        const bind_content = try a.print(
            \\// Offline BIND 9 trust-anchors test file
            \\trust-anchors {{
            \\    "." initial-ds {d} 15 2 "{s}";
            \\}};
            \\
        , .{ z_root.key_tag, dig_hex });
        defer a.free(bind_content);
        try tmp.dir.writeFile(io, .{ .sub_path = "bind.anchors", .data = bind_content });
        const bind_path = try tmp.dir.realPathFileAlloc(io, "bind.anchors", a);
        defer a.free(bind_path);

        var root_arg_buf: [48]u8 = undefined;
        const root_arg = try std.fmt.bufPrint(&root_arg_buf, "127.0.0.1:{d}", .{port});

        // 8a. SECURE via --iterative --root + BIND trust-anchors file + JSON verbose
        {
            const before = state.ecs_on_target.load(.monotonic);
            const res = try runQiz(&.{
                "verify",
                "--iterative",
                "--root",
                root_arg,
                "www.signed.test",
                "A",
                "--no-default-anchors",
                "--trust-anchor-file",
                bind_path,
                "--edns-option=8:00011800cb0071",
                "--json",
                "-v",
                "--retries=0",
                "--timeout=2000ms",
            });
            defer freeResult(res);
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
            const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
            defer parsed.deinit();
            const obj = parsed.value.object;
            try std.testing.expect(state.ecs_on_target.load(.monotonic) > before);
            try std.testing.expectEqual(@as(u32, 0), state.ecs_on_chain.load(.monotonic));
            try std.testing.expectEqualStrings("SECURE", obj.get("status").?.string);
            try std.testing.expectEqualStrings("iterative", obj.get("validation").?.object.get("mode").?.string);
            const queries = obj.get("queries").?.array.items;
            try std.testing.expect(queries.len >= 4);
            try std.testing.expectEqualStrings("target", queries[0].object.get("stage").?.string);
            var saw_chain = false;
            for (queries) |q_val| {
                if (std.mem.eql(u8, q_val.object.get("stage").?.string, "chain")) saw_chain = true;
            }
            try std.testing.expect(saw_chain);
            try std.testing.expect(state.rd0_queries.load(.monotonic) >= 4);
            try std.testing.expectEqual(@as(u32, 0), state.rd0_cd_nonzero.load(.monotonic));
        }

        // 8b. INSECURE (unsigned delegation) via --iterative --root
        {
            const res = try runQiz(&.{
                "verify",
                "--iterative",
                "--root",
                root_arg,
                "app.unsigned.test",
                "A",
                "--no-default-anchors",
                "--trust-anchor-file",
                bind_path,
                "--retries=0",
                "--timeout=2000ms",
            });
            defer freeResult(res);
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
            try std.testing.expect(std.mem.find(u8, res.stdout, "-> INSECURE (NOERROR)") != null);
            try std.testing.expect(std.mem.find(u8, res.stdout, "Reason: UNSIGNED_DELEGATION") != null);
        }

        // 8c. BOGUS via --iterative --root -> exit 1
        {
            const res = try runQiz(&.{
                "verify",
                "--iterative",
                "--root",
                root_arg,
                "bad.bogus.test",
                "A",
                "--no-default-anchors",
                "--trust-anchor-file",
                bind_path,
                "--retries=0",
                "--timeout=2000ms",
            });
            defer freeResult(res);
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, res.term);
            try std.testing.expect(std.mem.find(u8, res.stdout, "-> BOGUS (NOERROR)") != null);
        }
    }

    // 9. Exit code 2 contract for invalid CLI/anchor arguments, iterative conflicts, and subcommand -V rejection
    var missing_tmp = std.testing.tmpDir(.{});
    defer missing_tmp.cleanup();
    const missing_dir = try missing_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(missing_dir);
    const missing_anchors = try std.Io.Dir.path.join(a, &.{ missing_dir, "missing-anchors.xml" });
    defer a.free(missing_anchors);

    const exit2_cases = [_][]const []const u8{
        &.{ "verify", server_arg, "www.signed.test", "--short" },
        &.{ "verify", server_arg, "www.signed.test", "--no-default-anchors" },
        &.{ "verify", server_arg, "www.signed.test", "--trust-anchor", "bad anchor syntax" },
        &.{ "verify", server_arg, "www.signed.test", "--trust-anchor-file", missing_anchors },
        &.{ "verify", server_arg, "www.signed.test", "--padding", "1200" },
        &.{ "verify", server_arg, "www.signed.test", "A", "CH" },
        &.{ "verify", "--iterative", server_arg, "www.signed.test" },
        &.{ "verify", "--iterative", "--doh", "www.signed.test" },
        &.{ "verify", "--root", "127.0.0.1:53", "www.signed.test" },
        &.{ "verify", "-V" },
        &.{ "trace", "-V" },
        &.{ "whois", "--version" },
        &.{ "bench", "-V" },
    };
    for (exit2_cases) |args| {
        const res = try runQiz(args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, res.term);
        try std.testing.expect(res.stderr.len > 0);
    }
}
