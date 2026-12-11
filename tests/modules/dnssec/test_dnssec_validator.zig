// Pure in-memory unit tests for the DNSSEC validation state machine and bounded session cache.
const std = @import("std");
const qiz = @import("qiz");

const dns = qiz.dns;
const canonical = qiz.dnssec.canonical;
const records = qiz.dnssec.records;
const anchors = qiz.dnssec.anchors;
const cache_mod = qiz.dnssec.cache;
const validator = qiz.dnssec.validator;
const types = qiz.dnssec_types;
const crypto = qiz.platform.dnssec_crypto;

const io = std.testing.io;
const a = std.testing.allocator;

const Ed = std.crypto.sign.Ed25519;

const MockZone = struct {
    name: canonical.WireName,
    kp: Ed.KeyPair,
    dnskey_rdata: [36]u8,
    key_tag: u16,

    fn init(zone_text: []const u8) !MockZone {
        const kp = Ed.KeyPair.generate(io);
        var rdata: [36]u8 = undefined;
        std.mem.writeInt(u16, rdata[0..2], 257, .big);
        rdata[2] = 3;
        rdata[3] = 15;
        @memcpy(rdata[4..], &kp.public_key.toBytes());
        return .{
            .name = try canonical.WireName.fromText(zone_text),
            .kp = kp,
            .dnskey_rdata = rdata,
            .key_tag = records.computeKeyTag(&rdata),
        };
    }

    fn makeDsRdata(self: *const MockZone, out: *[36]u8) []const u8 {
        var dig_buf: [48]u8 = undefined;
        const dig = crypto.computeDsDigest(.sha256, self.name.slice(), &self.dnskey_rdata, &dig_buf);
        std.mem.writeInt(u16, out[0..2], self.key_tag, .big);
        out[2] = 15;
        out[3] = 2;
        @memcpy(out[4..36], dig);
        return out[0..36];
    }

    fn signRrset(
        self: *const MockZone,
        owner: canonical.WireName,
        rtype: u16,
        ttl: u32,
        labels: u8,
        inception: u32,
        expiration: u32,
        rdatas: []const []const u8,
    ) ![]u8 {
        var sig_rec = records.Rrsig{
            .type_covered = rtype,
            .algorithm = 15,
            .labels = labels,
            .original_ttl = ttl,
            .expiration = expiration,
            .inception = inception,
            .key_tag = self.key_tag,
            .signer_name = self.name,
            .signature = &.{},
        };
        var prefix_buf: [18 + canonical.max_wire_name_len]u8 = undefined;
        const prefix = sig_rec.writeCanonicalPrefix(&prefix_buf);
        const signed = try canonical.buildRrsigSignedData(a, prefix, owner.slice(), rtype, 1, ttl, labels, rdatas);
        defer a.free(signed);
        const sig_bytes = (try self.kp.sign(signed, null)).toBytes();

        const out = try a.alloc(u8, prefix.len + sig_bytes.len);
        @memcpy(out[0..prefix.len], prefix);
        @memcpy(out[prefix.len..], &sig_bytes);
        return out;
    }
};

const RawRr = struct {
    owner: canonical.WireName,
    rtype: u16,
    ttl: u32 = 300,
    rdata: []const u8,
};

fn buildResponsePacket(
    qname: canonical.WireName,
    qtype: u16,
    rcode: u4,
    ans: []const RawRr,
    auth: []const RawRr,
    with_edns_do: bool,
) ![]u8 {
    var pkt: std.ArrayList(u8) = .empty;
    errdefer pkt.deinit(a);

    try appendU16(&pkt, 0x1234);
    const flags: u16 = 0x8180 | @as(u16, rcode);
    try appendU16(&pkt, flags);
    try appendU16(&pkt, 1);
    try appendU16(&pkt, @intCast(ans.len));
    try appendU16(&pkt, @intCast(auth.len));
    try appendU16(&pkt, if (with_edns_do) 1 else 0);

    try pkt.appendSlice(a, qname.slice());
    try appendU16(&pkt, qtype);
    try appendU16(&pkt, 1);

    for (ans) |rr| try appendRr(&pkt, rr);
    for (auth) |rr| try appendRr(&pkt, rr);

    if (with_edns_do) {
        try pkt.append(a, 0);
        try appendU16(&pkt, 41);
        try appendU16(&pkt, 1232);
        try appendU32(&pkt, 0x0000_8000); // DO=1
        try appendU16(&pkt, 0);
    }

    return pkt.toOwnedSlice(a);
}

fn appendRr(pkt: *std.ArrayList(u8), rr: RawRr) !void {
    try pkt.appendSlice(a, rr.owner.slice());
    try appendU16(pkt, rr.rtype);
    try appendU16(pkt, 1);
    try appendU32(pkt, rr.ttl);
    try appendU16(pkt, @intCast(rr.rdata.len));
    try pkt.appendSlice(a, rr.rdata);
}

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

fn makeNsecRdata(next_text: []const u8, types_list: []const u16) ![]u8 {
    const next = try canonical.WireName.fromText(next_text);
    var map: [32]u8 = @splat(0);
    var max_byte: usize = 0;
    for (types_list) |t| {
        const bi: usize = @as(usize, @intCast(t & 0xff)) >> 3;
        map[bi] |= @as(u8, 0x80) >> @intCast(t & 7);
        if (bi + 1 > max_byte) max_byte = bi + 1;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, next.slice());
    if (max_byte > 0) {
        try out.append(a, 0);
        try out.append(a, @intCast(max_byte));
        try out.appendSlice(a, map[0..max_byte]);
    }
    return out.toOwnedSlice(a);
}

const RouteEntry = struct {
    qname: []const u8,
    qtype: u16,
    packet: []u8,
};

const MockFetcher = struct {
    routes: std.ArrayList(RouteEntry) = .empty,
    calls: std.ArrayList(struct { qname: []u8, qtype: u16, purpose: validator.FetchPurpose }) = .empty,
    max_calls: ?usize = null,
    force_err: ?validator.FetchError = null,

    fn deinit(self: *MockFetcher) void {
        for (self.routes.items) |r| a.free(r.packet);
        self.routes.deinit(a);
        for (self.calls.items) |c| a.free(c.qname);
        self.calls.deinit(a);
    }

    fn addRoute(self: *MockFetcher, qname: []const u8, qtype: u16, pkt: []u8) !void {
        try self.routes.append(a, .{ .qname = qname, .qtype = qtype, .packet = pkt });
    }

    fn fetch(raw_ctx: *anyopaque, allocator: std.mem.Allocator, qname: []const u8, qtype: u16, purpose: validator.FetchPurpose) std.mem.Allocator.Error!validator.FetchResult {
        const self: *MockFetcher = @ptrCast(@alignCast(raw_ctx));
        if (self.max_calls) |limit| {
            if (self.calls.items.len >= limit) return .{ .err = .query_limit_exceeded };
        }
        const copy_name = try allocator.dupe(u8, qname);
        try self.calls.append(allocator, .{ .qname = copy_name, .qtype = qtype, .purpose = purpose });
        if (self.force_err) |fe| return .{ .err = fe };
        for (self.routes.items) |r| {
            if (r.qtype == qtype and std.ascii.eqlIgnoreCase(r.qname, qname)) {
                return .{ .response = try allocator.dupe(u8, r.packet) };
            }
        }
        return .{ .err = .upstream_error };
    }
};

fn addZoneDnskey(mf: *MockFetcher, fqdn_literal: []const u8, zone: *const MockZone, inc: u32, exp: u32) !void {
    const sig = try zone.signRrset(zone.name, 48, 300, canonical.rrsigLabelCount(zone.name.slice()), inc, exp, &.{&zone.dnskey_rdata});
    defer a.free(sig);
    const pkt = try buildResponsePacket(zone.name, 48, 0, &.{
        .{ .owner = zone.name, .rtype = 48, .rdata = &zone.dnskey_rdata },
        .{ .owner = zone.name, .rtype = 46, .rdata = sig },
    }, &.{}, true);
    try mf.addRoute(fqdn_literal, 48, pkt);
}

fn addSignedDs(mf: *MockFetcher, child_fqdn: []const u8, parent: *const MockZone, child: *const MockZone, inc: u32, exp: u32) !void {
    var ds_buf: [36]u8 = undefined;
    const ds_rdata = child.makeDsRdata(&ds_buf);
    const sig = try parent.signRrset(child.name, 43, 300, canonical.rrsigLabelCount(child.name.slice()), inc, exp, &.{ds_rdata});
    defer a.free(sig);
    const pkt = try buildResponsePacket(child.name, 43, 0, &.{
        .{ .owner = child.name, .rtype = 43, .rdata = ds_rdata },
        .{ .owner = child.name, .rtype = 46, .rdata = sig },
    }, &.{}, true);
    try mf.addRoute(child_fqdn, 43, pkt);
}

fn rootAnchorStore(root_zone: *const MockZone) !anchors.AnchorStore {
    var store: anchors.AnchorStore = .{};
    errdefer store.deinit(a);
    var dig_buf: [48]u8 = undefined;
    const dig = crypto.computeDsDigest(.sha256, root_zone.name.slice(), &root_zone.dnskey_rdata, &dig_buf);
    try store.appendUnique(a, .{
        .zone = canonical.WireName.root,
        .kind = .ds,
        .source = .inline_arg,
        .key_tag = root_zone.key_tag,
        .algorithm = 15,
        .digest_type = 2,
        .data = try a.dupe(u8, dig),
    });
    return store;
}

test "validator verifies multi-level SECURE chain, deep subdomain DS optimization, CNAME cross-zone, DNAME, Wildcard, NXDOMAIN, and Unsigned Delegation" {
    const inc: u32 = 1000;
    const exp: u32 = 5000;
    const now: i64 = 2000;

    const z_root = try MockZone.init(".");
    const z_test = try MockZone.init("test.");
    const z_signed = try MockZone.init("signed.test.");
    const z_dname = try MockZone.init("dname.test.");

    var store = try rootAnchorStore(&z_root);
    defer store.deinit(a);

    var mf: MockFetcher = .{};
    defer mf.deinit();

    try addZoneDnskey(&mf, ".", &z_root, inc, exp);
    try addSignedDs(&mf, "test.", &z_root, &z_test, inc, exp);
    try addZoneDnskey(&mf, "test.", &z_test, inc, exp);
    try addSignedDs(&mf, "signed.test.", &z_test, &z_signed, inc, exp);
    try addZoneDnskey(&mf, "signed.test.", &z_signed, inc, exp);
    try addSignedDs(&mf, "dname.test.", &z_test, &z_dname, inc, exp);
    try addZoneDnskey(&mf, "dname.test.", &z_dname, inc, exp);

    // Unsigned delegation at unsigned.test. (NS without SOA and without DS)
    {
        const u_owner = try canonical.WireName.fromText("unsigned.test.");
        const nsec_rd = try makeNsecRdata("z.test.", &.{ 2, 46, 47 });
        defer a.free(nsec_rd);
        const nsec_sig = try z_test.signRrset(u_owner, 47, 300, 2, inc, exp, &.{nsec_rd});
        defer a.free(nsec_sig);
        const pkt = try buildResponsePacket(u_owner, 43, 0, &.{}, &.{
            .{ .owner = u_owner, .rtype = 47, .rdata = nsec_rd },
            .{ .owner = u_owner, .rtype = 46, .rdata = nsec_sig },
        }, true);
        try mf.addRoute("unsigned.test.", 43, pkt);
    }

    // 1. Deep subdomain a.b.c.signed.test. A -> SECURE without querying c/b/a DS!
    {
        const deep = try canonical.WireName.fromText("a.b.c.signed.test.");
        const ip = [_]u8{ 198, 51, 100, 7 };
        const sig = try z_signed.signRrset(deep, 1, 300, 5, inc, exp, &.{&ip});
        defer a.free(sig);
        const pkt = try buildResponsePacket(deep, 1, 0, &.{
            .{ .owner = deep, .rtype = 1, .rdata = &ip },
            .{ .owner = deep, .rtype = 46, .rdata = sig },
        }, &.{}, true);
        try mf.addRoute("a.b.c.signed.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "a.b.c.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
        try std.testing.expectEqual(@as(usize, 1), res.answers.items.len);
        // Should only fetch: target A, . DNSKEY, test. DS, test. DNSKEY, signed.test. DS, signed.test. DNSKEY = 6 calls (no c/b/a DS!)
        try std.testing.expectEqual(@as(usize, 6), mf.calls.items.len);
    }

    // 2. Cross-zone CNAME: alias.signed.test. (SECURE) -> host.unsigned.test. (INSECURE) -> overall INSECURE with per-answer statuses!
    {
        const alias = try canonical.WireName.fromText("alias.signed.test.");
        const target = try canonical.WireName.fromText("host.unsigned.test.");
        const cn_sig = try z_signed.signRrset(alias, 5, 300, 3, inc, exp, &.{target.slice()});
        defer a.free(cn_sig);
        const ip = [_]u8{ 203, 0, 113, 9 };
        const pkt = try buildResponsePacket(alias, 1, 0, &.{
            .{ .owner = alias, .rtype = 5, .rdata = target.slice() },
            .{ .owner = alias, .rtype = 46, .rdata = cn_sig },
            .{ .owner = target, .rtype = 1, .rdata = &ip },
        }, &.{}, true);
        try mf.addRoute("alias.signed.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "alias.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.insecure, res.status);
        try std.testing.expectEqual(types.Reason.unsigned_delegation, res.reason.?);
        try std.testing.expectEqual(@as(usize, 2), res.answers.items.len);
        try std.testing.expectEqual(types.Status.secure, res.answers.items[0].status);
        try std.testing.expectEqual(types.Status.insecure, res.answers.items[1].status);
    }

    // 3. DNAME synthesis (RFC 6672): sub.dname.test. -> DNAME dname.test. -> signed.test., synthesized CNAME unsigned!
    {
        const q = try canonical.WireName.fromText("www.dname.test.");
        const synth_target = try canonical.WireName.fromText("www.signed.test.");
        const dn_sig = try z_dname.signRrset(z_dname.name, 39, 300, 2, inc, exp, &.{z_signed.name.slice()});
        defer a.free(dn_sig);
        const ip = [_]u8{ 192, 0, 2, 55 };
        const a_sig = try z_signed.signRrset(synth_target, 1, 300, 3, inc, exp, &.{&ip});
        defer a.free(a_sig);

        const pkt = try buildResponsePacket(q, 1, 0, &.{
            .{ .owner = z_dname.name, .rtype = 39, .rdata = z_signed.name.slice() },
            .{ .owner = z_dname.name, .rtype = 46, .rdata = dn_sig },
            .{ .owner = q, .rtype = 5, .rdata = synth_target.slice() }, // synthesized CNAME with NO RRSIG!
            .{ .owner = synth_target, .rtype = 1, .rdata = &ip },
            .{ .owner = synth_target, .rtype = 46, .rdata = a_sig },
        }, &.{}, true);
        try mf.addRoute("www.dname.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.dname.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(@as(usize, 3), res.answers.items.len);
    }

    // 4. Wildcard expansion + NSEC proof (labels=2 for *.signed.test.)
    {
        const wq = try canonical.WireName.fromText("foo.signed.test.");
        const ip = [_]u8{ 192, 0, 2, 88 };
        const wsig = try z_signed.signRrset(wq, 1, 300, 2, inc, exp, &.{&ip});
        defer a.free(wsig);
        const nsec_rd = try makeNsecRdata("z.signed.test.", &.{ 1, 46, 47 });
        defer a.free(nsec_rd);
        const nsec_owner = try canonical.WireName.fromText("a.signed.test.");
        const nsec_sig = try z_signed.signRrset(nsec_owner, 47, 300, 3, inc, exp, &.{nsec_rd});
        defer a.free(nsec_sig);

        const pkt = try buildResponsePacket(wq, 1, 0, &.{
            .{ .owner = wq, .rtype = 1, .rdata = &ip },
            .{ .owner = wq, .rtype = 46, .rdata = wsig },
        }, &.{
            .{ .owner = nsec_owner, .rtype = 47, .rdata = nsec_rd },
            .{ .owner = nsec_owner, .rtype = 46, .rdata = nsec_sig },
        }, true);
        try mf.addRoute("foo.signed.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "foo.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expect(res.proof != null);
    }

    // 5. Authenticated NXDOMAIN -> SECURE (NXDOMAIN), exit code 0!
    {
        const nx = try canonical.WireName.fromText("nope.signed.test.");
        const n1_rd = try makeNsecRdata("a.signed.test.", &.{ 2, 6, 46, 47, 48 }); // covers *.signed.test.
        defer a.free(n1_rd);
        const n1_sig = try z_signed.signRrset(z_signed.name, 47, 300, 2, inc, exp, &.{n1_rd});
        defer a.free(n1_sig);
        const n2_owner = try canonical.WireName.fromText("a.signed.test.");
        const n2_rd = try makeNsecRdata("z.signed.test.", &.{ 1, 46, 47 }); // covers nope.signed.test.
        defer a.free(n2_rd);
        const n2_sig = try z_signed.signRrset(n2_owner, 47, 300, 3, inc, exp, &.{n2_rd});
        defer a.free(n2_sig);

        const pkt = try buildResponsePacket(nx, 1, 3, &.{}, &.{
            .{ .owner = z_signed.name, .rtype = 47, .rdata = n1_rd },
            .{ .owner = z_signed.name, .rtype = 46, .rdata = n1_sig },
            .{ .owner = n2_owner, .rtype = 47, .rdata = n2_rd },
            .{ .owner = n2_owner, .rtype = 46, .rdata = n2_sig },
        }, true);
        try mf.addRoute("nope.signed.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "nope.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(types.ResponseKind.nxdomain, res.response_kind);
        try std.testing.expectEqual(@as(u16, 3), res.response_rcode.?);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
    }
}

test "validator enforces custom anchor no-fallback, qtype==DS parent rule, expired RRSIG, stripped DNSSEC, loop protection, and resource errors" {
    const inc: u32 = 1000;
    const exp: u32 = 5000;

    const z_root = try MockZone.init(".");
    const z_test = try MockZone.init("test.");
    const z_signed = try MockZone.init("signed.test.");

    var mf: MockFetcher = .{};
    defer mf.deinit();
    try addZoneDnskey(&mf, ".", &z_root, inc, exp);
    try addSignedDs(&mf, "test.", &z_root, &z_test, inc, exp);
    try addZoneDnskey(&mf, "test.", &z_test, inc, exp);
    try addSignedDs(&mf, "signed.test.", &z_test, &z_signed, inc, exp);
    try addZoneDnskey(&mf, "signed.test.", &z_signed, inc, exp);

    const host = try canonical.WireName.fromText("www.signed.test.");
    const ip = [_]u8{ 192, 0, 2, 1 };
    const sig = try z_signed.signRrset(host, 1, 300, 3, inc, exp, &.{&ip});
    defer a.free(sig);
    const pkt_ok = try buildResponsePacket(host, 1, 0, &.{
        .{ .owner = host, .rtype = 1, .rdata = &ip },
        .{ .owner = host, .rtype = 46, .rdata = sig },
    }, &.{}, true);
    try mf.addRoute("www.signed.test.", 1, pkt_ok);

    // 1. Bad custom anchor on signed.test. MUST return BOGUS (DS_MISMATCH) and NEVER fall back to valid root!
    {
        var store = try rootAnchorStore(&z_root);
        defer store.deinit(a);
        const wrong_digest = try a.alloc(u8, 32);
        @memset(wrong_digest, 0x42);
        try store.appendUnique(a, .{
            .zone = z_signed.name,
            .kind = .ds,
            .source = .inline_arg,
            .key_tag = z_signed.key_tag,
            .algorithm = 15,
            .digest_type = 2,
            .data = wrong_digest,
        });

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.bogus, res.status);
        try std.testing.expectEqual(types.Reason.ds_mismatch, res.reason.?);
        try std.testing.expectEqual(@as(u8, 1), res.exitCode());

        // Yet querying `signed.test. DS` MUST match parent anchor (root `.`), succeeding as SECURE!
        var ds_res: types.VerifyResult = .{};
        defer ds_res.deinit(a);
        try validator.validate(a, "signed.test.", 43, .{
            .anchor_store = &store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &ds_res);
        try std.testing.expectEqual(types.Status.secure, ds_res.status);
    }

    // 2. Direct DNSKEY trust anchor on signed.test. succeeds without querying root or test.!
    {
        var dnskey_store: anchors.AnchorStore = .{};
        defer dnskey_store.deinit(a);
        try dnskey_store.appendUnique(a, .{
            .zone = z_signed.name,
            .kind = .dnskey,
            .source = .inline_arg,
            .key_tag = z_signed.key_tag,
            .algorithm = 15,
            .data = try a.dupe(u8, &z_signed.dnskey_rdata),
        });
        const calls_before = mf.calls.items.len;
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.signed.test.", 1, .{
            .anchor_store = &dnskey_store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        // Only fetched www.signed.test. A + signed.test. DNSKEY = 2 calls!
        try std.testing.expectEqual(@as(usize, 2), mf.calls.items.len - calls_before);
    }

    // 3. Expired verification_time -> BOGUS (RRSIG_EXPIRED)
    {
        var store = try rootAnchorStore(&z_root);
        defer store.deinit(a);
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = 9000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.bogus, res.status);
        try std.testing.expectEqual(types.Reason.rrsig_expired, res.reason.?);
    }

    // 4. Stripped DNSSEC response (no RRSIG, no EDNS DO) on signed zone -> BOGUS (UPSTREAM_STRIPPED_DNSSEC)
    {
        const bare = try canonical.WireName.fromText("bare.signed.test.");
        const bare_pkt = try buildResponsePacket(bare, 1, 0, &.{
            .{ .owner = bare, .rtype = 1, .rdata = &ip },
        }, &.{}, false);
        try mf.addRoute("bare.signed.test.", 1, bare_pkt);
        // signed.test. proves bare.signed.test. is NOT delegated (same zone)
        const nsec_rd = try makeNsecRdata("z.signed.test.", &.{ 1, 46, 47 });
        defer a.free(nsec_rd);
        const nsec_sig = try z_signed.signRrset(bare, 47, 300, 3, inc, exp, &.{nsec_rd});
        defer a.free(nsec_sig);
        const ds_nodata = try buildResponsePacket(bare, 43, 0, &.{}, &.{
            .{ .owner = bare, .rtype = 47, .rdata = nsec_rd },
            .{ .owner = bare, .rtype = 46, .rdata = nsec_sig },
        }, true);
        try mf.addRoute("bare.signed.test.", 43, ds_nodata);

        var store = try rootAnchorStore(&z_root);
        defer store.deinit(a);
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "bare.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.bogus, res.status);
        try std.testing.expectEqual(types.Reason.upstream_stripped_dnssec, res.reason.?);
    }

    // 5. CNAME loop -> ERROR (CHAIN_LIMIT_EXCEEDED)
    {
        const l1 = try canonical.WireName.fromText("loop1.signed.test.");
        const l2 = try canonical.WireName.fromText("loop2.signed.test.");
        const s1 = try z_signed.signRrset(l1, 5, 300, 3, inc, exp, &.{l2.slice()});
        defer a.free(s1);
        const s2 = try z_signed.signRrset(l2, 5, 300, 3, inc, exp, &.{l1.slice()});
        defer a.free(s2);
        const loop_pkt = try buildResponsePacket(l1, 1, 0, &.{
            .{ .owner = l1, .rtype = 5, .rdata = l2.slice() },
            .{ .owner = l1, .rtype = 46, .rdata = s1 },
            .{ .owner = l2, .rtype = 5, .rdata = l1.slice() },
            .{ .owner = l2, .rtype = 46, .rdata = s2 },
        }, &.{}, true);
        try mf.addRoute("loop1.signed.test.", 1, loop_pkt);

        var store = try rootAnchorStore(&z_root);
        defer store.deinit(a);
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "loop1.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.@"error", res.status);
        try std.testing.expectEqual(types.Reason.chain_limit_exceeded, res.reason.?);
    }

    // 6. Empty anchor store -> INDETERMINATE (NO_TRUST_ANCHOR)
    {
        var empty_store: anchors.AnchorStore = .{};
        defer empty_store.deinit(a);
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.signed.test.", 1, .{
            .anchor_store = &empty_store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.indeterminate, res.status);
        try std.testing.expectEqual(types.Reason.no_trust_anchor, res.reason.?);
    }

    // 7. Query budget exceeded -> ERROR (QUERY_LIMIT_EXCEEDED)
    {
        var store = try rootAnchorStore(&z_root);
        defer store.deinit(a);
        mf.max_calls = mf.calls.items.len + 1;
        defer mf.max_calls = null;
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = 2000,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.@"error", res.status);
        try std.testing.expectEqual(types.Reason.query_limit_exceeded, res.reason.?);
    }
}

test "bounded session cache enforces entry, byte, and record limits" {
    var cache: cache_mod.SessionCache = .{};
    defer cache.deinit(a);

    var i: usize = 0;
    while (i < cache_mod.max_entries + 20) : (i += 1) {
        var name_buf: [64]u8 = undefined;
        const name_txt = try std.fmt.bufPrint(&name_buf, "n{d}.example.", .{i});
        const wname = try canonical.WireName.fromText(name_txt);
        try cache.putPacket(a, wname, 48, "123456789012", 1);
    }
    try std.testing.expect(cache.packets.items.len <= cache_mod.max_entries);
    try std.testing.expect(cache.total_bytes <= cache_mod.max_bytes);
    try std.testing.expect(cache.total_records <= cache_mod.max_records);
}

test "validator handles RFC 6840 unsupported DS short-circuit, ANY multi-RRset validation, and CNAME-to-DS parent anchor selection" {
    const inc: u32 = 1000;
    const exp: u32 = 5000;
    const now: i64 = 2000;

    const z_root = try MockZone.init(".");
    const z_test = try MockZone.init("test.");
    const z_signed = try MockZone.init("signed.test.");
    const z_child = try MockZone.init("child.signed.test.");

    var store = try rootAnchorStore(&z_root);
    defer store.deinit(a);

    var mf: MockFetcher = .{};
    defer mf.deinit();

    try addZoneDnskey(&mf, ".", &z_root, inc, exp);
    try addSignedDs(&mf, "test.", &z_root, &z_test, inc, exp);
    try addZoneDnskey(&mf, "test.", &z_test, inc, exp);
    try addSignedDs(&mf, "signed.test.", &z_test, &z_signed, inc, exp);
    try addZoneDnskey(&mf, "signed.test.", &z_signed, inc, exp);
    try addSignedDs(&mf, "child.signed.test.", &z_signed, &z_child, inc, exp);

    // 1. RFC 6840 §5.11: DS with only unsupported algorithm (alg 99) -> INSECURE without fetching child DNSKEY
    {
        const unsup_zone = try canonical.WireName.fromText("alg99.test.");
        var fake_ds: [36]u8 = @splat(0xaa);
        std.mem.writeInt(u16, fake_ds[0..2], 12345, .big);
        fake_ds[2] = 99; // unsupported algorithm
        fake_ds[3] = 2; // SHA-256
        const ds_sig = try z_test.signRrset(unsup_zone, 43, 300, 2, inc, exp, &.{&fake_ds});
        defer a.free(ds_sig);
        const ds_pkt = try buildResponsePacket(unsup_zone, 43, 0, &.{
            .{ .owner = unsup_zone, .rtype = 43, .rdata = &fake_ds },
            .{ .owner = unsup_zone, .rtype = 46, .rdata = ds_sig },
        }, &.{}, true);
        try mf.addRoute("alg99.test.", 43, ds_pkt);

        const host = try canonical.WireName.fromText("www.alg99.test.");
        const ip = [_]u8{ 192, 0, 2, 99 };
        const a_pkt = try buildResponsePacket(host, 1, 0, &.{
            .{ .owner = host, .rtype = 1, .rdata = &ip },
        }, &.{}, true);
        try mf.addRoute("www.alg99.test.", 1, a_pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "www.alg99.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.insecure, res.status);
        try std.testing.expectEqual(types.Reason.unsupported_algorithm, res.reason.?);
        // Ensure alg99.test. DNSKEY (48) was NEVER fetched!
        for (mf.calls.items) |call| {
            try std.testing.expect(!(call.qtype == 48 and std.ascii.eqlIgnoreCase(call.qname, "alg99.test.")));
        }
    }

    // 2. ANY (255) positive answer validates every distinct non-RRSIG RRset at current_name
    {
        const www = try canonical.WireName.fromText("any.signed.test.");
        const ip = [_]u8{ 192, 0, 2, 55 };
        const txt = "\x05hello";
        const a_sig = try z_signed.signRrset(www, 1, 300, 3, inc, exp, &.{&ip});
        defer a.free(a_sig);
        const txt_sig = try z_signed.signRrset(www, 16, 300, 3, inc, exp, &.{txt});
        defer a.free(txt_sig);
        const pkt = try buildResponsePacket(www, 255, 0, &.{
            .{ .owner = www, .rtype = 1, .rdata = &ip },
            .{ .owner = www, .rtype = 46, .rdata = a_sig },
            .{ .owner = www, .rtype = 16, .rdata = txt },
            .{ .owner = www, .rtype = 46, .rdata = txt_sig },
        }, &.{}, true);
        try mf.addRoute("any.signed.test.", 255, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "any.signed.test.", 255, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(types.ResponseKind.positive, res.response_kind);
        try std.testing.expectEqual(@as(usize, 2), res.answers.items.len);
    }

    // 3. CNAME -> qtype == DS (43) still validates target DS using parent zone anchor
    {
        const alias = try canonical.WireName.fromText("alias.signed.test.");
        const target = try canonical.WireName.fromText("child.signed.test.");
        const cname_sig = try z_signed.signRrset(alias, 5, 300, 3, inc, exp, &.{target.slice()});
        defer a.free(cname_sig);
        const cname_pkt = try buildResponsePacket(alias, 43, 0, &.{
            .{ .owner = alias, .rtype = 5, .rdata = target.slice() },
            .{ .owner = alias, .rtype = 46, .rdata = cname_sig },
        }, &.{}, true);
        try mf.addRoute("alias.signed.test.", 43, cname_pkt);

        // Configure a custom anchor directly at child.signed.test. AND at signed.test.
        // For qtype == DS on child.signed.test., validator must select parent anchor (signed.test.), NOT child.signed.test.!
        var custom_store: anchors.AnchorStore = .{};
        defer custom_store.deinit(a);
        var dig_s: [48]u8 = undefined;
        const d_signed = crypto.computeDsDigest(.sha256, z_signed.name.slice(), &z_signed.dnskey_rdata, &dig_s);
        try custom_store.appendUnique(a, .{
            .zone = z_signed.name,
            .kind = .ds,
            .source = .inline_arg,
            .key_tag = z_signed.key_tag,
            .algorithm = 15,
            .digest_type = 2,
            .data = try a.dupe(u8, d_signed),
        });
        var dig_c: [48]u8 = undefined;
        const d_child = crypto.computeDsDigest(.sha256, z_child.name.slice(), &z_child.dnskey_rdata, &dig_c);
        try custom_store.appendUnique(a, .{
            .zone = z_child.name,
            .kind = .ds,
            .source = .inline_arg,
            .key_tag = z_child.key_tag,
            .algorithm = 15,
            .digest_type = 2,
            .data = try a.dupe(u8, d_child),
        });

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "alias.signed.test.", 43, .{
            .anchor_store = &custom_store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(@as(usize, 2), res.answers.items.len);
        try std.testing.expectEqual(@as(u16, 5), res.answers.items[0].rtype);
        try std.testing.expectEqual(@as(u16, 43), res.answers.items[1].rtype);
    }

    // 4. Cross-zone CNAME with authoritative NS records in Authority MUST still issue follow-up query (iterative mode!)
    {
        const z_other = try MockZone.init("other.test.");
        try addSignedDs(&mf, "other.test.", &z_test, &z_other, inc, exp);
        try addZoneDnskey(&mf, "other.test.", &z_other, inc, exp);

        const src = try canonical.WireName.fromText("iter-alias.signed.test.");
        const dst = try canonical.WireName.fromText("target.other.test.");
        const ns_name = try canonical.WireName.fromText("ns1.signed.test.");
        const cname_sig = try z_signed.signRrset(src, 5, 300, 3, inc, exp, &.{dst.slice()});
        defer a.free(cname_sig);
        const cname_pkt = try buildResponsePacket(src, 1, 0, &.{
            .{ .owner = src, .rtype = 5, .rdata = dst.slice() },
            .{ .owner = src, .rtype = 46, .rdata = cname_sig },
        }, &.{
            // Authoritative server includes its own NS in Authority section!
            .{ .owner = z_signed.name, .rtype = 2, .rdata = ns_name.slice() },
        }, true);
        try mf.addRoute("iter-alias.signed.test.", 1, cname_pkt);

        const ip = [_]u8{ 198, 51, 100, 42 };
        const dst_sig = try z_other.signRrset(dst, 1, 300, 3, inc, exp, &.{&ip});
        defer a.free(dst_sig);
        const dst_pkt = try buildResponsePacket(dst, 1, 0, &.{
            .{ .owner = dst, .rtype = 1, .rdata = &ip },
            .{ .owner = dst, .rtype = 46, .rdata = dst_sig },
        }, &.{}, true);
        try mf.addRoute("target.other.test.", 1, dst_pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "iter-alias.signed.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.secure, res.status);
        try std.testing.expectEqual(@as(usize, 2), res.answers.items.len);
        try std.testing.expectEqual(@as(u16, 5), res.answers.items[0].rtype);
        try std.testing.expectEqual(@as(u16, 1), res.answers.items[1].rtype);
        // Verified RRSIG events include ISO-8601 UTC validity windows
        var saw_valid_window = false;
        for (res.events.items) |ev| {
            if (std.mem.find(u8, ev.message, "valid 1970-01-01T") != null) {
                saw_valid_window = true;
                break;
            }
        }
        try std.testing.expect(saw_valid_window);
    }

    // 5. DNAME with two conflicting CNAMEs must be rejected as BOGUS
    {
        const z_d = try MockZone.init("dconflict.test.");
        try addSignedDs(&mf, "dconflict.test.", &z_test, &z_d, inc, exp);
        try addZoneDnskey(&mf, "dconflict.test.", &z_d, inc, exp);

        const q = try canonical.WireName.fromText("x.dconflict.test.");
        const t1 = try canonical.WireName.fromText("x.signed.test.");
        const t2 = try canonical.WireName.fromText("evil.signed.test.");
        const dn_sig = try z_d.signRrset(z_d.name, 39, 300, 2, inc, exp, &.{z_signed.name.slice()});
        defer a.free(dn_sig);
        const pkt = try buildResponsePacket(q, 1, 0, &.{
            .{ .owner = z_d.name, .rtype = 39, .rdata = z_signed.name.slice() },
            .{ .owner = z_d.name, .rtype = 46, .rdata = dn_sig },
            .{ .owner = q, .rtype = 5, .rdata = t1.slice() },
            .{ .owner = q, .rtype = 5, .rdata = t2.slice() },
        }, &.{}, true);
        try mf.addRoute("x.dconflict.test.", 1, pkt);

        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "x.dconflict.test.", 1, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
        }, &res);
        try std.testing.expectEqual(types.Status.bogus, res.status);
    }

    // 6. Signature limit error from chain/rrsig populates error_detail for JSON/human consistency
    {
        var res: types.VerifyResult = .{};
        defer res.deinit(a);
        try validator.validate(a, "any.signed.test.", 255, .{
            .anchor_store = &store,
            .verification_time = now,
            .fetch_ctx = &mf,
            .fetch_fn = MockFetcher.fetch,
            .sig_limit = 1,
        }, &res);
        try std.testing.expectEqual(types.Status.@"error", res.status);
        try std.testing.expectEqual(types.Reason.signature_limit_exceeded, res.reason.?);
        try std.testing.expect(res.error_detail != null);
    }
}
