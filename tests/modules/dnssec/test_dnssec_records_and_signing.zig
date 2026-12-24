// Unit tests for DNSSEC records, trust anchors, DS matching, and RRSIG verification.
const std = @import("std");
const qiz = @import("qiz");

const canonical = qiz.dnssec.canonical;
const records = qiz.dnssec.records;
const anchors = qiz.dnssec.anchors;
const ds_mod = qiz.dnssec.ds;
const rrsig_mod = qiz.dnssec.rrsig;
const crypto = qiz.platform.dnssec_crypto;

const io = std.testing.io;
const a = std.testing.allocator;

test "RFC 1982 32-bit serial time arithmetic handles wraparound and verify-time formats" {
    // Wraparound across 0xFFFFFFFF -> 0x00000000
    try std.testing.expect(records.serialLessThan(0xffff_fff0, 0x0000_0010));
    try std.testing.expect(!records.serialLessThan(0x0000_0010, 0xffff_fff0));
    try std.testing.expectEqual(records.SigTimeStatus.valid, records.checkRrsigTime(0xffff_fff0, 0x0000_0020, 0x0000_0000_0000_0005));
    try std.testing.expectEqual(records.SigTimeStatus.not_yet_valid, records.checkRrsigTime(1000, 2000, 999));
    try std.testing.expectEqual(records.SigTimeStatus.valid, records.checkRrsigTime(1000, 2000, 1000));
    try std.testing.expectEqual(records.SigTimeStatus.valid, records.checkRrsigTime(1000, 2000, 2000));
    try std.testing.expectEqual(records.SigTimeStatus.expired, records.checkRrsigTime(1000, 2000, 2001));

    // Four --verify-time formats
    const base: i64 = 1796803200; // 2026-12-09T08:00:00Z
    try std.testing.expectEqual(base, try records.parseVerifyTime("2026-12-09T08:00:00Z", 0));
    try std.testing.expectEqual(base, try records.parseVerifyTime("20261209080000", 0));
    try std.testing.expectEqual(base, try records.parseVerifyTime("1796803200", 0));
    try std.testing.expectEqual(base + 24 * 3600, try records.parseVerifyTime("+24h", base));
    try std.testing.expectEqual(base - 2 * 3600, try records.parseVerifyTime("-2h", base));
    try std.testing.expectEqual(base + 7 * 86400, try records.parseVerifyTime("+7d", base));
    try std.testing.expectError(error.InvalidVerifyTime, records.parseVerifyTime("2026-02-30T00:00:00Z", base));
    try std.testing.expectError(error.InvalidVerifyTime, records.parseVerifyTime("+5w", base));

    var iso_buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("2026-12-09T08:00:00Z", records.formatIso8601Utc(base, &iso_buf));
}

test "type bitmap validation rejects malformed windows and trailing zero bytes" {
    // Window 0, len 1, bit 1 (A = type 1 -> 0x40)
    const valid_bm = [_]u8{ 0x00, 0x01, 0x40 };
    try std.testing.expect(records.isValidTypeBitmaps(&valid_bm));
    try std.testing.expect(records.typeBitmapContains(&valid_bm, 1));
    try std.testing.expect(!records.typeBitmapContains(&valid_bm, 28));

    // Trailing zero byte forbidden
    const trailing_zero = [_]u8{ 0x00, 0x02, 0x40, 0x00 };
    try std.testing.expect(!records.isValidTypeBitmaps(&trailing_zero));

    // Non-increasing window numbers forbidden
    const dup_window = [_]u8{ 0x00, 0x01, 0x40, 0x00, 0x01, 0x20 };
    try std.testing.expect(!records.isValidTypeBitmaps(&dup_window));
}

test "built-in root anchors, text DS/DNSKEY parsing, IANA XML parsing, and longest-suffix selection" {
    var store: anchors.AnchorStore = .{};
    defer store.deinit(a);
    try store.addBuiltinRootAnchors(a);
    try std.testing.expectEqual(@as(usize, 2), store.items.items.len);

    // At 2026-12-09 both KSK-2024 (38696) and KSK-2017 (20326) are active.
    const t_2026 = try records.parseIso8601Utc("2026-12-09T00:00:00Z");
    const example_wire = try canonical.WireName.fromText("example.com.");
    {
        const sel = try store.selectForTarget(a, example_wire.slice(), 1, t_2026);
        switch (sel) {
            .matched => |m| {
                var owned = m;
                defer owned.deinit(a);
                try std.testing.expectEqual(@as(usize, 2), owned.anchors.len);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // At 2027-02-01 only KSK-2024 (38696) remains active; KSK-2017 (20326) expired on 2027-01-11.
    const t_2027 = try records.parseIso8601Utc("2027-02-01T00:00:00Z");
    {
        const sel = try store.selectForTarget(a, example_wire.slice(), 1, t_2027);
        switch (sel) {
            .matched => |m| {
                var owned = m;
                defer owned.deinit(a);
                try std.testing.expectEqual(@as(usize, 1), owned.anchors.len);
                try std.testing.expectEqual(@as(u16, 38696), owned.anchors[0].key_tag);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // At 2010-01-01 neither root anchor is yet valid -> expired_only (INDETERMINATE).
    const t_2010 = try records.parseIso8601Utc("2010-01-01T00:00:00Z");
    {
        const sel = try store.selectForTarget(a, example_wire.slice(), 1, t_2010);
        try std.testing.expect(sel == .expired_only);
    }

    // Add a custom DS anchor for example.com.
    const custom_ds = try anchors.parseTextRecord(
        a,
        "example.com. 3600 IN DS 12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ; comment",
        .inline_arg,
    );
    try store.appendUnique(a, custom_ds);

    // Querying example.com. A selects example.com. anchor (longest suffix).
    {
        const sel = try store.selectForTarget(a, example_wire.slice(), 1, t_2026);
        switch (sel) {
            .matched => |m| {
                var owned = m;
                defer owned.deinit(a);
                try std.testing.expect(owned.zone.eql(&example_wire));
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // Querying example.com. DS (type 43) MUST select parent zone anchor (.), NOT example.com.!
    {
        const sel = try store.selectForTarget(a, example_wire.slice(), 43, t_2026);
        switch (sel) {
            .matched => |m| {
                var owned = m;
                defer owned.deinit(a);
                try std.testing.expect(owned.zone.isRoot());
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // Parse IANA XML with an expired subzone anchor -> must return expired_only and NOT fall back to root!
    const xml =
        \\<?xml version="1.0" encoding="UTF-8"?>
        \\<!-- test comment -->
        \\<TrustAnchor id="test" source="https://example.invalid/anchors.xml">
        \\  <Zone>expired.example.com.</Zone>
        \\  <KeyDigest id="old" validFrom="2020-01-01T00:00:00+00:00" validUntil="2025-01-01T00:00:00+00:00">
        \\    <KeyTag>54321</KeyTag>
        \\    <Algorithm>13</Algorithm>
        \\    <DigestType>2</DigestType>
        \\    <Digest>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Digest>
        \\  </KeyDigest>
        \\</TrustAnchor>
    ;
    try std.testing.expectEqual(@as(usize, 1), try anchors.parseFileBytes(a, xml, &store));
    const sub_wire = try canonical.WireName.fromText("www.expired.example.com.");
    const expired_sel = try store.selectForTarget(a, sub_wire.slice(), 1, t_2026);
    try std.testing.expect(expired_sel == .expired_only);

    // DNSKEY text anchor parsing
    var dnskey_store: anchors.AnchorStore = .{};
    defer dnskey_store.deinit(a);
    const dnskey_txt =
        \\# comment line
        \\sub.example. 300 IN DNSKEY (
        \\  257 3 15
        \\  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        \\)
    ;
    try std.testing.expectEqual(@as(usize, 1), try anchors.parseFileBytes(a, dnskey_txt, &dnskey_store));
    try std.testing.expectEqual(anchors.AnchorKind.dnskey, dnskey_store.items.items[0].kind);
    try std.testing.expectEqual(@as(usize, 36), dnskey_store.items.items[0].data.len);

    // Non-IN class rejected
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseTextRecord(
        a,
        "example.com. 300 CH DS 12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .inline_arg,
    ));

    // Unusable DNSKEY anchors (wrong protocol, missing ZONE flag, or REVOKED flag) rejected at parse time
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseTextRecord(
        a,
        "sub.example. 300 IN DNSKEY 257 2 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        .inline_arg,
    ));
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseTextRecord(
        a,
        "sub.example. 300 IN DNSKEY 1 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        .inline_arg,
    ));
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseTextRecord(
        a,
        "sub.example. 300 IN DNSKEY 385 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        .inline_arg,
    ));

    // Explicit user anchor overrides built-in root anchor metadata (including validUntil)
    var override_store: anchors.AnchorStore = .{};
    defer override_store.deinit(a);
    try override_store.addBuiltinRootAnchors(a);
    const manual_2017 = try anchors.parseTextRecord(
        a,
        ". DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        .inline_arg,
    );
    try override_store.appendUnique(a, manual_2017);
    const future_sel = try override_store.selectForTarget(a, canonical.WireName.root.slice(), 1, 1830297600); // 2028-01-01T00:00:00Z
    switch (future_sel) {
        .matched => |sel| {
            var owned = sel;
            defer owned.deinit(a);
            var found_2017 = false;
            for (owned.anchors) |ta| {
                if (ta.key_tag == 20326) {
                    found_2017 = true;
                    try std.testing.expectEqual(anchors.AnchorSource.inline_arg, ta.source);
                    try std.testing.expect(ta.valid_until == null);
                }
            }
            try std.testing.expect(found_2017);
        },
        else => return error.TestUnexpectedResult,
    }

    // BIND 9 trust-anchors block parsing (initial-ds, static-ds, initial-key, static-key, comments)
    var bind_store: anchors.AnchorStore = .{};
    defer bind_store.deinit(a);
    const bind_cfg =
        \\/* BIND 9 trust-anchors example */
        \\// line comment
        \\# hash comment
        \\trust-anchors {
        \\    "." initial-ds 38696 8 2 "683D2D0ACB8C9B712A1948B27F741219 298D0A450D612C483AF444A4C0FB2B16";
        \\    "example.com." static-key 257 3 15 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        \\};
    ;
    try std.testing.expectEqual(@as(usize, 2), try anchors.parseFileBytes(a, bind_cfg, &bind_store));
    try std.testing.expectEqual(anchors.AnchorKind.ds, bind_store.items.items[0].kind);
    try std.testing.expectEqual(@as(u16, 38696), bind_store.items.items[0].key_tag);
    try std.testing.expectEqual(anchors.AnchorKind.dnskey, bind_store.items.items[1].kind);
    try std.testing.expectEqual(@as(u8, 15), bind_store.items.items[1].algorithm);

    // Malformed BIND trust-anchors rejected
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseFileBytes(a, "trust-anchors { \".\" unknown-kind 1 8 2 \"aa\"; };", &bind_store));
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseFileBytes(a, "trust-anchors { };", &bind_store));
    try std.testing.expectError(error.InvalidTrustAnchor, anchors.parseFileBytes(a, "/* unclosed comment\ntrust-anchors {}", &bind_store));
}

test "DS matching enforces RFC 4509 SHA-1 downgrade protection and RFC 6840 §5.11 unknown algorithm rules" {
    const zone = try canonical.WireName.fromText("example.com.");
    const Ed = std.crypto.sign.Ed25519;
    const kp = Ed.KeyPair.generate(io);
    const pk_bytes = kp.public_key.toBytes();

    var key_rdata: [36]u8 = undefined;
    std.mem.writeInt(u16, key_rdata[0..2], 257, .big);
    key_rdata[2] = 3;
    key_rdata[3] = 15;
    @memcpy(key_rdata[4..], &pk_bytes);
    const key = try records.Dnskey.parse(&key_rdata);

    var sha1_buf: [48]u8 = undefined;
    var sha256_buf: [48]u8 = undefined;
    const sha1_dig = crypto.computeDsDigest(.sha1, zone.slice(), &key_rdata, &sha1_buf);
    const sha256_dig = crypto.computeDsDigest(.sha256, zone.slice(), &key_rdata, &sha256_buf);

    // 1. Valid SHA-1 alone succeeds
    const ds_sha1 = records.Ds{ .key_tag = key.key_tag, .algorithm = 15, .digest_type = 1, .digest = sha1_dig };
    try std.testing.expect(ds_mod.matchDsToDnskeys(zone.slice(), &.{ds_sha1}, &.{key}, null) == .matched);

    // 2. RFC 4509: SHA-1 matches, but a SHA-256 DS is also present with a mismatched digest -> MUST ignore SHA-1 and fail!
    var bad_sha256: [32]u8 = @splat(0xbb);
    const ds_bad_sha256 = records.Ds{ .key_tag = key.key_tag, .algorithm = 15, .digest_type = 2, .digest = &bad_sha256 };
    try std.testing.expectEqual(
        ds_mod.DsMatchOutcome.mismatch,
        ds_mod.matchDsToDnskeys(zone.slice(), &.{ ds_sha1, ds_bad_sha256 }, &.{key}, null),
    );

    // 3. Valid SHA-256 succeeds
    const ds_sha256 = records.Ds{ .key_tag = key.key_tag, .algorithm = 15, .digest_type = 2, .digest = sha256_dig };
    var mask = [_]bool{false};
    try std.testing.expect(ds_mod.matchDsToDnskeys(zone.slice(), &.{ ds_sha1, ds_sha256 }, &.{key}, &mask) == .matched);
    try std.testing.expect(mask[0]);

    // 4. RFC 6840 §5.11: All DS records use unsupported algorithm (e.g. alg 16 Ed448) -> unsupported_algorithm (INSECURE)
    const ds_ed448 = records.Ds{ .key_tag = 1111, .algorithm = 16, .digest_type = 2, .digest = sha256_dig };
    try std.testing.expectEqual(
        ds_mod.DsMatchOutcome.unsupported_algorithm,
        ds_mod.matchDsToDnskeys(zone.slice(), &.{ds_ed448}, &.{key}, null),
    );

    // 5. Revoked DNSKEY must never match DS
    var revoked_rdata = key_rdata;
    std.mem.writeInt(u16, revoked_rdata[0..2], 257 | records.dnskey_flag_revoke, .big);
    const revoked_key = try records.Dnskey.parse(&revoked_rdata);
    var rev_dig_buf: [48]u8 = undefined;
    const rev_dig = crypto.computeDsDigest(.sha256, zone.slice(), &revoked_rdata, &rev_dig_buf);
    const ds_rev = records.Ds{ .key_tag = revoked_key.key_tag, .algorithm = 15, .digest_type = 2, .digest = rev_dig };
    try std.testing.expectEqual(
        ds_mod.DsMatchOutcome.mismatch,
        ds_mod.matchDsToDnskeys(zone.slice(), &.{ds_rev}, &.{revoked_key}, null),
    );
}

test "RRSIG verification handles key-tag collisions, rollover, time windows, and attempt limits" {
    const zone = try canonical.WireName.fromText("example.com.");
    const owner = try canonical.WireName.fromText("www.example.com.");
    const Ed = std.crypto.sign.Ed25519;
    const kp_good = Ed.KeyPair.generate(io);
    const kp_other = Ed.KeyPair.generate(io);

    var good_rdata: [36]u8 = undefined;
    std.mem.writeInt(u16, good_rdata[0..2], 256, .big);
    good_rdata[2] = 3;
    good_rdata[3] = 15;
    @memcpy(good_rdata[4..], &kp_good.public_key.toBytes());
    const good_key = try records.Dnskey.parse(&good_rdata);

    var other_rdata: [36]u8 = undefined;
    std.mem.writeInt(u16, other_rdata[0..2], 256, .big);
    other_rdata[2] = 3;
    other_rdata[3] = 15;
    @memcpy(other_rdata[4..], &kp_other.public_key.toBytes());
    // Force a synthetic key-tag collision on `other_key` to ensure verifier tries all matching keys.
    var colliding_key = try records.Dnskey.parse(&other_rdata);
    colliding_key.key_tag = good_key.key_tag;

    const a_rdata = [_]u8{ 93, 184, 216, 34 };
    var sig_rec = records.Rrsig{
        .type_covered = 1,
        .algorithm = 15,
        .labels = 3,
        .original_ttl = 300,
        .expiration = 2000,
        .inception = 1000,
        .key_tag = good_key.key_tag,
        .signer_name = zone,
        .signature = &.{},
    };
    var prefix_buf: [18 + canonical.max_wire_name_len]u8 = undefined;
    const signed_data = try canonical.buildRrsigSignedData(
        a,
        sig_rec.writeCanonicalPrefix(&prefix_buf),
        owner.slice(),
        1,
        1,
        300,
        3,
        &.{&a_rdata},
    );
    defer a.free(signed_data);
    const sig_bytes = (try kp_good.sign(signed_data, null)).toBytes();
    sig_rec.signature = &sig_bytes;

    // 1. Succeeds even when colliding wrong key appears first in DNSKEY list.
    var attempts: u32 = 0;
    const ok = try rrsig_mod.verifyRrset(
        a,
        zone.slice(),
        owner.slice(),
        1,
        1,
        &.{&a_rdata},
        &.{sig_rec},
        &.{ colliding_key, good_key },
        null,
        1500,
        &attempts,
        256,
    );
    try std.testing.expect(ok == .valid);
    try std.testing.expectEqual(@as(u32, 2), attempts);

    // 2. Expired / not-yet-valid distinction
    attempts = 0;
    const exp = try rrsig_mod.verifyRrset(a, zone.slice(), owner.slice(), 1, 1, &.{&a_rdata}, &.{sig_rec}, &.{good_key}, null, 2500, &attempts, 256);
    try std.testing.expectEqual(rrsig_mod.VerifyOutcome{ .failed = .rrsig_expired }, exp);

    const nyv = try rrsig_mod.verifyRrset(a, zone.slice(), owner.slice(), 1, 1, &.{&a_rdata}, &.{sig_rec}, &.{good_key}, null, 500, &attempts, 256);
    try std.testing.expectEqual(rrsig_mod.VerifyOutcome{ .failed = .rrsig_not_yet_valid }, nyv);

    // 3. Signature attempt limit protection
    attempts = 1;
    const lim = try rrsig_mod.verifyRrset(a, zone.slice(), owner.slice(), 1, 1, &.{&a_rdata}, &.{sig_rec}, &.{ colliding_key, good_key }, null, 1500, &attempts, 1);
    try std.testing.expectEqual(rrsig_mod.VerifyOutcome{ .failed = .signature_limit_exceeded }, lim);

    // 4. RRSIG labels < zone_labels must be rejected (prevents wildcard escape above zone cut)
    var escaped_sig = sig_rec;
    escaped_sig.labels = 1; // zone is example.com. (2 labels)
    attempts = 0;
    const esc_res = try rrsig_mod.verifyRrset(a, zone.slice(), owner.slice(), 1, 1, &.{&a_rdata}, &.{escaped_sig}, &.{good_key}, null, 1500, &attempts, 256);
    try std.testing.expectEqual(rrsig_mod.VerifyOutcome{ .failed = .signature_invalid }, esc_res);

    // 5. parseUncompressed rejects compression pointers in standalone RDATA slices
    var bad_rrsig_rdata: [24]u8 = @splat(0);
    bad_rrsig_rdata[18] = 0xc0;
    bad_rrsig_rdata[19] = 0x0c;
    try std.testing.expectError(error.InvalidDnsName, records.Rrsig.parseUncompressed(&bad_rrsig_rdata));

    const bad_nsec_rdata = [_]u8{ 0xc0, 0x0c, 0x00, 0x01, 0x40 };
    try std.testing.expectError(error.InvalidNsec, records.Nsec.parseUncompressed(&bad_nsec_rdata));

    // 6. typeBitmapHasDataType distinguishes ENT/metadata-only bitmaps from data-bearing bitmaps for ANY NODATA
    const metadata_only = [_]u8{ 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 }; // RRSIG(46) + NSEC(47)
    try std.testing.expect(!records.typeBitmapHasDataType(&metadata_only));
    try std.testing.expect(!records.typeBitmapHasDataType(&.{}));
    const has_a = [_]u8{ 0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x03 }; // A(1) + RRSIG + NSEC
    try std.testing.expect(records.typeBitmapHasDataType(&has_a));
    const has_high_window = [_]u8{ 0x01, 0x01, 0x40 }; // TYPE257 (CAA)
    try std.testing.expect(records.typeBitmapHasDataType(&has_high_window));
}
