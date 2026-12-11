// Unit tests for NSEC, NSEC3, Opt-Out, Wildcard, ENT, and unsigned delegation proof engines.
const std = @import("std");
const qiz = @import("qiz");

const canonical = qiz.dnssec.canonical;
const records = qiz.dnssec.records;
const nsec = qiz.dnssec.nsec;
const nsec3 = qiz.dnssec.nsec3;
const proof = qiz.dnssec.proof;

fn makeBitmap(types: []const u16, buf: *[64]u8) []const u8 {
    // Simple window-0 bitmap builder for types 0..255
    var map: [32]u8 = @splat(0);
    var max_byte: usize = 0;
    for (types) |t| {
        const byte_idx: usize = @as(usize, @intCast(t & 0xff)) >> 3;
        const bit_mask: u8 = @as(u8, 0x80) >> @intCast(t & 7);
        map[byte_idx] |= bit_mask;
        if (byte_idx + 1 > max_byte) max_byte = byte_idx + 1;
    }
    if (max_byte == 0) return buf[0..0];
    buf[0] = 0;
    buf[1] = @intCast(max_byte);
    @memcpy(buf[2 .. 2 + max_byte], map[0..max_byte]);
    return buf[0 .. 2 + max_byte];
}

fn makeNsec(owner: []const u8, next: []const u8, bm: []const u8) !nsec.NsecEntry {
    return .{
        .owner = try canonical.WireName.fromText(owner),
        .nsec = .{
            .next_domain_name = try canonical.WireName.fromText(next),
            .type_bitmaps = bm,
        },
    };
}

fn makeNsec3Entry(zone: []const u8, owner_hash: [20]u8, next_hash: []const u8, flags: u8, iterations: u16, salt: []const u8, bm: []const u8) !nsec3.Nsec3Entry {
    var b32_buf: [64]u8 = undefined;
    const b32 = try records.encodeBase32Hex(&owner_hash, &b32_buf);
    var full_buf: [128]u8 = undefined;
    const full_text = try std.fmt.bufPrint(&full_buf, "{s}.{s}", .{ b32, zone });
    return .{
        .owner = try canonical.WireName.fromText(full_text),
        .owner_hash = owner_hash,
        .nsec3 = .{
            .hash_algorithm = 1,
            .flags = flags,
            .iterations = iterations,
            .salt = salt,
            .next_hashed_owner = next_hash,
            .type_bitmaps = bm,
        },
    };
}

test "NSEC proves NXDOMAIN, NODATA, ENT, Wildcard expansion, and Unsigned Delegation" {
    const zone = try canonical.WireName.fromText("example.com.");
    var bm_apex_buf: [64]u8 = undefined;
    const bm_apex = makeBitmap(&.{ 2, 6, 46, 47, 48 }, &bm_apex_buf); // NS SOA RRSIG NSEC DNSKEY
    var bm_a_buf: [64]u8 = undefined;
    const bm_a = makeBitmap(&.{ 1, 46, 47 }, &bm_a_buf); // A RRSIG NSEC
    var bm_cname_buf: [64]u8 = undefined;
    const bm_cname = makeBitmap(&.{ 5, 46, 47 }, &bm_cname_buf); // CNAME RRSIG NSEC
    var bm_deleg_buf: [64]u8 = undefined;
    const bm_deleg = makeBitmap(&.{ 2, 46, 47 }, &bm_deleg_buf); // NS RRSIG NSEC (no SOA, no DS)
    var bm_signed_deleg_buf: [64]u8 = undefined;
    const bm_signed_deleg = makeBitmap(&.{ 2, 43, 46, 47 }, &bm_signed_deleg_buf); // NS DS RRSIG NSEC

    // Zone names: example.com. -> a.example.com. -> sub.ent.example.com. -> unsigned.example.com. -> example.com.
    const n_apex = try makeNsec("example.com.", "a.example.com.", bm_apex);
    const n_a = try makeNsec("a.example.com.", "sub.ent.example.com.", bm_a);
    const n_ent_child = try makeNsec("sub.ent.example.com.", "unsigned.example.com.", bm_a);
    const n_unsigned = try makeNsec("unsigned.example.com.", "example.com.", bm_deleg);

    var hc: u32 = 0;

    // 1. NXDOMAIN for missing.example.com. (covered by n_a [a..sub.ent] or wait: "missing" > "sub.ent" -> "m" > "e", covered by n_ent_child? Wait: "ent" < "missing" < "unsigned"!)
    const missing = try canonical.WireName.fromText("missing.example.com.");
    // Wildcard *.example.com. is between example.com. and a.example.com. (covered by n_apex!)
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{ n_apex, n_ent_child }, &.{}, &hc, 2048),
    );
    // Missing wildcard cover must fail NXDOMAIN
    try std.testing.expectEqual(
        proof.ProofResult.invalid,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{n_ent_child}, &.{}, &hc, 2048),
    );

    // 2. ENT: ent.example.com. sits between a.example.com. and sub.ent.example.com. -> NOT NXDOMAIN, IS NODATA!
    const ent = try canonical.WireName.fromText("ent.example.com.");
    try std.testing.expectEqual(
        proof.ProofResult.invalid,
        proof.proveNxdomain(zone.slice(), ent.slice(), &.{ n_apex, n_a }, &.{}, &hc, 2048),
    );
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec,
        proof.proveNodata(zone.slice(), ent.slice(), 1, &.{n_a}, &.{}, &hc, 2048),
    );

    // 3. Direct NODATA for AAAA at a.example.com. (only has A)
    const a_name = try canonical.WireName.fromText("a.example.com.");
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec,
        proof.proveNodata(zone.slice(), a_name.slice(), 28, &.{n_a}, &.{}, &hc, 2048),
    );
    // Direct NODATA fails if type A IS in bitmap
    try std.testing.expectEqual(
        proof.ProofResult.invalid,
        proof.proveNodata(zone.slice(), a_name.slice(), 1, &.{n_a}, &.{}, &hc, 2048),
    );
    // Direct NODATA for A fails if CNAME IS in bitmap
    const n_cn = try makeNsec("alias.example.com.", "b.example.com.", bm_cname);
    const alias = try canonical.WireName.fromText("alias.example.com.");
    try std.testing.expectEqual(
        proof.ProofResult.invalid,
        proof.proveNodata(zone.slice(), alias.slice(), 1, &.{n_cn}, &.{}, &hc, 2048),
    );

    // 4. Wildcard expansion proof for deep.missing.example.com. signed with labels=2 (*.example.com.)
    const deep_missing = try canonical.WireName.fromText("deep.missing.example.com.");
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec,
        proof.proveWildcardExpansion(zone.slice(), deep_missing.slice(), 2, &.{n_ent_child}, &.{}, &hc, 2048),
    );
    // Wildcard expansion must FAIL for deep.ent.example.com. because next_closer (ent.example.com.) is an ENT!
    const deep_ent = try canonical.WireName.fromText("deep.ent.example.com.");
    try std.testing.expectEqual(
        proof.ProofResult.invalid,
        proof.proveWildcardExpansion(zone.slice(), deep_ent.slice(), 2, &.{n_a}, &.{}, &hc, 2048),
    );

    // 5. Delegation proof: unsigned.example.com. -> unsigned_delegation_nsec; a.example.com. -> no_delegation; signed -> invalid
    const unsigned = try canonical.WireName.fromText("unsigned.example.com.");
    try std.testing.expectEqual(
        proof.DelegationProofResult.unsigned_delegation_nsec,
        proof.proveDelegation(zone.slice(), unsigned.slice(), &.{n_unsigned}, &.{}, &hc, 2048),
    );
    try std.testing.expectEqual(
        proof.DelegationProofResult.no_delegation,
        proof.proveDelegation(zone.slice(), a_name.slice(), &.{n_a}, &.{}, &hc, 2048),
    );
    const n_signed = try makeNsec("signed.example.com.", "example.com.", bm_signed_deleg);
    const signed = try canonical.WireName.fromText("signed.example.com.");
    try std.testing.expectEqual(
        proof.DelegationProofResult.invalid,
        proof.proveDelegation(zone.slice(), signed.slice(), &.{n_signed}, &.{}, &hc, 2048),
    );
}

test "NSEC3 proves NXDOMAIN, Opt-Out degradation, multiple parameter sets, and enforces iteration/hash limits" {
    const zone = try canonical.WireName.fromText("example.com.");
    const missing = try canonical.WireName.fromText("missing.example.com.");
    const wc = try canonical.WireName.fromText("*.example.com.");
    const salt = "\xab\xcd";

    var hc: u32 = 0;
    const h_zone = try nsec3.computeHash(zone.slice(), salt, 1, &hc, 2048);
    const h_missing = try nsec3.computeHash(missing.slice(), salt, 1, &hc, 2048);
    const h_wc = try nsec3.computeHash(wc.slice(), salt, 1, &hc, 2048);

    // Build synthetic ordered hashes around h_missing and h_wc
    var bm_apex_buf: [64]u8 = undefined;
    const bm_apex = makeBitmap(&.{ 2, 6, 46, 48 }, &bm_apex_buf);

    // Single NSEC3 matching zone and wrapping around to itself covers any other hash!
    const n3_plain = try makeNsec3Entry("example.com.", h_zone, &h_zone, 0x00, 1, salt, bm_apex);
    try std.testing.expect(nsec3.coversHash(&n3_plain, &h_missing));
    try std.testing.expect(nsec3.coversHash(&n3_plain, &h_wc));

    // Standard (non-Opt-Out) NXDOMAIN -> proven_nsec3
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec3,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{}, &.{n3_plain}, &hc, 2048),
    );

    // Opt-Out (flags=0x01) NXDOMAIN -> opt_out_insecure
    const n3_optout = try makeNsec3Entry("example.com.", h_zone, &h_zone, 0x01, 1, salt, bm_apex);
    try std.testing.expectEqual(
        proof.ProofResult.opt_out_insecure,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{}, &.{n3_optout}, &hc, 2048),
    );

    // Opt-Out wildcard expansion -> opt_out_insecure
    try std.testing.expectEqual(
        proof.ProofResult.opt_out_insecure,
        proof.proveWildcardExpansion(zone.slice(), missing.slice(), 2, &.{}, &.{n3_optout}, &hc, 2048),
    );

    // Opt-Out unsigned delegation -> opt_out_insecure
    try std.testing.expectEqual(
        proof.DelegationProofResult.opt_out_insecure,
        proof.proveDelegation(zone.slice(), missing.slice(), &.{}, &.{n3_optout}, &hc, 2048),
    );

    // Multiple parameter sets coexisting: bad salt + valid salt still succeeds!
    const bad_salt = "\x11\x22";
    const n3_other_salt = try makeNsec3Entry("example.com.", h_missing, &h_missing, 0x00, 1, bad_salt, bm_apex);
    try std.testing.expectEqual(
        proof.ProofResult.proven_nsec3,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{}, &.{ n3_other_salt, n3_plain }, &hc, 2048),
    );

    // Unknown flags (0x02) ignored during decodeEntry
    const unknown_rec = records.Nsec3{
        .hash_algorithm = 1,
        .flags = 0x02,
        .iterations = 0,
        .salt = &.{},
        .next_hashed_owner = &h_zone,
        .type_bitmaps = bm_apex,
    };
    try std.testing.expectEqual(@as(?nsec3.Nsec3Entry, null), try nsec3.decodeEntry(zone.slice(), n3_plain.owner, unknown_rec));

    // Iterations > 100 triggers Nsec3IterationLimit
    const high_iter = records.Nsec3{
        .hash_algorithm = 1,
        .flags = 0x00,
        .iterations = 101,
        .salt = &.{},
        .next_hashed_owner = &h_zone,
        .type_bitmaps = bm_apex,
    };
    try std.testing.expectError(error.Nsec3IterationLimit, nsec3.decodeEntry(zone.slice(), n3_plain.owner, high_iter));

    // Cumulative hash limit triggers nsec3_hash_limit
    var tight_hc: u32 = 2047;
    try std.testing.expectEqual(
        proof.ProofResult.nsec3_hash_limit,
        proof.proveNxdomain(zone.slice(), missing.slice(), &.{}, &.{n3_plain}, &tight_hc, 2048),
    );
}
