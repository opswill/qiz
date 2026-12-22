// RRset + RRSIG + DNSKEY cryptographic verification with signer, time, key-tag collision, and budget enforcement.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const crypto = @import("../platform/compat/dnssec_crypto.zig");

pub const VerifiedSig = struct {
    rrsig_index: usize,
    dnskey_index: usize,
    key_tag: u16,
    algorithm: u8,
    labels: u8,
    inception: u32,
    expiration: u32,
    is_wildcard: bool,
};

pub const VerifyFailure = enum {
    rrsig_missing,
    rrsig_expired,
    rrsig_not_yet_valid,
    signature_invalid,
    signature_limit_exceeded,
};

pub const VerifyOutcome = union(enum) {
    valid: VerifiedSig,
    failed: VerifyFailure,
};

/// Verifies a canonicalized RRset against one or more candidate RRSIGs and DNSKEYs.
///
/// - Enforces `rrsig.type_covered == rtype`, `rrsig.signer_name == zone_wire_lower`,
///   and `isSubdomainOf(owner_wire_lower, zone_wire_lower)`.
/// - When `allowed_key_mask` is non-null, only DNSKEYs with `allowed_key_mask[i] == true`
///   are accepted (used for authenticating DNSKEY RRsets via DS or DNSKEY trust anchors).
/// - Tracks total cryptographic verification attempts against `sig_attempts` / `sig_limit`.
pub fn verifyRrset(
    allocator: std.mem.Allocator,
    zone_wire_lower: []const u8,
    owner_wire_lower: []const u8,
    rtype: u16,
    class: u16,
    canonical_rdatas: []const []const u8,
    rrsigs: []const records.Rrsig,
    dnskeys: []const records.Dnskey,
    allowed_key_mask: ?[]const bool,
    verification_time: i64,
    sig_attempts: *u32,
    sig_limit: u32,
) !VerifyOutcome {
    if (canonical_rdatas.len == 0) return .{ .failed = .signature_invalid };
    if (!canonical.isSubdomainOf(owner_wire_lower, zone_wire_lower)) {
        return .{ .failed = .signature_invalid };
    }

    var found_covering_sig = false;
    var saw_expired = false;
    var saw_not_yet_valid = false;
    var saw_crypto_failure = false;

    const owner_labels = canonical.rrsigLabelCount(owner_wire_lower);
    const zone_labels = canonical.labelCount(zone_wire_lower);

    for (rrsigs, 0..) |*sig, sig_idx| {
        if (sig.type_covered != rtype) continue;
        found_covering_sig = true;

        // RFC 4035 §5.3.1: signer name must match the validated zone name.
        if (!canonical.eqlWireName(sig.signer_name.slice(), zone_wire_lower)) {
            continue;
        }
        // RRSIG labels must stay within [zone_labels, owner_labels] so wildcard synthesis
        // cannot escape above the signing zone.
        if (sig.labels < zone_labels or sig.labels > owner_labels) {
            saw_crypto_failure = true;
            continue;
        }

        // Check RFC 1982 validity window before spending crypto budget.
        switch (records.checkRrsigTime(sig.inception, sig.expiration, verification_time)) {
            .valid => {},
            .expired => {
                saw_expired = true;
                continue;
            },
            .not_yet_valid => {
                saw_not_yet_valid = true;
                continue;
            },
        }

        if (!crypto.isSupportedAlgorithm(sig.algorithm)) {
            continue;
        }

        // Skip building and sorting signed data when no permitted DNSKEY matches this RRSIG.
        var has_matching_key = false;
        for (dnskeys, 0..) |key, key_idx| {
            if (allowed_key_mask) |mask| {
                if (key_idx >= mask.len or !mask[key_idx]) continue;
            }
            if (key.isUsableZoneKey() and key.key_tag == sig.key_tag and key.algorithm == sig.algorithm) {
                has_matching_key = true;
                break;
            }
        }
        if (!has_matching_key) continue;

        var prefix_buf: [18 + canonical.max_wire_name_len]u8 = undefined;
        const prefix = sig.writeCanonicalPrefix(&prefix_buf);
        const signed_data = canonical.buildRrsigSignedData(
            allocator,
            prefix,
            owner_wire_lower,
            rtype,
            class,
            sig.original_ttl,
            sig.labels,
            canonical_rdatas,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                saw_crypto_failure = true;
                continue;
            },
        };
        defer allocator.free(signed_data);

        // Try every usable matching DNSKEY (handles key-tag collisions cleanly).
        for (dnskeys, 0..) |key, key_idx| {
            if (allowed_key_mask) |mask| {
                if (key_idx >= mask.len or !mask[key_idx]) continue;
            }
            if (!key.isUsableZoneKey()) continue;
            if (key.key_tag != sig.key_tag or key.algorithm != sig.algorithm) continue;

            if (sig_attempts.* >= sig_limit) {
                return .{ .failed = .signature_limit_exceeded };
            }
            sig_attempts.* += 1;

            switch (crypto.verifySignature(key.algorithm, key.public_key, signed_data, sig.signature)) {
                .valid => {
                    return .{ .valid = .{
                        .rrsig_index = sig_idx,
                        .dnskey_index = key_idx,
                        .key_tag = key.key_tag,
                        .algorithm = key.algorithm,
                        .labels = sig.labels,
                        .inception = sig.inception,
                        .expiration = sig.expiration,
                        .is_wildcard = sig.labels < owner_labels,
                    } };
                },
                .invalid, .invalid_key, .unsupported_algorithm => {
                    saw_crypto_failure = true;
                },
            }
        }
    }

    if (!found_covering_sig) return .{ .failed = .rrsig_missing };
    if (saw_crypto_failure) return .{ .failed = .signature_invalid };
    if (saw_expired) return .{ .failed = .rrsig_expired };
    if (saw_not_yet_valid) return .{ .failed = .rrsig_not_yet_valid };
    return .{ .failed = .signature_invalid };
}
