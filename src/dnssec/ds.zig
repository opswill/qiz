// DS-to-DNSKEY trust binding verification with RFC 4509 digest precedence and RFC 6840 §5.11 algorithm rules.
const std = @import("std");
const records = @import("records.zig");
const crypto = @import("../platform/compat/dnssec_crypto.zig");

pub const DsMatchOutcome = union(enum) {
    /// At least one supported DS record cryptographically matches a usable DNSKEY.
    matched: MatchedKey,
    /// RFC 6840 §5.11: No DS record in the RRset uses a supported algorithm + digest type.
    unsupported_algorithm,
    /// At least one DS record uses a supported algorithm + digest type, but none matched any usable DNSKEY.
    mismatch,
};

pub const MatchedKey = struct {
    ds_index: usize,
    dnskey_index: usize,
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
};

/// Returns true if `ds_set` contains at least one DS record with a supported
/// signing algorithm AND a stronger digest type than SHA-1 (i.e. SHA-256 or SHA-384).
/// Per RFC 4509 §3 / RFC 6840 §5.2, SHA-1 DS records MUST be ignored in that case.
pub fn hasStrongerSupportedDigest(ds_set: []const records.Ds) bool {
    for (ds_set) |ds| {
        if (!crypto.isSupportedAlgorithm(ds.algorithm)) continue;
        const dt = crypto.DigestType.fromU8(ds.digest_type) orelse continue;
        if (dt == .sha256 or dt == .sha384) return true;
    }
    return false;
}

/// Verifies whether any usable DNSKEY in `dnskeys` matches an acceptable DS record
/// in `ds_set` for `zone_wire_lower`.
///
/// Also writes indices of ALL matched DNSKEYs into `matched_key_indices` (if provided)
/// so the caller can require the DNSKEY RRset's RRSIG to be verified by an authenticated key.
pub fn matchDsToDnskeys(
    zone_wire_lower: []const u8,
    ds_set: []const records.Ds,
    dnskeys: []const records.Dnskey,
    matched_mask: ?[]bool,
) DsMatchOutcome {
    if (matched_mask) |mask| @memset(mask, false);
    if (ds_set.len == 0) return .mismatch;

    const ignore_sha1 = hasStrongerSupportedDigest(ds_set);
    var any_supported_ds = false;
    var first_match: ?MatchedKey = null;

    for (ds_set, 0..) |ds, ds_idx| {
        if (!crypto.isSupportedAlgorithm(ds.algorithm)) continue;
        const dt = crypto.DigestType.fromU8(ds.digest_type) orelse continue;
        if (ignore_sha1 and dt == .sha1) continue;
        // DS digest length must match the declared digest type to be usable.
        if (ds.digest.len != dt.digestLen()) {
            any_supported_ds = true;
            continue;
        }
        any_supported_ds = true;

        for (dnskeys, 0..) |key, key_idx| {
            if (!key.isUsableZoneKey()) continue;
            if (key.key_tag != ds.key_tag or key.algorithm != ds.algorithm) continue;
            var digest_buf: [48]u8 = undefined;
            const computed = crypto.computeDsDigest(dt, zone_wire_lower, key.raw_rdata, &digest_buf);
            if (std.mem.eql(u8, computed, ds.digest)) {
                if (matched_mask) |mask| {
                    if (key_idx < mask.len) mask[key_idx] = true;
                }
                if (first_match == null) {
                    first_match = .{
                        .ds_index = ds_idx,
                        .dnskey_index = key_idx,
                        .key_tag = key.key_tag,
                        .algorithm = key.algorithm,
                        .digest_type = ds.digest_type,
                    };
                }
            }
        }
    }

    if (first_match) |m| return .{ .matched = m };
    if (!any_supported_ds) return .unsupported_algorithm;
    return .mismatch;
}
