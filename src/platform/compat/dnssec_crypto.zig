// Cross-platform narrow DNSSEC cryptographic verification and digest helpers.
const std = @import("std");
const c = @import("../bindings/boringssl.zig");

pub const Algorithm = enum(u8) {
    rsasha1 = 5,
    rsasha1_nsec3_sha1 = 7,
    rsasha256 = 8,
    rsasha512 = 10,
    ecdsap256sha256 = 13,
    ecdsap384sha384 = 14,
    ed25519 = 15,

    pub fn fromU8(value: u8) ?Algorithm {
        return switch (value) {
            5 => .rsasha1,
            7 => .rsasha1_nsec3_sha1,
            8 => .rsasha256,
            10 => .rsasha512,
            13 => .ecdsap256sha256,
            14 => .ecdsap384sha384,
            15 => .ed25519,
            else => null,
        };
    }

    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .rsasha1 => "RSASHA1",
            .rsasha1_nsec3_sha1 => "RSASHA1-NSEC3-SHA1",
            .rsasha256 => "RSASHA256",
            .rsasha512 => "RSASHA512",
            .ecdsap256sha256 => "ECDSAP256SHA256",
            .ecdsap384sha384 => "ECDSAP384SHA384",
            .ed25519 => "ED25519",
        };
    }
};

pub const DigestType = enum(u8) {
    sha1 = 1,
    sha256 = 2,
    sha384 = 4,

    pub fn fromU8(value: u8) ?DigestType {
        return switch (value) {
            1 => .sha1,
            2 => .sha256,
            4 => .sha384,
            else => null,
        };
    }

    pub fn digestLen(self: DigestType) usize {
        return switch (self) {
            .sha1 => 20,
            .sha256 => 32,
            .sha384 => 48,
        };
    }

    pub fn name(self: DigestType) []const u8 {
        return switch (self) {
            .sha1 => "SHA-1",
            .sha256 => "SHA-256",
            .sha384 => "SHA-384",
        };
    }
};

pub const VerifyResult = enum {
    valid,
    invalid,
    invalid_key,
    unsupported_algorithm,
};

pub const min_rsa_modulus_bits: usize = 1024;
pub const max_rsa_modulus_bits: usize = 4096;
pub const max_rsa_modulus_bytes: usize = max_rsa_modulus_bits / 8;

pub fn isSupportedAlgorithm(alg: u8) bool {
    return Algorithm.fromU8(alg) != null;
}

pub fn computeDsDigest(
    digest_type: DigestType,
    owner_wire_lower: []const u8,
    dnskey_rdata: []const u8,
    out: *[48]u8,
) []const u8 {
    switch (digest_type) {
        .sha1 => {
            var h = std.crypto.hash.Sha1.init(.{});
            h.update(owner_wire_lower);
            h.update(dnskey_rdata);
            h.final(out[0..20]);
            return out[0..20];
        },
        .sha256 => {
            var h = std.crypto.hash.sha2.Sha256.init(.{});
            h.update(owner_wire_lower);
            h.update(dnskey_rdata);
            h.final(out[0..32]);
            return out[0..32];
        },
        .sha384 => {
            var h = std.crypto.hash.sha2.Sha384.init(.{});
            h.update(owner_wire_lower);
            h.update(dnskey_rdata);
            h.final(out[0..48]);
            return out[0..48];
        },
    }
}

pub fn verifySignature(
    algorithm_code: u8,
    public_key: []const u8,
    message: []const u8,
    signature: []const u8,
) VerifyResult {
    const alg = Algorithm.fromU8(algorithm_code) orelse return .unsupported_algorithm;
    return switch (alg) {
        .rsasha1, .rsasha1_nsec3_sha1 => verifyRsa(.sha1, public_key, message, signature),
        .rsasha256 => verifyRsa(.sha256, public_key, message, signature),
        .rsasha512 => verifyRsa(.sha512, public_key, message, signature),
        .ecdsap256sha256 => verifyEcdsaP256(public_key, message, signature),
        .ecdsap384sha384 => verifyEcdsaP384(public_key, message, signature),
        .ed25519 => verifyEd25519(public_key, message, signature),
    };
}

const RsaHash = enum { sha1, sha256, sha512 };

const RsaComponents = struct {
    exponent: []const u8,
    modulus: []const u8,
    modulus_bits: usize,
};

fn parseRsaPublicKey(public_key: []const u8) ?RsaComponents {
    if (public_key.len < 3) return null;
    var exp_len: usize = public_key[0];
    var exp_start: usize = 1;
    if (exp_len == 0) {
        if (public_key.len < 4) return null;
        exp_len = std.mem.readInt(u16, public_key[1..3], .big);
        exp_start = 3;
    }
    if (exp_len == 0 or exp_start + exp_len >= public_key.len) return null;

    const raw_exp = trimLeadingZeros(public_key[exp_start .. exp_start + exp_len]);
    const raw_mod = trimLeadingZeros(public_key[exp_start + exp_len ..]);
    if (raw_exp.len == 0 or raw_mod.len == 0) return null;
    // Reject invalid RSA parameters (even modulus or exponent < 3 or even exponent).
    if ((raw_mod[raw_mod.len - 1] & 1) == 0) return null;
    if ((raw_exp[raw_exp.len - 1] & 1) == 0) return null;
    if (raw_exp.len == 1 and raw_exp[0] < 3) return null;

    const top_bits: usize = 8 - @as(usize, @clz(raw_mod[0]));
    const mod_bits: usize = (raw_mod.len - 1) * 8 + top_bits;
    if (mod_bits < min_rsa_modulus_bits or mod_bits > max_rsa_modulus_bits) return null;

    return .{
        .exponent = raw_exp,
        .modulus = raw_mod,
        .modulus_bits = mod_bits,
    };
}

fn verifyRsa(hash_kind: RsaHash, public_key: []const u8, message: []const u8, signature: []const u8) VerifyResult {
    const key = parseRsaPublicKey(public_key) orelse return .invalid_key;
    if (signature.len == 0 or signature.len > key.modulus.len) return .invalid;

    c.ERR_clear_error();
    const bn_n = c.BN_bin2bn(key.modulus.ptr, key.modulus.len, null) orelse return .invalid_key;
    defer c.BN_free(bn_n);
    const bn_e = c.BN_bin2bn(key.exponent.ptr, key.exponent.len, null) orelse return .invalid_key;
    defer c.BN_free(bn_e);

    const rsa = c.RSA_new_public_key(bn_n, bn_e) orelse {
        c.ERR_clear_error();
        return .invalid_key;
    };
    defer c.RSA_free(rsa);

    const rsa_bits = c.RSA_bits(rsa);
    if (rsa_bits < min_rsa_modulus_bits or rsa_bits > max_rsa_modulus_bits) return .invalid_key;

    // RFC 3110 §3 permits omitted leading zero bytes in RSA signatures.
    var padded_sig: [max_rsa_modulus_bytes]u8 = @splat(0);
    const mod_bytes = key.modulus.len;
    const sig_slice = if (signature.len == mod_bytes)
        signature
    else blk: {
        @memcpy(padded_sig[mod_bytes - signature.len .. mod_bytes], signature);
        break :blk padded_sig[0..mod_bytes];
    };

    var digest_buf: [64]u8 = undefined;
    var hash_nid: c_int = undefined;
    var digest_len: usize = undefined;
    switch (hash_kind) {
        .sha1 => {
            std.crypto.hash.Sha1.hash(message, digest_buf[0..20], .{});
            hash_nid = c.NID_sha1;
            digest_len = 20;
        },
        .sha256 => {
            std.crypto.hash.sha2.Sha256.hash(message, digest_buf[0..32], .{});
            hash_nid = c.NID_sha256;
            digest_len = 32;
        },
        .sha512 => {
            std.crypto.hash.sha2.Sha512.hash(message, digest_buf[0..64], .{});
            hash_nid = c.NID_sha512;
            digest_len = 64;
        },
    }

    const ok = c.RSA_verify(hash_nid, &digest_buf, digest_len, sig_slice.ptr, sig_slice.len, rsa);
    if (ok == 1) return .valid;
    c.ERR_clear_error();
    return .invalid;
}

fn verifyEcdsaP256(public_key: []const u8, message: []const u8, signature: []const u8) VerifyResult {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    if (public_key.len != 64) return .invalid_key;
    var sec1: [65]u8 = undefined;
    sec1[0] = 0x04;
    @memcpy(sec1[1..], public_key);
    const pk = Ecdsa.PublicKey.fromSec1(&sec1) catch return .invalid_key;
    if (signature.len != Ecdsa.Signature.encoded_length) return .invalid;
    const sig = Ecdsa.Signature.fromBytes(signature[0..Ecdsa.Signature.encoded_length].*);
    sig.verify(message, pk) catch return .invalid;
    return .valid;
}

fn verifyEcdsaP384(public_key: []const u8, message: []const u8, signature: []const u8) VerifyResult {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    if (public_key.len != 96) return .invalid_key;
    var sec1: [97]u8 = undefined;
    sec1[0] = 0x04;
    @memcpy(sec1[1..], public_key);
    const pk = Ecdsa.PublicKey.fromSec1(&sec1) catch return .invalid_key;
    if (signature.len != Ecdsa.Signature.encoded_length) return .invalid;
    const sig = Ecdsa.Signature.fromBytes(signature[0..Ecdsa.Signature.encoded_length].*);
    sig.verify(message, pk) catch return .invalid;
    return .valid;
}

fn verifyEd25519(public_key: []const u8, message: []const u8, signature: []const u8) VerifyResult {
    const Ed = std.crypto.sign.Ed25519;
    if (public_key.len != Ed.PublicKey.encoded_length) return .invalid_key;
    const pk = Ed.PublicKey.fromBytes(public_key[0..Ed.PublicKey.encoded_length].*) catch return .invalid_key;
    if (signature.len != Ed.Signature.encoded_length) return .invalid;
    const sig = Ed.Signature.fromBytes(signature[0..Ed.Signature.encoded_length].*);
    sig.verify(message, pk) catch return .invalid;
    return .valid;
}

fn trimLeadingZeros(bytes: []const u8) []const u8 {
    var i: usize = 0;
    while (i < bytes.len and bytes[i] == 0) : (i += 1) {}
    return bytes[i..];
}
