// Unit tests for DNSSEC cryptographic signature verification and DS digest computation.
const std = @import("std");
const qiz = @import("qiz");

const crypto = qiz.platform.dnssec_crypto;

fn hexDecode(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch @panic("bad hex");
    return out;
}

const rsa_test_msg = "qiz-dnssec-test";
const rsa_test_pub = hexDecode(
    "03010001" ++
        "b57dcf33182381f83347bec34a46ad1d262d0dc683c49c4f34c686402d64d8de" ++
        "617625b6a498b8418d7f635ce735beeba6f21837ca850e7d03e61ad07aa68be8" ++
        "dd520c88b4f7fbb39d53e5b1516ceeb6b11bf6e47b90f13fcc3a33764993f68b" ++
        "580872c4623160cdc1ce5d3bb51557e5e4df0528a742bb35201375885ddc75d5",
);
const rsa_sig_sha1 = hexDecode(
    "72eb92571363ee4376d9f2affce7490290087a12f5bf2def249ed150e3c14329" ++
        "f416f9a320e0d09b68dc3d39abe8bfbdbd8899865d8f1481c6d2904ce30089eb" ++
        "468133800a44259efa8fbf9ef2903f0241ece72931d5a179c14d01f6c14e4c19" ++
        "a44bfc4f64ec36ff879b2b7717b63870b44944ee282c1d30b2a8c916924dea73",
);
const rsa_sig_sha256 = hexDecode(
    "b0f2da316a9e3592af6a1722245a005b778f6d817498e70e3e06091add81c7d3" ++
        "8b72dc476bff68f8057cc7bc43f37a58c0353ba85f1f5a105f49780452ed630d" ++
        "95e46d6142f28f59e095045a23a45c6cbf0679893093ad665e82317484c6da7a" ++
        "4ec4b1ab4dc44857463bc284829ed76b67c118508a88ab51cacc2081ad8e9808",
);
const rsa_sig_sha512 = hexDecode(
    "099d75e11ab05e1489742213acc135ce0d8f5551be47a1c4932033727f8995ff" ++
        "b26f7aa268097c4f1b97c8e07802cea6e51a7f8784dd84700e9f7f04dc4717cf" ++
        "1b4099f69905ee67f082a47d427d8508b7a57d0e7a1bc7b614f4fb87067af0c0" ++
        "908e1ea9f3f72eb57ef0e1d881841de2ec0edf402ec7ca96220e021812b7a161",
);

test "RSA verification succeeds for algorithms 5, 7, 8, and 10 and rejects tampered data" {
    try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(5, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha1));
    try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(7, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha1));
    try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(8, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha256));
    try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(10, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha512));

    // Wrong algorithm for signature must fail
    try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(8, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha1));
    // Tampered message must fail
    try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(8, &rsa_test_pub, "qiz-dnssec-bad!", &rsa_sig_sha256));
    // Tampered signature must fail
    var bad_sig = rsa_sig_sha256;
    bad_sig[0] ^= 0x01;
    try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(8, &rsa_test_pub, rsa_test_msg, &bad_sig));
}

test "RSA verification enforces 1024..4096-bit modulus bounds and rejects malformed keys" {
    // 512-bit modulus (< 1024) must be rejected as invalid_key
    var small_key: [4 + 64]u8 = @splat(0xff);
    small_key[0] = 3;
    small_key[1] = 1;
    small_key[2] = 0;
    small_key[3] = 1;
    try std.testing.expectEqual(crypto.VerifyResult.invalid_key, crypto.verifySignature(8, &small_key, rsa_test_msg, &rsa_sig_sha256));

    // 4104-bit modulus (> 4096) must be rejected as invalid_key
    var huge_key: [4 + 513]u8 = @splat(0xff);
    huge_key[0] = 3;
    huge_key[1] = 1;
    huge_key[2] = 0;
    huge_key[3] = 1;
    try std.testing.expectEqual(crypto.VerifyResult.invalid_key, crypto.verifySignature(8, &huge_key, rsa_test_msg, &rsa_sig_sha256));

    // Even modulus rejected
    var even_mod = rsa_test_pub;
    even_mod[even_mod.len - 1] &= 0xfe;
    try std.testing.expectEqual(crypto.VerifyResult.invalid_key, crypto.verifySignature(8, &even_mod, rsa_test_msg, &rsa_sig_sha256));

    // Unsupported algorithm (Ed448 = 16)
    try std.testing.expectEqual(crypto.VerifyResult.unsupported_algorithm, crypto.verifySignature(16, &rsa_test_pub, rsa_test_msg, &rsa_sig_sha256));
}

test "ECDSA P-256 (alg 13), P-384 (alg 14), and Ed25519 (alg 15) verify raw DNSSEC keys and signatures" {
    const io = std.testing.io;
    const msg = "dnssec-ecdsa-ed25519-vector";

    // ECDSA P-256
    {
        const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
        const kp = Ecdsa.KeyPair.generate(io);
        const sig = try kp.sign(msg, null);
        const sec1 = kp.public_key.toUncompressedSec1();
        const raw_pk = sec1[1..65];
        const raw_sig = sig.toBytes();
        try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(13, raw_pk, msg, &raw_sig));
        var bad = raw_sig;
        bad[31] ^= 0x80;
        try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(13, raw_pk, msg, &bad));
        try std.testing.expectEqual(crypto.VerifyResult.invalid_key, crypto.verifySignature(13, raw_pk[0..32], msg, &raw_sig));
    }

    // ECDSA P-384
    {
        const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
        const kp = Ecdsa.KeyPair.generate(io);
        const sig = try kp.sign(msg, null);
        const sec1 = kp.public_key.toUncompressedSec1();
        const raw_pk = sec1[1..97];
        const raw_sig = sig.toBytes();
        try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(14, raw_pk, msg, &raw_sig));
        var bad = raw_sig;
        bad[0] ^= 0x01;
        try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(14, raw_pk, msg, &bad));
    }

    // Ed25519
    {
        const Ed = std.crypto.sign.Ed25519;
        const kp = Ed.KeyPair.generate(io);
        const sig = try kp.sign(msg, null);
        const raw_pk = kp.public_key.toBytes();
        const raw_sig = sig.toBytes();
        try std.testing.expectEqual(crypto.VerifyResult.valid, crypto.verifySignature(15, &raw_pk, msg, &raw_sig));
        var bad = raw_sig;
        bad[63] ^= 0x01;
        try std.testing.expectEqual(crypto.VerifyResult.invalid, crypto.verifySignature(15, &raw_pk, msg, &bad));
    }
}

test "DS digest computation supports SHA-1, SHA-256, and SHA-384" {
    var out: [48]u8 = undefined;
    const owner = "\x07example\x00";
    var dnskey_rdata: [68]u8 = @splat('A');
    dnskey_rdata[0] = 0x01;
    dnskey_rdata[1] = 0x01;
    dnskey_rdata[2] = 0x03;
    dnskey_rdata[3] = 0x0d;

    const d1 = crypto.computeDsDigest(.sha1, owner, &dnskey_rdata, &out);
    try std.testing.expectEqual(@as(usize, 20), d1.len);

    const d2 = crypto.computeDsDigest(.sha256, owner, &dnskey_rdata, &out);
    try std.testing.expectEqual(@as(usize, 32), d2.len);

    const d4 = crypto.computeDsDigest(.sha384, owner, &dnskey_rdata, &out);
    try std.testing.expectEqual(@as(usize, 48), d4.len);
}
