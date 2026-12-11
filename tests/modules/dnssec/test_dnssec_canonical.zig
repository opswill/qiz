// Unit tests for RFC 4034 §6 and RFC 6840 §5.1 DNS wire name and RRset canonicalization.
const std = @import("std");
const qiz = @import("qiz");

const canonical = qiz.dnssec.canonical;
const dns = qiz.dns;

test "RFC 4034 §6.1 canonical DNS name ordering vector" {
    const ordered_names = [_][]const u8{
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "Z.a.example.",
        "zABC.a.EXAMPLE.",
        "z.example.",
        "\\001.z.example.",
        "*.z.example.",
        "\\200.z.example.",
    };

    var wire_names: [ordered_names.len]canonical.WireName = undefined;
    for (ordered_names, 0..) |txt, i| {
        wire_names[i] = try canonical.WireName.fromText(txt);
    }

    for (0..wire_names.len) |i| {
        try std.testing.expectEqual(std.math.Order.eq, canonical.compareCanonicalName(wire_names[i].slice(), wire_names[i].slice()));
        for (i + 1..wire_names.len) |j| {
            try std.testing.expectEqual(std.math.Order.lt, canonical.compareCanonicalName(wire_names[i].slice(), wire_names[j].slice()));
            try std.testing.expectEqual(std.math.Order.gt, canonical.compareCanonicalName(wire_names[j].slice(), wire_names[i].slice()));
        }
    }
}

test "lossless raw wire name decoding preserves escaped dots and binary octets" {
    // Label 1: "a.b" (3 bytes: 'a', '.', 'b'), Label 2: "ExAmPlE", Root: 0x00
    const pkt = [_]u8{
        0, 0,    0,    0,   0, 0,   0,   0,   0,   0,   0,   0, // 12-byte header
        3, 'a',  '.',  'b', 7, 'E', 'x', 'A', 'm', 'P', 'l', 'E',
        0,
        // Second name at offset 25: pointer to offset 12
        0xc0, 0x0c,
    };
    var pos: usize = 12;
    const raw1 = try dns.decodeRawName(&pkt, &pos, 12);
    try std.testing.expectEqual(@as(usize, 25), pos);
    try std.testing.expectEqualSlices(u8, pkt[12..25], raw1.slice());

    const raw2 = try dns.decodeRawName(&pkt, &pos, 12);
    try std.testing.expectEqual(@as(usize, 27), pos);
    try std.testing.expectEqualSlices(u8, raw1.slice(), raw2.slice());

    const lower = try canonical.WireName.fromRawLower(raw1.slice());
    try std.testing.expectEqual(@as(u8, 2), canonical.labelCount(lower.slice()));
    const fqdn = try canonical.formatFqdnAlloc(std.testing.allocator, lower.slice());
    defer std.testing.allocator.free(fqdn);
    try std.testing.expectEqualStrings("a\\.b.example.", fqdn);
}

test "decodeRawName rejects compression pointer cycles and forward pointers" {
    // Compression cycle at offset 12 pointing to itself
    const self_loop = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c };
    var pos: usize = 12;
    try std.testing.expectError(error.BadCompressionPointer, dns.decodeRawName(&self_loop, &pos, 12));

    // Forward pointer at offset 12 pointing to offset 14
    const forward = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x0e, 0x00 };
    pos = 12;
    try std.testing.expectError(error.BadCompressionPointer, dns.decodeRawName(&forward, &pos, 12));
}

test "RFC 6840 §5.1 RDATA canonicalization lowercases DNS names only for listed types" {
    // Build a synthetic packet containing an uppercase name at offset 12: "HOST.EXAMPLE."
    var pkt: std.ArrayList(u8) = .empty;
    defer pkt.deinit(std.testing.allocator);
    const zero_hdr: [12]u8 = @splat(0);
    try pkt.appendSlice(std.testing.allocator, &zero_hdr);
    const name_off = pkt.items.len; // 12
    try pkt.appendSlice(std.testing.allocator, "\x04HOST\x07EXAMPLE\x00");

    // 1. CNAME (type 5) with compression pointer -> decompressed AND lowercased
    const cname_off = pkt.items.len;
    try pkt.appendSlice(std.testing.allocator, &.{ 0xc0, @intCast(name_off) });
    const cname_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 5, cname_off, 2);
    defer std.testing.allocator.free(cname_canon);
    try std.testing.expectEqualSlices(u8, "\x04host\x07example\x00", cname_canon);

    // 2. MX (type 15): 2-byte preference + compressed uppercase exchange -> lowercased
    const mx_off = pkt.items.len;
    try pkt.appendSlice(std.testing.allocator, &.{ 0x00, 0x0a, 0xc0, @intCast(name_off) });
    const mx_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 15, mx_off, 4);
    defer std.testing.allocator.free(mx_canon);
    try std.testing.expectEqualSlices(u8, "\x00\x0a\x04host\x07example\x00", mx_canon);

    // 3. HINFO (type 13): RFC 6840 §5.1 MUST NOT lowercase character strings
    const hinfo_off = pkt.items.len;
    try pkt.appendSlice(std.testing.allocator, "\x05INTEL\x05LINUX");
    const hinfo_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 13, hinfo_off, 12);
    defer std.testing.allocator.free(hinfo_canon);
    try std.testing.expectEqualSlices(u8, "\x05INTEL\x05LINUX", hinfo_canon);

    // 4. NSEC (type 47): RFC 6840 §5.1 MUST NOT lowercase Next Domain Name
    const nsec_off = pkt.items.len;
    try pkt.appendSlice(std.testing.allocator, "\x04NEXT\x07EXAMPLE\x00\x00\x01\x40");
    const nsec_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 47, nsec_off, 17);
    defer std.testing.allocator.free(nsec_canon);
    try std.testing.expectEqualSlices(u8, "\x04NEXT\x07EXAMPLE\x00\x00\x01\x40", nsec_canon);

    // 5. SVCB (type 64) / HTTPS (type 65): MUST NOT lowercase TargetName
    const svcb_off = pkt.items.len;
    try pkt.appendSlice(std.testing.allocator, "\x00\x01\x03SVC\x07EXAMPLE\x00");
    const svcb_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 64, svcb_off, 15);
    defer std.testing.allocator.free(svcb_canon);
    try std.testing.expectEqualSlices(u8, "\x00\x01\x03SVC\x07EXAMPLE\x00", svcb_canon);

    // 6. RRSIG (type 46): lowercase signer name, keep signature bytes intact
    const rrsig_off = pkt.items.len;
    const rrsig_fixed: [18]u8 = @splat(0xAA);
    try pkt.appendSlice(std.testing.allocator, &rrsig_fixed);
    try pkt.appendSlice(std.testing.allocator, "\x07EXAMPLE\x00");
    try pkt.appendSlice(std.testing.allocator, "SIGUPPER");
    const rrsig_len = pkt.items.len - rrsig_off;
    const rrsig_canon = try canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 46, rrsig_off, rrsig_len);
    defer std.testing.allocator.free(rrsig_canon);
    try std.testing.expectEqualSlices(u8, "\x07example\x00", rrsig_canon[18..27]);
    try std.testing.expectEqualSlices(u8, "SIGUPPER", rrsig_canon[27..]);

    // 7. Malformed trailing bytes in CNAME RDATA rejected
    try std.testing.expectError(error.InvalidRdata, canonical.canonicalizeRdata(std.testing.allocator, pkt.items, 5, cname_off, 3));
}

test "RRset signing data sorts by canonical RDATA octet order, deduplicates, and synthesizes wildcards" {
    const owner = try canonical.WireName.fromText("a.b.example.");
    const prefix = "RRSIGPREFIX";
    const rdatas = [_][]const u8{
        &.{ 192, 0, 2, 20 },
        &.{ 192, 0, 2, 10 },
        &.{ 192, 0, 2, 20 }, // duplicate
    };

    // Wildcard labels=1 -> signed owner becomes "*.example."
    const signed = try canonical.buildRrsigSignedData(
        std.testing.allocator,
        prefix,
        owner.slice(),
        1,
        1,
        300,
        1,
        &rdatas,
    );
    defer std.testing.allocator.free(signed);

    const expected_owner = try canonical.WireName.fromText("*.example.");
    const entry_len = expected_owner.len + 2 + 2 + 4 + 2 + 4;
    try std.testing.expectEqual(prefix.len + 2 * entry_len, signed.len);
    try std.testing.expectEqualSlices(u8, prefix, signed[0..prefix.len]);

    const first = signed[prefix.len .. prefix.len + entry_len];
    const second = signed[prefix.len + entry_len ..];
    try std.testing.expectEqualSlices(u8, expected_owner.slice(), first[0..expected_owner.len]);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, first[first.len - 4 ..]);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 20 }, second[second.len - 4 ..]);

    // Labels exceeding owner label count must fail
    try std.testing.expectError(error.InvalidRrsigLabels, canonical.buildRrsigSignedData(
        std.testing.allocator,
        prefix,
        owner.slice(),
        1,
        1,
        300,
        4,
        &rdatas,
    ));
}
