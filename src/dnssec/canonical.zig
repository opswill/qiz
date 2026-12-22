// RFC 4034 §6 and RFC 6840 §5.1 DNS wire name, RDATA, and RRset canonicalization.
const std = @import("std");
const dns = @import("../dns/wire.zig");

pub const max_wire_name_len: usize = 255;
pub const max_labels: usize = 128;

pub const WireName = struct {
    buf: [max_wire_name_len]u8 = @splat(0),
    len: usize = 1,

    pub const root: WireName = .{ .buf = blk: {
        var b: [max_wire_name_len]u8 = @splat(0);
        b[0] = 0;
        break :blk b;
    }, .len = 1 };

    pub fn slice(self: *const WireName) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn isRoot(self: *const WireName) bool {
        return self.len == 1 and self.buf[0] == 0;
    }

    pub fn eql(self: *const WireName, other: *const WireName) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }

    /// Parses a presentation-format DNS name (with optional trailing dot and
    /// RFC 1035 backslash escapes) into lowercase uncompressed wire format.
    pub fn fromText(text: []const u8) !WireName {
        if (text.len == 0 or std.mem.eql(u8, text, ".")) return root;
        var out: WireName = .{ .len = 0 };
        var i: usize = 0;
        var label_start: usize = 0;
        var label_len: usize = 0;

        // Reserve space for the first label's length octet.
        out.len = 1;
        label_start = 0;

        while (i < text.len) {
            const ch = text[i];
            if (ch == '.') {
                if (label_len == 0) return error.InvalidDnsName;
                out.buf[label_start] = @intCast(label_len);
                i += 1;
                if (i == text.len) {
                    // Trailing dot finishes the name.
                    if (out.len + 1 > max_wire_name_len) return error.InvalidDnsName;
                    out.buf[out.len] = 0;
                    out.len += 1;
                    return out;
                }
                if (out.len + 1 >= max_wire_name_len) return error.InvalidDnsName;
                label_start = out.len;
                out.len += 1;
                label_len = 0;
                continue;
            }
            var byte: u8 = ch;
            if (ch == '\\') {
                if (i + 1 >= text.len) return error.InvalidDnsName;
                if (i + 3 < text.len and
                    std.ascii.isDigit(text[i + 1]) and
                    std.ascii.isDigit(text[i + 2]) and
                    std.ascii.isDigit(text[i + 3]))
                {
                    const val = (@as(u16, text[i + 1] - '0') * 100) +
                        (@as(u16, text[i + 2] - '0') * 10) +
                        @as(u16, text[i + 3] - '0');
                    if (val > 255) return error.InvalidDnsName;
                    byte = @intCast(val);
                    i += 4;
                } else {
                    byte = text[i + 1];
                    i += 2;
                }
            } else {
                i += 1;
            }
            if (label_len >= 63 or out.len >= max_wire_name_len - 1) return error.InvalidDnsName;
            out.buf[out.len] = std.ascii.toLower(byte);
            out.len += 1;
            label_len += 1;
        }

        if (label_len == 0) return error.InvalidDnsName;
        out.buf[label_start] = @intCast(label_len);
        if (out.len + 1 > max_wire_name_len) return error.InvalidDnsName;
        out.buf[out.len] = 0;
        out.len += 1;
        return out;
    }

    /// Validates an uncompressed wire name and returns a lowercase canonical copy.
    pub fn fromRawLower(raw: []const u8) !WireName {
        if (raw.len == 0 or raw.len > max_wire_name_len) return error.InvalidDnsName;
        var out: WireName = .{ .len = 0 };
        var pos: usize = 0;
        while (pos < raw.len) {
            const llen = raw[pos];
            if ((llen & 0xc0) != 0) return error.InvalidDnsName;
            out.buf[pos] = llen;
            pos += 1;
            if (llen == 0) {
                if (pos != raw.len) return error.InvalidDnsName;
                out.len = pos;
                return out;
            }
            if (pos + llen > raw.len) return error.InvalidDnsName;
            for (raw[pos .. pos + llen], 0..) |b, k| {
                out.buf[pos + k] = std.ascii.toLower(b);
            }
            pos += llen;
        }
        return error.InvalidDnsName;
    }

    /// Decodes a possibly compressed wire name from `packet` at `pos` into
    /// lowercase uncompressed wire format.
    pub fn decodeLower(packet: []const u8, pos: *usize, min_offset: usize) !WireName {
        const raw = try dns.decodeRawName(packet, pos, min_offset);
        return fromRawLower(raw.slice());
    }
};

/// Returns the total number of non-root labels in a valid uncompressed wire name.
pub fn labelCount(wire: []const u8) u8 {
    var count: u8 = 0;
    var pos: usize = 0;
    while (pos < wire.len) {
        const llen = wire[pos];
        if (llen == 0) break;
        count += 1;
        pos += 1 + @as(usize, llen);
    }
    return count;
}

/// Returns the RFC 4034 §3.1.3 label count (excludes root and leading literal `*`).
pub fn rrsigLabelCount(wire: []const u8) u8 {
    var count = labelCount(wire);
    if (count > 0 and wire.len >= 2 and wire[0] == 1 and wire[1] == '*') {
        count -= 1;
    }
    return count;
}

/// Returns true if `wire` has a leading wildcard label (`*`).
pub fn isWildcard(wire: []const u8) bool {
    return wire.len >= 2 and wire[0] == 1 and wire[1] == '*';
}

/// Returns the parent domain slice inside `wire`, or null for root `.`.
pub fn parentName(wire: []const u8) ?[]const u8 {
    if (wire.len <= 1 or wire[0] == 0) return null;
    const next = 1 + @as(usize, wire[0]);
    if (next >= wire.len) return null;
    return wire[next..];
}

/// Strips `n` leftmost labels from `wire`, returning the remaining suffix slice.
pub fn stripLeftLabels(wire: []const u8, n: usize) ?[]const u8 {
    var cur = wire;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        cur = parentName(cur) orelse return null;
    }
    return cur;
}

/// Constructs `*.<parent>` in canonical lowercase wire format.
pub fn makeWildcard(parent: []const u8) !WireName {
    if (parent.len == 0 or parent.len + 2 > max_wire_name_len) return error.InvalidDnsName;
    var out: WireName = .{ .len = parent.len + 2 };
    out.buf[0] = 1;
    out.buf[1] = '*';
    @memcpy(out.buf[2 .. 2 + parent.len], parent);
    return out;
}

/// Extracts labels in wire order (leftmost first, excluding trailing root 0x00).
pub fn splitLabels(wire: []const u8, out: *[max_labels][]const u8) ![]const []const u8 {
    var count: usize = 0;
    var pos: usize = 0;
    while (pos < wire.len) {
        const llen = wire[pos];
        if ((llen & 0xc0) != 0) return error.InvalidDnsName;
        pos += 1;
        if (llen == 0) {
            if (pos != wire.len) return error.InvalidDnsName;
            return out[0..count];
        }
        if (pos + llen > wire.len or count >= max_labels) return error.InvalidDnsName;
        out[count] = wire[pos .. pos + llen];
        count += 1;
        pos += llen;
    }
    return error.InvalidDnsName;
}

/// Case-insensitive wire name equality for valid uncompressed wire names.
pub fn eqlWireName(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var pos: usize = 0;
    while (pos < a.len) {
        const llen = a[pos];
        if (llen != b[pos]) return false;
        pos += 1;
        if (llen == 0) return pos == a.len;
        if (pos + llen > a.len) return false;
        for (a[pos .. pos + llen], b[pos .. pos + llen]) |ca, cb| {
            if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
        }
        pos += llen;
    }
    return false;
}

/// Returns true if `child` equals `ancestor` or is a subdomain beneath `ancestor`.
pub fn isSubdomainOf(child: []const u8, ancestor: []const u8) bool {
    var c_buf: [max_labels][]const u8 = undefined;
    var a_buf: [max_labels][]const u8 = undefined;
    const c_labels = splitLabels(child, &c_buf) catch return false;
    if (ancestor.len == 1 and ancestor[0] == 0) return true;
    const a_labels = splitLabels(ancestor, &a_buf) catch return false;
    if (c_labels.len < a_labels.len) return false;
    const offset = c_labels.len - a_labels.len;
    for (a_labels, 0..) |al, i| {
        const cl = c_labels[offset + i];
        if (cl.len != al.len) return false;
        for (cl, al) |ca, cb| {
            if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
        }
    }
    return true;
}

/// RFC 4034 §6.1 Canonical DNS Name Order (rightmost label to leftmost, unsigned lowercase octets).
pub fn compareCanonicalName(a: []const u8, b: []const u8) std.math.Order {
    var a_buf: [max_labels][]const u8 = undefined;
    var b_buf: [max_labels][]const u8 = undefined;
    const a_labels = splitLabels(a, &a_buf) catch return std.mem.order(u8, a, b);
    const b_labels = splitLabels(b, &b_buf) catch return std.mem.order(u8, a, b);

    const common = @min(a_labels.len, b_labels.len);
    var k: usize = 0;
    while (k < common) : (k += 1) {
        const al = a_labels[a_labels.len - 1 - k];
        const bl = b_labels[b_labels.len - 1 - k];
        const ord = compareLabelLower(al, bl);
        if (ord != .eq) return ord;
    }
    return std.math.order(a_labels.len, b_labels.len);
}

fn compareLabelLower(a: []const u8, b: []const u8) std.math.Order {
    const common = @min(a.len, b.len);
    for (0..common) |i| {
        const ca = std.ascii.toLower(a[i]);
        const cb = std.ascii.toLower(b[i]);
        if (ca < cb) return .lt;
        if (ca > cb) return .gt;
    }
    return std.math.order(a.len, b.len);
}

/// Writes an uncompressed wire name as a canonical FQDN with trailing dot (root as ".").
pub fn formatFqdn(wire: []const u8, w: *std.Io.Writer) !void {
    if (wire.len == 0) return error.InvalidDnsName;
    if (wire.len == 1 and wire[0] == 0) {
        try w.writeByte('.');
        return;
    }
    var pos: usize = 0;
    while (pos < wire.len) {
        const llen = wire[pos];
        pos += 1;
        if (llen == 0) {
            if (pos != wire.len) return error.InvalidDnsName;
            return;
        }
        if (pos + llen > wire.len) return error.InvalidDnsName;
        for (wire[pos .. pos + llen]) |ch| {
            if (ch == '.' or ch == '\\') {
                try w.writeByte('\\');
                try w.writeByte(ch);
            } else if (ch <= 0x20 or ch >= 0x7f) {
                try w.print("\\{d:0>3}", .{ch});
            } else {
                try w.writeByte(ch);
            }
        }
        try w.writeByte('.');
        pos += llen;
    }
    return error.InvalidDnsName;
}

pub fn formatFqdnAlloc(allocator: std.mem.Allocator, wire: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    formatFqdn(wire, &out.writer) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    return out.toOwnedSlice();
}

/// Produces the RFC 4034 §6.2 + RFC 6840 §5.1 canonical wire RDATA for a record
/// located inside `packet` at `[rdata_offset .. rdata_offset + rdata_len]`.
///
/// Only the RFC 6840 §5.1 corrected RR types decompress and lowercase embedded
/// domain names. HINFO, NSEC, SVCB, HTTPS, and unknown types are preserved verbatim.
pub fn canonicalizeRdata(
    allocator: std.mem.Allocator,
    packet: []const u8,
    rtype: u16,
    rdata_offset: usize,
    rdata_len: usize,
) ![]u8 {
    if (rdata_offset > packet.len or rdata_len > packet.len - rdata_offset) return error.PacketTooShort;
    const end = rdata_offset + rdata_len;
    const min_offset: usize = if (packet.len >= 12) 12 else 0;

    return switch (rtype) {
        // Single domain name: NS(2), MD(3), MF(4), CNAME(5), MB(7), MG(8), MR(9), PTR(12), DNAME(39)
        2, 3, 4, 5, 7, 8, 9, 12, 39 => blk: {
            var pos = rdata_offset;
            const n = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            break :blk try allocator.dupe(u8, n.slice());
        },
        // SOA(6): mname + rname + 20 fixed bytes
        6 => blk: {
            var pos = rdata_offset;
            const mname = try WireName.decodeLower(packet, &pos, min_offset);
            const rname = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos + 20 != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, mname.len + rname.len + 20);
            @memcpy(out[0..mname.len], mname.slice());
            @memcpy(out[mname.len .. mname.len + rname.len], rname.slice());
            @memcpy(out[mname.len + rname.len ..], packet[pos..end]);
            break :blk out;
        },
        // MINFO(14), RP(17): two domain names
        14, 17 => blk: {
            var pos = rdata_offset;
            const n1 = try WireName.decodeLower(packet, &pos, min_offset);
            const n2 = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, n1.len + n2.len);
            @memcpy(out[0..n1.len], n1.slice());
            @memcpy(out[n1.len..], n2.slice());
            break :blk out;
        },
        // MX(15), AFSDB(18), RT(21), KX(36): 2-byte prefix + domain name
        15, 18, 21, 36 => blk: {
            if (rdata_len < 3) return error.InvalidRdata;
            var pos = rdata_offset + 2;
            const n = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, 2 + n.len);
            @memcpy(out[0..2], packet[rdata_offset .. rdata_offset + 2]);
            @memcpy(out[2..], n.slice());
            break :blk out;
        },
        // PX(26): 2-byte preference + map822 + mapx400
        26 => blk: {
            if (rdata_len < 4) return error.InvalidRdata;
            var pos = rdata_offset + 2;
            const n1 = try WireName.decodeLower(packet, &pos, min_offset);
            const n2 = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, 2 + n1.len + n2.len);
            @memcpy(out[0..2], packet[rdata_offset .. rdata_offset + 2]);
            @memcpy(out[2 .. 2 + n1.len], n1.slice());
            @memcpy(out[2 + n1.len ..], n2.slice());
            break :blk out;
        },
        // SIG(24), RRSIG(46): 18 fixed bytes + signer name + signature bytes
        24, 46 => blk: {
            if (rdata_len < 19) return error.InvalidRdata;
            var pos = rdata_offset + 18;
            const signer = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos > end) return error.InvalidRdata;
            const tail = packet[pos..end];
            var out = try allocator.alloc(u8, 18 + signer.len + tail.len);
            @memcpy(out[0..18], packet[rdata_offset .. rdata_offset + 18]);
            @memcpy(out[18 .. 18 + signer.len], signer.slice());
            @memcpy(out[18 + signer.len ..], tail);
            break :blk out;
        },
        // NXT(30): next domain name + type bitmap
        30 => blk: {
            if (rdata_len < 1) return error.InvalidRdata;
            var pos = rdata_offset;
            const next_name = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos > end) return error.InvalidRdata;
            const tail = packet[pos..end];
            var out = try allocator.alloc(u8, next_name.len + tail.len);
            @memcpy(out[0..next_name.len], next_name.slice());
            @memcpy(out[next_name.len..], tail);
            break :blk out;
        },
        // SRV(33): 6-byte prefix + target domain name
        33 => blk: {
            if (rdata_len < 7) return error.InvalidRdata;
            var pos = rdata_offset + 6;
            const target = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, 6 + target.len);
            @memcpy(out[0..6], packet[rdata_offset .. rdata_offset + 6]);
            @memcpy(out[6..], target.slice());
            break :blk out;
        },
        // NAPTR(35): 4 bytes + 3 character-strings + replacement domain name
        35 => blk: {
            if (rdata_len < 7) return error.InvalidRdata;
            var pos = rdata_offset + 4;
            for (0..3) |_| {
                if (pos >= end) return error.InvalidRdata;
                const slen = packet[pos];
                pos += 1;
                if (pos + slen > end) return error.InvalidRdata;
                pos += slen;
            }
            const prefix_len = pos - rdata_offset;
            const repl = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, prefix_len + repl.len);
            @memcpy(out[0..prefix_len], packet[rdata_offset .. rdata_offset + prefix_len]);
            @memcpy(out[prefix_len..], repl.slice());
            break :blk out;
        },
        // A6(38): 1-byte prefix_len + address suffix + optional prefix domain name
        38 => blk: {
            if (rdata_len < 1) return error.InvalidRdata;
            const prefix_bits = packet[rdata_offset];
            if (prefix_bits > 128) return error.InvalidRdata;
            const addr_bytes = (@as(usize, 128 - prefix_bits) + 7) / 8;
            var pos = rdata_offset + 1 + addr_bytes;
            if (pos > end) return error.InvalidRdata;
            if (prefix_bits == 0) {
                if (pos != end) return error.InvalidRdata;
                break :blk try allocator.dupe(u8, packet[rdata_offset..end]);
            }
            const prefix_len = pos - rdata_offset;
            const prefix_name = try WireName.decodeLower(packet, &pos, min_offset);
            if (pos != end) return error.InvalidRdata;
            var out = try allocator.alloc(u8, prefix_len + prefix_name.len);
            @memcpy(out[0..prefix_len], packet[rdata_offset .. rdata_offset + prefix_len]);
            @memcpy(out[prefix_len..], prefix_name.slice());
            break :blk out;
        },
        // All other RR types (including HINFO(13), NSEC(47), SVCB(64), HTTPS(65)): verbatim.
        else => try allocator.dupe(u8, packet[rdata_offset..end]),
    };
}

/// Builds the RFC 4034 §3.1.8.1 / RFC 4035 §5.3.2 signed-data byte buffer for
/// RRSIG verification. Sorts RDATA in Canonical RDATA Octet Order and discards
/// exact duplicates.
pub fn buildRrsigSignedData(
    allocator: std.mem.Allocator,
    rrsig_prefix_wire: []const u8,
    owner_wire_lower: []const u8,
    rtype: u16,
    class: u16,
    original_ttl: u32,
    rrsig_labels: u8,
    canonical_rdatas: []const []const u8,
) ![]u8 {
    if (canonical_rdatas.len == 0) return error.EmptyRrset;
    const owner_labels = rrsigLabelCount(owner_wire_lower);
    if (rrsig_labels > owner_labels) return error.InvalidRrsigLabels;

    var wildcard_buf: WireName = undefined;
    const signed_owner: []const u8 = if (rrsig_labels == owner_labels)
        owner_wire_lower
    else blk: {
        // Strip leading `*` if owner is already a wildcard, then strip down to rrsig_labels.
        const base = if (isWildcard(owner_wire_lower))
            parentName(owner_wire_lower) orelse return error.InvalidRrsigLabels
        else
            owner_wire_lower;
        const suffix = stripLeftLabels(base, owner_labels - rrsig_labels) orelse return error.InvalidRrsigLabels;
        wildcard_buf = try makeWildcard(suffix);
        break :blk wildcard_buf.slice();
    };

    const sorted = try allocator.dupe([]const u8, canonical_rdatas);
    defer allocator.free(sorted);
    std.mem.sort([]const u8, sorted, {}, lessThanOctets);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, rrsig_prefix_wire);

    var prev: ?[]const u8 = null;
    for (sorted) |rdata| {
        if (prev) |p| {
            if (std.mem.eql(u8, p, rdata)) continue;
        }
        prev = rdata;
        if (rdata.len > std.math.maxInt(u16)) return error.InvalidRdata;
        try out.appendSlice(allocator, signed_owner);
        try appendBigEndian(&out, allocator, u16, rtype);
        try appendBigEndian(&out, allocator, u16, class);
        try appendBigEndian(&out, allocator, u32, original_ttl);
        try appendBigEndian(&out, allocator, u16, @intCast(rdata.len));
        try out.appendSlice(allocator, rdata);
    }

    return out.toOwnedSlice(allocator);
}

fn lessThanOctets(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn appendBigEndian(out: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, value, .big);
    try out.appendSlice(allocator, &buf);
}
