// Structured DNSSEC RR parsers (DNSKEY, DS, RRSIG, NSEC, NSEC3), KeyTag, type bitmaps, and RFC 1982 time.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const canonical = @import("canonical.zig");

pub const dnskey_flag_zone_key: u16 = 0x0100;
pub const dnskey_flag_revoke: u16 = 0x0080;
pub const dnskey_flag_sep: u16 = 0x0001;

pub const Dnskey = struct {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    public_key: []const u8,
    raw_rdata: []const u8,
    key_tag: u16,

    pub fn parse(rdata: []const u8) !Dnskey {
        if (rdata.len < 5) return error.InvalidDnskey;
        const flags = std.mem.readInt(u16, rdata[0..2], .big);
        const protocol = rdata[2];
        const algorithm = rdata[3];
        return .{
            .flags = flags,
            .protocol = protocol,
            .algorithm = algorithm,
            .public_key = rdata[4..],
            .raw_rdata = rdata,
            .key_tag = computeKeyTag(rdata),
        };
    }

    pub fn isUsableZoneKey(self: Dnskey) bool {
        return self.protocol == 3 and
            (self.flags & dnskey_flag_zone_key) != 0 and
            (self.flags & dnskey_flag_revoke) == 0;
    }
};

pub const Ds = struct {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: []const u8,

    pub fn parse(rdata: []const u8) !Ds {
        if (rdata.len < 5) return error.InvalidDs;
        return .{
            .key_tag = std.mem.readInt(u16, rdata[0..2], .big),
            .algorithm = rdata[2],
            .digest_type = rdata[3],
            .digest = rdata[4..],
        };
    }
};

pub const Rrsig = struct {
    type_covered: u16,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer_name: canonical.WireName,
    signature: []const u8,

    /// Parses an RRSIG from a wire packet at `[rdata_offset .. rdata_offset + rdata_len]`.
    pub fn parseInPacket(packet: []const u8, rdata_offset: usize, rdata_len: usize) !Rrsig {
        if (rdata_offset > packet.len or rdata_len > packet.len - rdata_offset) return error.PacketTooShort;
        if (rdata_len < 19) return error.InvalidRrsig;
        const end = rdata_offset + rdata_len;
        const rdata = packet[rdata_offset..end];

        var pos = rdata_offset + 18;
        const min_offset: usize = if (packet.len >= 12) 12 else 0;
        const signer = try canonical.WireName.decodeLower(packet, &pos, min_offset);
        if (pos >= end) return error.InvalidRrsig;

        return .{
            .type_covered = std.mem.readInt(u16, rdata[0..2], .big),
            .algorithm = rdata[2],
            .labels = rdata[3],
            .original_ttl = std.mem.readInt(u32, rdata[4..8], .big),
            .expiration = std.mem.readInt(u32, rdata[8..12], .big),
            .inception = std.mem.readInt(u32, rdata[12..16], .big),
            .key_tag = std.mem.readInt(u16, rdata[16..18], .big),
            .signer_name = signer,
            .signature = packet[pos..end],
        };
    }

    /// Parses an already-canonicalized uncompressed RRSIG RDATA slice (rejects compression pointers).
    pub fn parseUncompressed(rdata: []const u8) !Rrsig {
        if (rdata.len < 19) return error.InvalidRrsig;
        var pos: usize = 18;
        const signer = try parseUncompressedLowerName(rdata, &pos);
        if (pos >= rdata.len) return error.InvalidRrsig;
        return .{
            .type_covered = std.mem.readInt(u16, rdata[0..2], .big),
            .algorithm = rdata[2],
            .labels = rdata[3],
            .original_ttl = std.mem.readInt(u32, rdata[4..8], .big),
            .expiration = std.mem.readInt(u32, rdata[8..12], .big),
            .inception = std.mem.readInt(u32, rdata[12..16], .big),
            .key_tag = std.mem.readInt(u16, rdata[16..18], .big),
            .signer_name = signer,
            .signature = rdata[pos..],
        };
    }

    /// Builds the canonical RRSIG prefix wire bytes (18 fixed bytes + lowercase signer wire name).
    pub fn writeCanonicalPrefix(self: *const Rrsig, buf: *[18 + canonical.max_wire_name_len]u8) []const u8 {
        std.mem.writeInt(u16, buf[0..2], self.type_covered, .big);
        buf[2] = self.algorithm;
        buf[3] = self.labels;
        std.mem.writeInt(u32, buf[4..8], self.original_ttl, .big);
        std.mem.writeInt(u32, buf[8..12], self.expiration, .big);
        std.mem.writeInt(u32, buf[12..16], self.inception, .big);
        std.mem.writeInt(u16, buf[16..18], self.key_tag, .big);
        const signer = self.signer_name.slice();
        @memcpy(buf[18 .. 18 + signer.len], signer);
        return buf[0 .. 18 + signer.len];
    }
};

pub const Nsec = struct {
    next_domain_name: canonical.WireName,
    type_bitmaps: []const u8,

    pub fn parseInPacket(packet: []const u8, rdata_offset: usize, rdata_len: usize) !Nsec {
        if (rdata_offset > packet.len or rdata_len > packet.len - rdata_offset) return error.PacketTooShort;
        const end = rdata_offset + rdata_len;
        var pos = rdata_offset;
        // RFC 4034 §4.1.1: NSEC Next Domain Name MUST NOT be compressed, so decode raw wire labels.
        const raw_next = try dns.decodeRawName(packet, &pos, if (packet.len >= 12) 12 else 0);
        if (pos > end) return error.InvalidNsec;
        const next_lower = try canonical.WireName.fromRawLower(raw_next.slice());
        const bitmaps = packet[pos..end];
        if (!isValidTypeBitmaps(bitmaps)) return error.InvalidNsec;
        return .{
            .next_domain_name = next_lower,
            .type_bitmaps = bitmaps,
        };
    }

    /// Parses an uncompressed NSEC RDATA slice (RFC 4034 §4.1.1 forbids compression).
    pub fn parseUncompressed(rdata: []const u8) !Nsec {
        var pos: usize = 0;
        const next_lower = parseUncompressedLowerName(rdata, &pos) catch return error.InvalidNsec;
        const bitmaps = rdata[pos..];
        if (!isValidTypeBitmaps(bitmaps)) return error.InvalidNsec;
        return .{
            .next_domain_name = next_lower,
            .type_bitmaps = bitmaps,
        };
    }

    pub fn hasType(self: *const Nsec, rtype: u16) bool {
        return typeBitmapContains(self.type_bitmaps, rtype);
    }

    pub fn hasAnyDataType(self: *const Nsec) bool {
        return typeBitmapHasDataType(self.type_bitmaps);
    }
};

pub const Nsec3 = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
    next_hashed_owner: []const u8,
    type_bitmaps: []const u8,

    pub fn parse(rdata: []const u8) !Nsec3 {
        if (rdata.len < 5) return error.InvalidNsec3;
        const hash_algorithm = rdata[0];
        const flags = rdata[1];
        const iterations = std.mem.readInt(u16, rdata[2..4], .big);
        const salt_len = rdata[4];
        const hash_len_pos = 5 + @as(usize, salt_len);
        if (hash_len_pos >= rdata.len) return error.InvalidNsec3;
        const hash_len = rdata[hash_len_pos];
        const hash_start = hash_len_pos + 1;
        if (hash_len == 0 or hash_start + hash_len > rdata.len) return error.InvalidNsec3;
        const bitmaps = rdata[hash_start + hash_len ..];
        if (!isValidTypeBitmaps(bitmaps)) return error.InvalidNsec3;
        return .{
            .hash_algorithm = hash_algorithm,
            .flags = flags,
            .iterations = iterations,
            .salt = rdata[5..hash_len_pos],
            .next_hashed_owner = rdata[hash_start .. hash_start + hash_len],
            .type_bitmaps = bitmaps,
        };
    }

    pub fn isOptOut(self: *const Nsec3) bool {
        return (self.flags & 0x01) != 0;
    }

    /// RFC 5155 §3.1.2: Bits 0-6 (0xFE) are unassigned; records with unknown flags MUST be ignored.
    pub fn hasUnknownFlags(self: *const Nsec3) bool {
        return (self.flags & 0xfe) != 0;
    }

    pub fn hasType(self: *const Nsec3, rtype: u16) bool {
        return typeBitmapContains(self.type_bitmaps, rtype);
    }

    pub fn hasAnyDataType(self: *const Nsec3) bool {
        return typeBitmapHasDataType(self.type_bitmaps);
    }
};

/// RFC 4034 Appendix B DNSKEY Key Tag calculation.
pub fn computeKeyTag(dnskey_rdata: []const u8) u16 {
    var ac: u32 = 0;
    for (dnskey_rdata, 0..) |b, i| {
        if ((i & 1) == 1) {
            ac += b;
        } else {
            ac += @as(u32, b) << 8;
        }
    }
    ac += (ac >> 16) & 0xffff;
    return @truncate(ac);
}

/// Validates RFC 4034 §4.1.2 / RFC 5155 §3.2.1 type bitmaps (strictly increasing window numbers, non-empty 1..32 byte blocks, non-zero trailing byte).
pub fn isValidTypeBitmaps(data: []const u8) bool {
    var pos: usize = 0;
    var prev_window: ?u8 = null;
    while (pos < data.len) {
        if (pos + 2 > data.len) return false;
        const window = data[pos];
        const len = data[pos + 1];
        pos += 2;
        if (len == 0 or len > 32 or pos + len > data.len) return false;
        if (prev_window) |pw| {
            if (window <= pw) return false;
        }
        // RFC 4034 §4.1.2: trailing zero octets in bitmap block are forbidden.
        if (data[pos + len - 1] == 0) return false;
        prev_window = window;
        pos += len;
    }
    return true;
}

/// Returns true if `rtype` is set in a validated NSEC/NSEC3 type bitmap.
pub fn typeBitmapContains(data: []const u8, rtype: u16) bool {
    const target_window: u8 = @intCast(rtype >> 8);
    const low: u8 = @truncate(rtype);
    const byte_idx: usize = low >> 3;
    const bit_mask: u8 = @as(u8, 0x80) >> @intCast(low & 7);

    var pos: usize = 0;
    while (pos < data.len) {
        if (pos + 2 > data.len) return false;
        const window = data[pos];
        const len = data[pos + 1];
        pos += 2;
        if (len == 0 or len > 32 or pos + len > data.len) return false;
        if (window == target_window) {
            if (byte_idx >= len) return false;
            return (data[pos + byte_idx] & bit_mask) != 0;
        }
        if (window > target_window) return false;
        pos += len;
    }
    return false;
}

/// Returns true if a validated NSEC/NSEC3 type bitmap contains any RR type other than
/// DNSSEC metadata (`RRSIG(46)` / `NSEC(47)`), used for `qtype == ANY (255)` NODATA checks.
pub fn typeBitmapHasDataType(data: []const u8) bool {
    var pos: usize = 0;
    while (pos < data.len) {
        if (pos + 2 > data.len) return false;
        const window = data[pos];
        const len = data[pos + 1];
        pos += 2;
        if (len == 0 or len > 32 or pos + len > data.len) return false;
        if (window != 0) return true;
        for (data[pos .. pos + len], 0..) |byte, b_idx| {
            if (byte == 0) continue;
            // In window 0, RRSIG is type 46 (byte 5, bit 0x02) and NSEC is type 47 (byte 5, bit 0x01).
            const masked: u8 = if (b_idx == 5) byte & ~@as(u8, 0x03) else byte;
            if (masked != 0) return true;
        }
        pos += len;
    }
    return false;
}

fn parseUncompressedLowerName(buf: []const u8, pos: *usize) !canonical.WireName {
    const start = pos.*;
    var cur = start;
    while (cur < buf.len) {
        const llen = buf[cur];
        if ((llen & 0xc0) != 0) return error.InvalidDnsName;
        cur += 1;
        if (llen == 0) {
            const name = try canonical.WireName.fromRawLower(buf[start..cur]);
            pos.* = cur;
            return name;
        }
        if (cur + llen > buf.len) return error.InvalidDnsName;
        cur += llen;
    }
    return error.InvalidDnsName;
}

/// RFC 1982 §3.2 serial number comparison (s1 < s2 in 32-bit modular arithmetic).
pub fn serialLessThan(s1: u32, s2: u32) bool {
    if (s1 == s2) return false;
    const diff: i32 = @bitCast(s2 -% s1);
    return diff > 0;
}

pub const SigTimeStatus = enum {
    valid,
    not_yet_valid,
    expired,
};

/// Checks `verification_time_epoch` against RFC 4034 / RFC 1982 RRSIG `[inception, expiration]`.
pub fn checkRrsigTime(inception: u32, expiration: u32, verification_time_epoch: i64) SigTimeStatus {
    const now32: u32 = @truncate(@as(u64, @bitCast(verification_time_epoch)));
    // An RRSIG with expiration strictly before inception is invalid/expired.
    if (serialLessThan(expiration, inception)) return .expired;
    if (serialLessThan(now32, inception)) return .not_yet_valid;
    if (serialLessThan(expiration, now32)) return .expired;
    return .valid;
}

/// RFC 4648 §7 Base32hex (unpadded, case-insensitive) decoder for NSEC3 owner labels.
pub fn decodeBase32Hex(input: []const u8, out: []u8) ![]const u8 {
    if (input.len == 0) return error.InvalidBase32Hex;
    var buffer: u32 = 0;
    var bits: u5 = 0;
    var out_len: usize = 0;
    for (input) |ch| {
        const val: u5 = switch (ch) {
            '0'...'9' => @intCast(ch - '0'),
            'A'...'V' => @intCast(10 + (ch - 'A')),
            'a'...'v' => @intCast(10 + (ch - 'a')),
            else => return error.InvalidBase32Hex,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (out_len >= out.len) return error.BufferTooSmall;
            out[out_len] = @truncate(buffer >> bits);
            out_len += 1;
        }
    }
    // Non-zero trailing padding bits are invalid.
    if (bits > 0) {
        const mask: u32 = (@as(u32, 1) << bits) - 1;
        if ((buffer & mask) != 0) return error.InvalidBase32Hex;
    }
    return out[0..out_len];
}

/// RFC 4648 §7 unpadded uppercase Base32hex encoder for NSEC3 hashes.
pub fn encodeBase32Hex(input: []const u8, out: []u8) ![]const u8 {
    const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    var buffer: u16 = 0;
    var bits: u4 = 0;
    var out_len: usize = 0;
    for (input) |b| {
        buffer = (buffer << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            if (out_len >= out.len) return error.BufferTooSmall;
            out[out_len] = alphabet[@intCast((buffer >> bits) & 0x1f)];
            out_len += 1;
        }
    }
    if (bits > 0) {
        if (out_len >= out.len) return error.BufferTooSmall;
        const shift: u4 = 5 - bits;
        out[out_len] = alphabet[@intCast((buffer << shift) & 0x1f)];
        out_len += 1;
    }
    return out[0..out_len];
}

/// Formats a Unix epoch timestamp (seconds) as ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn formatIso8601Utc(epoch_sec: i64, buf: *[32]u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    const days = @divFloor(epoch_sec, 86400);
    const day_secs: u64 = @intCast(@mod(epoch_sec, 86400));
    const hour = day_secs / 3600;
    const minute = (day_secs % 3600) / 60;
    const second = day_secs % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm, signed-safe).
    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = y + @as(i64, @intFromBool(month <= 2));
    if (year >= 0) {
        const uyear: u64 = @intCast(year);
        w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{ uyear, month, day, hour, minute, second }) catch unreachable;
    } else {
        w.print("-{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{ @abs(year), month, day, hour, minute, second }) catch unreachable;
    }
    return buf[0..w.end];
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS+00:00` / `-00:00`).
pub fn parseIso8601Utc(text: []const u8) !i64 {
    if (text.len < 20) return error.InvalidTimestamp;
    if (text[4] != '-' or text[7] != '-' or (text[10] != 'T' and text[10] != 't') or text[13] != ':' or text[16] != ':') {
        return error.InvalidTimestamp;
    }
    const year = try parseDigits(i64, text[0..4]);
    const month = try parseDigits(u32, text[5..7]);
    const day = try parseDigits(u32, text[8..10]);
    const hour = try parseDigits(u32, text[11..13]);
    const minute = try parseDigits(u32, text[14..16]);
    const second = try parseDigits(u32, text[17..19]);

    const tz = text[19..];
    var tz_offset_sec: i64 = 0;
    if (std.mem.eql(u8, tz, "Z") or std.mem.eql(u8, tz, "z")) {
        tz_offset_sec = 0;
    } else if (tz.len == 6 and (tz[0] == '+' or tz[0] == '-') and tz[3] == ':') {
        const off_h = try parseDigits(u32, tz[1..3]);
        const off_m = try parseDigits(u32, tz[4..6]);
        if (off_h > 23 or off_m > 59) return error.InvalidTimestamp;
        const mag: i64 = @as(i64, off_h) * 3600 + @as(i64, off_m) * 60;
        tz_offset_sec = if (tz[0] == '+') mag else -mag;
    } else {
        return error.InvalidTimestamp;
    }

    const base = try civilToEpoch(year, month, day, hour, minute, second);
    return base - tz_offset_sec;
}

/// Parses a DNSSEC `YYYYMMDDHHMMSS` UTC timestamp.
pub fn parseCompactUtc(text: []const u8) !i64 {
    if (text.len != 14) return error.InvalidTimestamp;
    const year = try parseDigits(i64, text[0..4]);
    const month = try parseDigits(u32, text[4..6]);
    const day = try parseDigits(u32, text[6..8]);
    const hour = try parseDigits(u32, text[8..10]);
    const minute = try parseDigits(u32, text[10..12]);
    const second = try parseDigits(u32, text[12..14]);
    return civilToEpoch(year, month, day, hour, minute, second);
}

/// Parses `--verify-time` accepting ISO-8601 UTC, `YYYYMMDDHHMMSS`, Unix seconds, or relative offset `[+-]<n>[s|m|h|d]`.
pub fn parseVerifyTime(text: []const u8, base_epoch: i64) !i64 {
    if (text.len == 0) return error.InvalidVerifyTime;
    if (text[0] == '+' or text[0] == '-') {
        if (text.len < 3) return error.InvalidVerifyTime;
        const unit = text[text.len - 1];
        const mult: i64 = switch (unit) {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            else => return error.InvalidVerifyTime,
        };
        const mag = std.fmt.parseInt(i64, text[1 .. text.len - 1], 10) catch return error.InvalidVerifyTime;
        if (mag < 0) return error.InvalidVerifyTime;
        const delta = std.math.mul(i64, mag, mult) catch return error.InvalidVerifyTime;
        return if (text[0] == '+')
            std.math.add(i64, base_epoch, delta) catch error.InvalidVerifyTime
        else
            std.math.sub(i64, base_epoch, delta) catch error.InvalidVerifyTime;
    }
    if (std.mem.findScalar(u8, text, 'T') != null or std.mem.findScalar(u8, text, 't') != null) {
        return parseIso8601Utc(text) catch error.InvalidVerifyTime;
    }
    // 14-digit YYYYMMDDHHMMSS vs Unix epoch seconds
    if (text.len == 14 and allDigits(text)) {
        return parseCompactUtc(text) catch error.InvalidVerifyTime;
    }
    if (allDigits(text)) {
        return std.fmt.parseInt(i64, text, 10) catch error.InvalidVerifyTime;
    }
    return error.InvalidVerifyTime;
}

fn allDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| if (!std.ascii.isDigit(ch)) return false;
    return true;
}

fn parseDigits(comptime T: type, text: []const u8) !T {
    if (!allDigits(text)) return error.InvalidTimestamp;
    return std.fmt.parseInt(T, text, 10) catch error.InvalidTimestamp;
}

fn civilToEpoch(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) !i64 {
    if (year < 1970 or year > 9999) return error.InvalidTimestamp;
    if (month < 1 or month > 12 or hour > 23 or minute > 59 or second > 59) return error.InvalidTimestamp;
    const max_day = daysInMonth(year, month);
    if (day < 1 or day > max_day) return error.InvalidTimestamp;

    const y = year - @as(i64, @intFromBool(month <= 2));
    const era = @divFloor(y, 400);
    const yoe: i64 = y - era * 400;
    const m_adj: i64 = if (month > 2) @as(i64, month) - 3 else @as(i64, month) + 9;
    const doy = @divFloor(153 * m_adj + 2, 5) + @as(i64, day) - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + @as(i64, second);
}

fn daysInMonth(year: i64, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if ((@rem(year, 4) == 0 and @rem(year, 100) != 0) or @rem(year, 400) == 0) 29 else 28,
        else => 0,
    };
}
