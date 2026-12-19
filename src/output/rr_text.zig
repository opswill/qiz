// Resource-record RDATA text formatting for DNS output.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const dns_text = @import("dns_text.zig");
const Style = @import("style.zig").Style;

pub fn print(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rtype: u16, rdata: []const u8) !void {
    switch (rtype) {
        1 => if (rdata.len == 4) try w.print("{d}.{d}.{d}.{d}\n", .{ rdata[0], rdata[1], rdata[2], rdata[3] }) else try hexRdata(w, rdata),
        28 => if (rdata.len == 16) try printIpv6(w, rdata[0..16].*) else try hexRdata(w, rdata),
        2, 5, 12, 39 => try printDomainOnly(w, allocator, opts, packet, rdata),
        13 => try printHinfo(w, rdata),
        15 => try printMx(w, allocator, opts, packet, rdata),
        6 => try printSoa(w, allocator, opts, packet, rdata),
        16, 99 => try printTxt(w, rdata),
        17 => try printRp(w, allocator, opts, packet, rdata),
        29 => try printLoc(w, rdata),
        33 => try printSrv(w, allocator, opts, packet, rdata),
        35 => try printNaptr(w, allocator, opts, packet, rdata),
        37 => try printCert(w, rdata),
        43, 59 => try printDsLike(w, rdata),
        44 => try printSshfp(w, rdata),
        46 => try printRrsig(w, allocator, opts, packet, rdata),
        47 => try printNsec(w, allocator, opts, packet, rdata),
        48, 60 => try printDnskey(w, rdata),
        50 => try printNsec3(w, rdata),
        51 => try printNsec3Param(w, rdata),
        52, 53 => try printTlsa(w, rdata),
        61 => try printOpenpgpkey(w, rdata),
        62 => try printCsync(w, rdata),
        63 => try printZonemd(w, rdata),
        64, 65 => try printSvcb(w, allocator, opts, packet, rdata),
        257 => try printCaa(w, rdata),
        256 => try printUri(w, rdata),
        else => try hexRdata(w, rdata),
    }
}

fn rdataOffset(packet: []const u8, rdata: []const u8) ?usize {
    const p_start = @intFromPtr(packet.ptr);
    const r_start = @intFromPtr(rdata.ptr);
    if (r_start < p_start) return null;
    const off = r_start - p_start;
    if (off > packet.len or rdata.len > packet.len - off) return null;
    return off;
}

fn printDomainOnly(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off;
    var buf: [255]u8 = undefined;
    const name = dns.reconstructNameInto(packet, &pos, &buf) catch return hexRdata(w, rdata);
    if (pos != off + rdata.len) return hexRdata(w, rdata);
    try dns_text.writeName(w, allocator, opts, name);
    try w.writeByte('\n');
}

fn printHinfo(w: *std.Io.Writer, rdata: []const u8) !void {
    var pos: usize = 0;
    const cpu = readCharacterString(rdata, &pos) orelse return hexRdata(w, rdata);
    const os = readCharacterString(rdata, &pos) orelse return hexRdata(w, rdata);
    if (pos != rdata.len) return hexRdata(w, rdata);
    try writeQuotedString(w, cpu);
    try w.writeByte(' ');
    try writeQuotedString(w, os);
    try w.writeByte('\n');
}

fn printMx(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    if (rdata.len < 3) return hexRdata(w, rdata);
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off + 2;
    var buf: [255]u8 = undefined;
    const name = dns.reconstructNameInto(packet, &pos, &buf) catch return hexRdata(w, rdata);
    if (pos != off + rdata.len) return hexRdata(w, rdata);
    try w.print("{d} ", .{std.mem.readInt(u16, rdata[0..2], .big)});
    try dns_text.writeName(w, allocator, opts, name);
    try w.writeByte('\n');
}

fn isValidTxt(rdata: []const u8) bool {
    var pos: usize = 0;
    while (pos < rdata.len) {
        const len = rdata[pos];
        pos += 1;
        if (pos + len > rdata.len) return false;
        pos += len;
    }
    return true;
}

fn printTxt(w: *std.Io.Writer, rdata: []const u8) !void {
    if (!isValidTxt(rdata)) return hexRdata(w, rdata);
    var pos: usize = 0;
    while (pos < rdata.len) {
        const len = rdata[pos];
        pos += 1;
        try writeQuotedString(w, rdata[pos .. pos + len]);
        pos += len;
        if (pos < rdata.len) try w.writeByte(' ');
    }
    try w.writeByte('\n');
}

pub fn printVerboseTxt(w: *std.Io.Writer, rdata: []const u8) !void {
    return printVerboseTxtStyled(w, Style.init(false), rdata);
}

pub fn printVerboseTxtStyled(w: *std.Io.Writer, s: Style, rdata: []const u8) !void {
    try s.write(w, .rr_type, "TXT");
    try w.writeByte('\n');
    if (!isValidTxt(rdata)) return hexRdata(w, rdata);
    var pos: usize = 0;
    var index: usize = 1;
    while (pos < rdata.len) : (index += 1) {
        const len = rdata[pos];
        pos += 1;
        try s.print(w, .label, "String {d}:", .{index});
        try w.writeByte(' ');
        try writeQuotedString(w, rdata[pos .. pos + len]);
        try w.writeByte('\n');
        pos += len;
    }
}

const SoaRecord = struct {
    mname_buf: [255]u8 = undefined,
    mname_len: usize = 0,
    rname_buf: [255]u8 = undefined,
    rname_len: usize = 0,
    serial: u32 = 0,
    refresh: u32 = 0,
    retry: u32 = 0,
    expire: u32 = 0,
    minimum: u32 = 0,

    fn mname(self: *const SoaRecord) []const u8 {
        return self.mname_buf[0..self.mname_len];
    }

    fn rname(self: *const SoaRecord) []const u8 {
        return self.rname_buf[0..self.rname_len];
    }
};

fn parseSoa(packet: []const u8, rdata: []const u8, out: *SoaRecord) bool {
    const off = rdataOffset(packet, rdata) orelse return false;
    var pos: usize = off;
    const mname = dns.reconstructNameInto(packet, &pos, &out.mname_buf) catch return false;
    const rname = dns.reconstructNameInto(packet, &pos, &out.rname_buf) catch return false;
    if (pos + 20 != off + rdata.len) return false;
    out.mname_len = mname.len;
    out.rname_len = rname.len;
    out.serial = std.mem.readInt(u32, packet[pos..][0..4], .big);
    out.refresh = std.mem.readInt(u32, packet[pos + 4 ..][0..4], .big);
    out.retry = std.mem.readInt(u32, packet[pos + 8 ..][0..4], .big);
    out.expire = std.mem.readInt(u32, packet[pos + 12 ..][0..4], .big);
    out.minimum = std.mem.readInt(u32, packet[pos + 16 ..][0..4], .big);
    return true;
}

fn printSoa(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    var soa: SoaRecord = .{};
    if (!parseSoa(packet, rdata, &soa)) return hexRdata(w, rdata);
    try dns_text.writeName(w, allocator, opts, soa.mname());
    try w.writeByte(' ');
    try dns_text.writeName(w, allocator, opts, soa.rname());
    try w.print(" serial={d} refresh=", .{soa.serial});
    try dns_text.writeDuration(w, soa.refresh);
    try w.writeAll(" retry=");
    try dns_text.writeDuration(w, soa.retry);
    try w.writeAll(" expire=");
    try dns_text.writeDuration(w, soa.expire);
    try w.writeAll(" minimum=");
    try dns_text.writeDuration(w, soa.minimum);
    try w.writeByte('\n');
}

pub fn printVerboseSoa(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    return printVerboseSoaStyled(w, allocator, opts, Style.init(opts.color_enabled), packet, rdata);
}

pub fn printVerboseSoaStyled(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, s: Style, packet: []const u8, rdata: []const u8) !void {
    var soa: SoaRecord = .{};
    if (!parseSoa(packet, rdata, &soa)) return hexRdata(w, rdata);

    try s.write(w, .rr_type, "SOA");
    try w.writeByte('\n');
    try s.write(w, .label, "Primary NS: ");
    try dns_text.writeName(w, allocator, opts, soa.mname());
    try w.writeByte('\n');
    try s.write(w, .label, "Admin:      ");
    try dns_text.writeName(w, allocator, opts, soa.rname());
    try w.writeByte('\n');
    try s.labelFmt(w, "Serial:     ", "{d}\n", .{soa.serial});
    try s.labelFmt(w, "Refresh:    ", "{d}s (", .{soa.refresh});
    try dns_text.writeDuration(w, soa.refresh);
    try w.writeAll(")\n");
    try s.labelFmt(w, "Retry:      ", "{d}s (", .{soa.retry});
    try dns_text.writeDuration(w, soa.retry);
    try w.writeAll(")\n");
    try s.labelFmt(w, "Expire:     ", "{d}s (", .{soa.expire});
    try dns_text.writeDuration(w, soa.expire);
    try w.writeAll(")\n");
    try s.labelFmt(w, "Minimum:    ", "{d}s (", .{soa.minimum});
    try dns_text.writeDuration(w, soa.minimum);
    try w.writeAll(")\n");
}

fn printSrv(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    if (rdata.len < 7) return hexRdata(w, rdata);
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off + 6;
    var buf: [255]u8 = undefined;
    const target = dns.reconstructNameInto(packet, &pos, &buf) catch return hexRdata(w, rdata);
    if (pos != off + rdata.len) return hexRdata(w, rdata);
    try w.print("{d} {d} {d} ", .{
        std.mem.readInt(u16, rdata[0..2], .big),
        std.mem.readInt(u16, rdata[2..4], .big),
        std.mem.readInt(u16, rdata[4..6], .big),
    });
    try dns_text.writeName(w, allocator, opts, target);
    try w.writeByte('\n');
}

fn printNaptr(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    if (rdata.len < 7) return hexRdata(w, rdata);
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = 4;
    const flags = readCharacterString(rdata, &pos) orelse return hexRdata(w, rdata);
    const service = readCharacterString(rdata, &pos) orelse return hexRdata(w, rdata);
    const regexp = readCharacterString(rdata, &pos) orelse return hexRdata(w, rdata);
    var name_pos: usize = off + pos;
    var buf: [255]u8 = undefined;
    const replacement = dns.reconstructNameInto(packet, &name_pos, &buf) catch return hexRdata(w, rdata);
    if (name_pos != off + rdata.len) return hexRdata(w, rdata);
    try w.print("{d} {d} ", .{
        std.mem.readInt(u16, rdata[0..2], .big),
        std.mem.readInt(u16, rdata[2..4], .big),
    });
    try writeQuotedString(w, flags);
    try w.writeByte(' ');
    try writeQuotedString(w, service);
    try w.writeByte(' ');
    try writeQuotedString(w, regexp);
    try w.writeByte(' ');
    try dns_text.writeName(w, allocator, opts, replacement);
    try w.writeByte('\n');
}

fn printRp(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off;
    var mbox_buf: [255]u8 = undefined;
    var txt_buf: [255]u8 = undefined;
    const mbox = dns.reconstructNameInto(packet, &pos, &mbox_buf) catch return hexRdata(w, rdata);
    const txt = dns.reconstructNameInto(packet, &pos, &txt_buf) catch return hexRdata(w, rdata);
    if (pos != off + rdata.len) return hexRdata(w, rdata);
    try dns_text.writeName(w, allocator, opts, mbox);
    try w.writeByte(' ');
    try dns_text.writeName(w, allocator, opts, txt);
    try w.writeByte('\n');
}

fn decodeLocSizeCm(encoded: u8) ?u64 {
    const mantissa: u64 = encoded >> 4;
    const exp: u8 = encoded & 0x0f;
    if (mantissa > 9 or exp > 9) return null;
    var val: u64 = mantissa;
    for (0..exp) |_| val *= 10;
    return val;
}

fn writeLocMeters(w: *std.Io.Writer, cm: u64) !void {
    try w.print("{d}.{d:0>2}m", .{ cm / 100, cm % 100 });
}

fn writeLocAngle(w: *std.Io.Writer, raw: u32, pos_hemi: u8, neg_hemi: u8) !void {
    const origin: u32 = 0x8000_0000;
    const hemi = if (raw >= origin) pos_hemi else neg_hemi;
    const delta: u32 = if (raw >= origin) raw - origin else origin - raw;
    const deg = delta / 3_600_000;
    const rem1 = delta % 3_600_000;
    const min = rem1 / 60_000;
    const rem2 = rem1 % 60_000;
    const sec = rem2 / 1000;
    const msec = rem2 % 1000;
    try w.print("{d} {d} {d}.{d:0>3} {c}", .{ deg, min, sec, msec, hemi });
}

fn printLoc(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len != 16 or rdata[0] != 0) return hexRdata(w, rdata);
    const size_cm = decodeLocSizeCm(rdata[1]) orelse return hexRdata(w, rdata);
    const hp_cm = decodeLocSizeCm(rdata[2]) orelse return hexRdata(w, rdata);
    const vp_cm = decodeLocSizeCm(rdata[3]) orelse return hexRdata(w, rdata);
    const lat = std.mem.readInt(u32, rdata[4..8], .big);
    const lon = std.mem.readInt(u32, rdata[8..12], .big);
    const alt_raw = std.mem.readInt(u32, rdata[12..16], .big);
    const alt_cm: i64 = @as(i64, alt_raw) - 10_000_000;
    try writeLocAngle(w, lat, 'N', 'S');
    try w.writeByte(' ');
    try writeLocAngle(w, lon, 'E', 'W');
    try w.writeByte(' ');
    if (alt_cm < 0) try w.writeByte('-');
    try writeLocMeters(w, @abs(alt_cm));
    try w.writeByte(' ');
    try writeLocMeters(w, size_cm);
    try w.writeByte(' ');
    try writeLocMeters(w, hp_cm);
    try w.writeByte(' ');
    try writeLocMeters(w, vp_cm);
    try w.writeByte('\n');
}

fn printCert(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 5) return hexRdata(w, rdata);
    const cert_type = std.mem.readInt(u16, rdata[0..2], .big);
    const key_tag = std.mem.readInt(u16, rdata[2..4], .big);
    const algorithm = rdata[4];
    try w.print("{d} {d} {d}", .{ cert_type, key_tag, algorithm });
    if (rdata.len > 5) {
        try w.writeByte(' ');
        try writeBase64(w, rdata[5..]);
    }
    try w.writeByte('\n');
}

fn printOpenpgpkey(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len == 0) return hexRdata(w, rdata);
    try writeBase64(w, rdata);
    try w.writeByte('\n');
}

fn printCsync(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 6 or !isValidTypeBitmaps(rdata[6..])) return hexRdata(w, rdata);
    const serial = std.mem.readInt(u32, rdata[0..4], .big);
    const flags = std.mem.readInt(u16, rdata[4..6], .big);
    try w.print("{d} {d}", .{ serial, flags });
    try printTypeBitmaps(w, rdata[6..]);
    try w.writeByte('\n');
}

fn printZonemd(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 6) return hexRdata(w, rdata);
    const serial = std.mem.readInt(u32, rdata[0..4], .big);
    const scheme = rdata[4];
    const hash_alg = rdata[5];
    try w.print("{d} {d} {d} ", .{ serial, scheme, hash_alg });
    try dns_text.writeHex(w, rdata[6..]);
    try w.writeByte('\n');
}

fn printDsLike(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 4) return hexRdata(w, rdata);
    try w.print("{d} {d} {d} ", .{ std.mem.readInt(u16, rdata[0..2], .big), rdata[2], rdata[3] });
    try dns_text.writeHex(w, rdata[4..]);
    try w.writeByte('\n');
}

fn printSshfp(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 2) return hexRdata(w, rdata);
    try w.print("{d} {d} ", .{ rdata[0], rdata[1] });
    try dns_text.writeHex(w, rdata[2..]);
    try w.writeByte('\n');
}

fn printTlsa(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 3) return hexRdata(w, rdata);
    try w.print("{d} {d} {d} ", .{ rdata[0], rdata[1], rdata[2] });
    try dns_text.writeHex(w, rdata[3..]);
    try w.writeByte('\n');
}

fn printRrsig(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    if (rdata.len < 19) return hexRdata(w, rdata);
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off + 18;
    var signer_buf: [255]u8 = undefined;
    const signer = dns.reconstructNameInto(packet, &pos, &signer_buf) catch return hexRdata(w, rdata);
    const end = off + rdata.len;
    if (pos > end) return hexRdata(w, rdata);
    var type_buf: [16]u8 = undefined;
    try w.print("{s} {d} {d} {d} ", .{
        dns_text.typeName(std.mem.readInt(u16, rdata[0..2], .big), &type_buf),
        rdata[2],
        rdata[3],
        std.mem.readInt(u32, rdata[4..8], .big),
    });
    try writeDnssecTimestamp(w, std.mem.readInt(u32, rdata[8..12], .big));
    try w.writeByte(' ');
    try writeDnssecTimestamp(w, std.mem.readInt(u32, rdata[12..16], .big));
    try w.print(" {d} ", .{std.mem.readInt(u16, rdata[16..18], .big)});
    try dns_text.writeName(w, allocator, opts, signer);
    try w.writeByte(' ');
    try writeBase64(w, packet[pos..end]);
    try w.writeByte('\n');
}

/// Formats an unsigned 32-bit DNSSEC Unix epoch timestamp as UTC YYYYMMDDHHMMSS (RFC 4034 §3.2).
fn writeDnssecTimestamp(w: *std.Io.Writer, epoch_sec: u32) !void {
    const secs: u64 = epoch_sec;
    const days = secs / 86400;
    const day_secs = secs % 86400;
    const hour = day_secs / 3600;
    const minute = (day_secs % 3600) / 60;
    const second = day_secs % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    const z = days + 719468;
    const era = z / 146097;
    const doe = z - era * 146097;
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = yoe + era * 400 + @intFromBool(month <= 2);

    try w.print("{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}", .{ year, month, day, hour, minute, second });
}

fn printNsec(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off;
    var next_buf: [255]u8 = undefined;
    const next = dns.reconstructNameInto(packet, &pos, &next_buf) catch return hexRdata(w, rdata);
    const end = off + rdata.len;
    if (pos > end or !isValidTypeBitmaps(packet[pos..end])) return hexRdata(w, rdata);
    try dns_text.writeName(w, allocator, opts, next);
    try printTypeBitmaps(w, packet[pos..end]);
    try w.writeByte('\n');
}

fn printDnskey(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 4) return hexRdata(w, rdata);
    try w.print("{d} {d} {d} ", .{ std.mem.readInt(u16, rdata[0..2], .big), rdata[2], rdata[3] });
    try writeBase64(w, rdata[4..]);
    try w.writeByte('\n');
}

fn printNsec3(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 5) return hexRdata(w, rdata);
    const salt_len = rdata[4];
    const hash_len_pos = 5 + @as(usize, salt_len);
    if (hash_len_pos >= rdata.len) return hexRdata(w, rdata);
    const hash_len = rdata[hash_len_pos];
    const hash_start = hash_len_pos + 1;
    if (hash_start + hash_len > rdata.len) return hexRdata(w, rdata);
    const bitmaps = rdata[hash_start + hash_len ..];
    if (!isValidTypeBitmaps(bitmaps)) return hexRdata(w, rdata);

    try w.print("{d} {d} {d} ", .{ rdata[0], rdata[1], std.mem.readInt(u16, rdata[2..4], .big) });
    if (salt_len == 0) try w.writeByte('-') else try dns_text.writeHex(w, rdata[5..hash_len_pos]);
    try w.writeByte(' ');
    try writeBase32HexNoPad(w, rdata[hash_start .. hash_start + hash_len]);
    try printTypeBitmaps(w, bitmaps);
    try w.writeByte('\n');
}

fn printNsec3Param(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 5) return hexRdata(w, rdata);
    const salt_len = rdata[4];
    if (5 + @as(usize, salt_len) != rdata.len) return hexRdata(w, rdata);
    try w.print("{d} {d} {d} ", .{ rdata[0], rdata[1], std.mem.readInt(u16, rdata[2..4], .big) });
    if (salt_len == 0) try w.writeByte('-') else try dns_text.writeHex(w, rdata[5..]);
    try w.writeByte('\n');
}

fn printCaa(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 2 or 2 + @as(usize, rdata[1]) > rdata.len) return hexRdata(w, rdata);
    const tag_len = rdata[1];
    try w.print("{d} {s} ", .{ rdata[0], rdata[2 .. 2 + tag_len] });
    try writeQuotedString(w, rdata[2 + tag_len ..]);
    try w.writeByte('\n');
}

fn printSvcb(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, packet: []const u8, rdata: []const u8) !void {
    if (rdata.len < 3) return hexRdata(w, rdata);
    const off = rdataOffset(packet, rdata) orelse return hexRdata(w, rdata);
    var pos: usize = off + 2;
    var target_buf: [255]u8 = undefined;
    const target = dns.reconstructNameInto(packet, &pos, &target_buf) catch return hexRdata(w, rdata);
    const end = off + rdata.len;
    if (pos > end) return hexRdata(w, rdata);

    // Pre-validate the TLV stream before writing anything so malformed RDATA falls back cleanly.
    var check = pos;
    while (check < end) {
        if (check + 4 > end) return hexRdata(w, rdata);
        const len = std.mem.readInt(u16, packet[check + 2 ..][0..2], .big);
        check += 4;
        if (check + len > end) return hexRdata(w, rdata);
        check += len;
    }

    try w.print("{d} ", .{std.mem.readInt(u16, rdata[0..2], .big)});
    try dns_text.writeName(w, allocator, opts, target);
    var p = pos;
    while (p < end) {
        const key = std.mem.readInt(u16, packet[p..][0..2], .big);
        const len = std.mem.readInt(u16, packet[p + 2 ..][0..2], .big);
        p += 4;
        try printSvcParam(w, key, packet[p .. p + len]);
        p += len;
    }
    try w.writeByte('\n');
}

fn printUri(w: *std.Io.Writer, rdata: []const u8) !void {
    if (rdata.len < 4) return hexRdata(w, rdata);
    try w.print("{d} {d} ", .{ std.mem.readInt(u16, rdata[0..2], .big), std.mem.readInt(u16, rdata[2..4], .big) });
    try writeQuotedString(w, rdata[4..]);
    try w.writeByte('\n');
}

fn printSvcParam(w: *std.Io.Writer, key: u16, value: []const u8) !void {
    var key_buf: [20]u8 = undefined;
    const name = svcParamName(key, &key_buf);
    switch (key) {
        0 => {
            if (value.len == 0 or value.len % 2 != 0) return printSvcParamHex(w, name, value);
            try w.print(" {s}=", .{name});
            var pos: usize = 0;
            while (pos < value.len) : (pos += 2) {
                if (pos != 0) try w.writeByte(',');
                var param_buf: [20]u8 = undefined;
                try w.writeAll(svcParamName(std.mem.readInt(u16, value[pos..][0..2], .big), &param_buf));
            }
        },
        1 => {
            if (value.len == 0 or !isValidCharacterStringList(value)) return printSvcParamHex(w, name, value);
            var pos: usize = 0;
            var first = true;
            try w.print(" {s}=\"", .{name});
            while (pos < value.len) {
                const item = readCharacterString(value, &pos).?;
                if (!first) try w.writeByte(',');
                first = false;
                try writeEscapedBytes(w, item);
            }
            try w.writeByte('"');
        },
        2 => if (value.len == 0) try w.print(" {s}", .{name}) else try printSvcParamHex(w, name, value),
        3 => if (value.len == 2) try w.print(" {s}={d}", .{ name, std.mem.readInt(u16, value[0..2], .big) }) else try printSvcParamHex(w, name, value),
        4 => {
            if (value.len == 0 or value.len % 4 != 0) return printSvcParamHex(w, name, value);
            try w.print(" {s}=", .{name});
            var pos: usize = 0;
            while (pos < value.len) : (pos += 4) {
                if (pos != 0) try w.writeByte(',');
                try w.print("{d}.{d}.{d}.{d}", .{ value[pos], value[pos + 1], value[pos + 2], value[pos + 3] });
            }
        },
        5 => {
            if (value.len == 0) return printSvcParamHex(w, name, value);
            try w.print(" {s}=", .{name});
            try writeBase64(w, value);
        },
        6 => {
            if (value.len == 0 or value.len % 16 != 0) return printSvcParamHex(w, name, value);
            try w.print(" {s}=", .{name});
            var pos: usize = 0;
            while (pos < value.len) : (pos += 16) {
                if (pos != 0) try w.writeByte(',');
                try dns.writeIpv6(w, value[pos..][0..16].*);
            }
        },
        7 => {
            if (value.len == 0) return printSvcParamHex(w, name, value);
            try w.print(" {s}=", .{name});
            try writeQuotedString(w, value);
        },
        else => try printSvcParamHex(w, name, value),
    }
}

fn printSvcParamHex(w: *std.Io.Writer, name: []const u8, value: []const u8) !void {
    try w.print(" {s}=", .{name});
    try dns_text.writeHex(w, value);
}

fn svcParamName(key: u16, buf: *[20]u8) []const u8 {
    return switch (key) {
        0 => "mandatory",
        1 => "alpn",
        2 => "no-default-alpn",
        3 => "port",
        4 => "ipv4hint",
        5 => "ech",
        6 => "ipv6hint",
        7 => "dohpath",
        else => std.mem.print(buf, "key{d}", .{key}) catch "key",
    };
}

fn isValidTypeBitmaps(data: []const u8) bool {
    var pos: usize = 0;
    while (pos < data.len) {
        if (pos + 2 > data.len) return false;
        const len = data[pos + 1];
        pos += 2;
        if (len == 0 or len > 32 or pos + len > data.len) return false;
        pos += len;
    }
    return true;
}

fn printTypeBitmaps(w: *std.Io.Writer, data: []const u8) !void {
    var pos: usize = 0;
    while (pos < data.len) {
        const window = data[pos];
        const len = data[pos + 1];
        pos += 2;
        for (data[pos .. pos + len], 0..) |octet, i| {
            for (0..8) |bit| {
                if ((octet & (@as(u8, 0x80) >> @intCast(bit))) != 0) {
                    const code: u16 = @as(u16, window) * 256 + @as(u16, @intCast(i * 8 + bit));
                    var type_buf: [16]u8 = undefined;
                    try w.print(" {s}", .{dns_text.typeName(code, &type_buf)});
                }
            }
        }
        pos += len;
    }
}

fn readCharacterString(data: []const u8, pos: *usize) ?[]const u8 {
    if (pos.* >= data.len) return null;
    const len = data[pos.*];
    pos.* += 1;
    if (pos.* + len > data.len) return null;
    defer pos.* += len;
    return data[pos.* .. pos.* + len];
}

fn isValidCharacterStringList(data: []const u8) bool {
    var pos: usize = 0;
    while (pos < data.len) _ = readCharacterString(data, &pos) orelse return false;
    return true;
}

fn writeQuotedString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    try writeEscapedBytes(w, text);
    try w.writeByte('"');
}

fn writeEscapedBytes(w: *std.Io.Writer, text: []const u8) !void {
    for (text) |b| {
        if (b == '"' or b == '\\') {
            try w.writeByte('\\');
            try w.writeByte(b);
        } else if (b < 0x20 or b >= 0x7f) {
            try w.print("\\{d:0>3}", .{b});
        } else {
            try w.writeByte(b);
        }
    }
}

/// Zero-allocation chunked Base64 writer.
fn writeBase64(w: *std.Io.Writer, bytes: []const u8) !void {
    const encoder = std.base64.standard.Encoder;
    var out: [64]u8 = undefined;
    var i: usize = 0;
    while (i < bytes.len) {
        const chunk_len = @min(@as(usize, 48), bytes.len - i);
        const encoded = encoder.encode(out[0..encoder.calcSize(chunk_len)], bytes[i .. i + chunk_len]);
        try w.writeAll(encoded);
        i += chunk_len;
    }
}

/// RFC 4648 §7 / RFC 5155 §3.2 unpadded Base32hex encoder for NSEC3 next hashed owner names.
fn writeBase32HexNoPad(w: *std.Io.Writer, bytes: []const u8) !void {
    const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    var buffer: u16 = 0;
    var bits: u4 = 0;
    for (bytes) |b| {
        buffer = (buffer << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            try w.writeByte(alphabet[@intCast((buffer >> bits) & 0x1f)]);
        }
    }
    if (bits > 0) {
        const shift: u4 = 5 - bits;
        try w.writeByte(alphabet[@intCast((buffer << shift) & 0x1f)]);
    }
}

fn hexRdata(w: *std.Io.Writer, rdata: []const u8) !void {
    try w.print("\\# {d}", .{rdata.len});
    for (rdata) |b| try w.print(" {x:0>2}", .{b});
    try w.writeByte('\n');
}

fn printIpv6(w: *std.Io.Writer, bytes: [16]u8) !void {
    try dns.writeIpv6(w, bytes);
    try w.writeByte('\n');
}
