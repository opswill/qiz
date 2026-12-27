// DNS wire-format encoding, decoding, and response validation helpers.
const std = @import("std");

pub const Header = struct {
    id: u16,
    qr: u1,
    opcode: u4,
    aa: u1,
    tc: u1,
    rd: u1,
    ra: u1,
    z: u1,
    ad: u1,
    cd: u1,
    rcode: u4,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
};

pub const ResourceRecord = struct {
    name: []u8,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: []const u8,
};

pub const RawWireName = struct {
    buf: [255]u8 = @splat(0),
    len: usize = 1,

    pub fn slice(self: *const RawWireName) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const RawResourceRecord = struct {
    owner: RawWireName,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata_offset: usize,
    rdata: []const u8,
};

pub const DnsPacketBuilder = struct {
    allocator: std.mem.Allocator,
    id: u16 = 0,
    rd: u1 = 1,
    cd: u1 = 0,
    ad: u1 = 0,
    qdcount: u16 = 0,
    arcount: u16 = 0,
    sections: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator) DnsPacketBuilder {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *DnsPacketBuilder) void {
        self.sections.deinit(self.allocator);
    }

    pub fn addQuestion(self: *DnsPacketBuilder, qname: []const u8, qtype: u16, qclass: u16) !void {
        const start = self.sections.items.len;
        errdefer self.sections.shrinkRetainingCapacity(start);
        try name.appendWire(&self.sections, self.allocator, qname);
        try appendInt(&self.sections, self.allocator, u16, qtype);
        try appendInt(&self.sections, self.allocator, u16, qclass);
        self.qdcount += 1;
    }

    pub fn addEdnsOpt(self: *DnsPacketBuilder, opt: *const edns.EdnsOpt) !void {
        const before = self.sections.items.len;
        errdefer self.sections.shrinkRetainingCapacity(before);
        try self.sections.append(self.allocator, 0);
        try appendInt(&self.sections, self.allocator, u16, 41);
        try appendInt(&self.sections, self.allocator, u16, opt.udp_size);
        const ttl = (@as(u32, opt.extended_rcode) << 24) |
            (@as(u32, opt.version) << 16) |
            ((@as(u32, opt.z) & 0x7fff) | if (opt.dnssec_ok) @as(u32, 0x8000) else 0);
        try appendInt(&self.sections, self.allocator, u32, ttl);
        const start = self.sections.items.len;
        try appendInt(&self.sections, self.allocator, u16, 0);
        var len: usize = 0;
        for (opt.options) |item| {
            if (item.data.len > std.math.maxInt(u16) - 4 or len > std.math.maxInt(u16) - 4 - item.data.len) return error.MessageTooLarge;
            try appendInt(&self.sections, self.allocator, u16, @backingInt(item.code));
            try appendInt(&self.sections, self.allocator, u16, @intCast(item.data.len));
            try self.sections.appendSlice(self.allocator, item.data);
            len += 4 + item.data.len;
        }
        std.mem.writeInt(u16, self.sections.items[start..][0..2], @intCast(len), .big);
        self.arcount += 1;
    }

    pub fn build(self: *DnsPacketBuilder) ![]u8 {
        if (self.sections.items.len > std.math.maxInt(u16) - 12) return error.MessageTooLarge;
        var out = try std.ArrayList(u8).initCapacity(self.allocator, 12 + self.sections.items.len);
        errdefer out.deinit(self.allocator);
        try appendInt(&out, self.allocator, u16, self.id);
        const flags: u16 = (@as(u16, self.rd) << 8) | (@as(u16, self.ad) << 5) | (@as(u16, self.cd) << 4);
        try appendInt(&out, self.allocator, u16, flags);
        try appendInt(&out, self.allocator, u16, self.qdcount);
        try appendInt(&out, self.allocator, u16, 0);
        try appendInt(&out, self.allocator, u16, 0);
        try appendInt(&out, self.allocator, u16, self.arcount);
        try out.appendSlice(self.allocator, self.sections.items);
        return out.toOwnedSlice(self.allocator);
    }
};

pub const name = struct {
    pub fn appendWire(out: *std.ArrayList(u8), allocator: std.mem.Allocator, text: []const u8) !void {
        if (text.len == 0 or std.mem.eql(u8, text, ".")) return out.append(allocator, 0);
        const start = out.items.len;
        errdefer out.shrinkRetainingCapacity(start);

        var rest = if (std.mem.endsWith(u8, text, ".")) text[0 .. text.len - 1] else text;
        if (rest.len == 0 or std.mem.endsWith(u8, rest, ".")) return error.InvalidDnsName;
        var total: usize = 1;
        while (rest.len != 0) {
            const dot = std.mem.findScalar(u8, rest, '.') orelse rest.len;
            const label = rest[0..dot];
            if (label.len == 0 or label.len > 63) return error.InvalidDnsName;
            total += 1 + label.len;
            if (total > 255) return error.InvalidDnsName;
            try out.append(allocator, @intCast(label.len));
            try out.appendSlice(allocator, label);
            rest = if (dot == rest.len) "" else rest[dot + 1 ..];
        }
        try out.append(allocator, 0);
    }
};

pub fn parseHeader(packet: []const u8) !Header {
    if (packet.len < 12) return error.PacketTooShort;
    const flags = std.mem.readInt(u16, packet[2..4], .big);
    return .{
        .id = std.mem.readInt(u16, packet[0..2], .big),
        .qr = @intCast((flags >> 15) & 1),
        .opcode = @intCast((flags >> 11) & 0xf),
        .aa = @intCast((flags >> 10) & 1),
        .tc = @intCast((flags >> 9) & 1),
        .rd = @intCast((flags >> 8) & 1),
        .ra = @intCast((flags >> 7) & 1),
        .z = @intCast((flags >> 6) & 1),
        .ad = @intCast((flags >> 5) & 1),
        .cd = @intCast((flags >> 4) & 1),
        .rcode = @intCast(flags & 0xf),
        .qdcount = std.mem.readInt(u16, packet[4..6], .big),
        .ancount = std.mem.readInt(u16, packet[6..8], .big),
        .nscount = std.mem.readInt(u16, packet[8..10], .big),
        .arcount = std.mem.readInt(u16, packet[10..12], .big),
    };
}

pub fn reconstructName(packet: []const u8, pos: *usize, allocator: std.mem.Allocator) ![]u8 {
    var writer: std.Io.Writer.Allocating = .init(allocator);
    errdefer writer.deinit();
    reconstructNameWrite(packet, pos, &writer.writer, 0) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    return writer.toOwnedSlice();
}

pub fn reconstructNameInto(packet: []const u8, pos: *usize, buf: []u8) ![]u8 {
    var stream = std.Io.Writer.fixed(buf);
    try reconstructNameWrite(packet, pos, &stream, 0);
    return stream.buffered();
}

/// Decodes a possibly compressed DNS domain name directly into uncompressed raw
/// wire labels terminated by 0x00, preserving original label octets losslessly.
pub fn decodeRawName(packet: []const u8, pos: *usize, min_offset: usize) !RawWireName {
    var labels = NameLabels.init(packet, pos.*, min_offset);
    var out: RawWireName = .{ .len = 0 };
    while (try labels.next()) |label| {
        if (out.len + 1 + label.len + 1 > out.buf.len) return error.InvalidDnsName;
        out.buf[out.len] = @intCast(label.len);
        out.len += 1;
        @memcpy(out.buf[out.len .. out.len + label.len], label);
        out.len += label.len;
    }
    out.buf[out.len] = 0;
    out.len += 1;
    pos.* = labels.end.?;
    return out;
}

/// Zero-allocation resource record parser preserving lossless wire owner labels
/// and exact RDATA byte offsets within `packet`.
pub fn parseRawResourceRecord(packet: []const u8, pos: *usize) !RawResourceRecord {
    const min_offset: usize = if (pos.* >= 12) 12 else 0;
    const owner = try decodeRawName(packet, pos, min_offset);
    if (pos.* + 10 > packet.len) return error.PacketTooShort;
    const rtype = std.mem.readInt(u16, packet[pos.*..][0..2], .big);
    const class = std.mem.readInt(u16, packet[pos.* + 2 ..][0..2], .big);
    const ttl = std.mem.readInt(u32, packet[pos.* + 4 ..][0..4], .big);
    const rdlen = std.mem.readInt(u16, packet[pos.* + 8 ..][0..2], .big);
    pos.* += 10;
    if (pos.* + rdlen > packet.len) return error.PacketTooShort;
    const rdata_offset = pos.*;
    pos.* += rdlen;
    return .{
        .owner = owner,
        .rtype = rtype,
        .class = class,
        .ttl = ttl,
        .rdata_offset = rdata_offset,
        .rdata = packet[rdata_offset .. rdata_offset + rdlen],
    };
}

fn reconstructNameWrite(packet: []const u8, pos: *usize, w: *std.Io.Writer, min_offset: usize) !void {
    var labels = NameLabels.init(packet, pos.*, min_offset);
    var first = true;
    while (try labels.next()) |label| {
        if (!first) try w.writeByte('.');
        first = false;
        try writeEscapedLabel(w, label);
    }
    if (first) try w.writeByte('.');
    pos.* = labels.end.?;
}

fn writeEscapedLabel(w: *std.Io.Writer, label: []const u8) !void {
    for (label) |ch| {
        if (ch == '.' or ch == '\\') {
            try w.writeByte('\\');
            try w.writeByte(ch);
        } else if (ch <= 0x20 or ch >= 0x7f) {
            // RFC 1035 §5.1 decimal escape prevents control/whitespace injection.
            try w.print("\\{d:0>3}", .{ch});
        } else {
            try w.writeByte(ch);
        }
    }
}

const max_compression_pointers: usize = 128;

const NameLabels = struct {
    packet: []const u8,
    cursor: usize,
    end: ?usize = null,
    min_offset: usize,
    pointer_limit: usize,
    pointer_hops: usize = 0,
    wire_len: usize = 1,

    fn init(packet: []const u8, start: usize, min_offset: usize) NameLabels {
        return .{ .packet = packet, .cursor = start, .min_offset = min_offset, .pointer_limit = start };
    }

    fn next(self: *NameLabels) !?[]const u8 {
        while (true) {
            const p = self.cursor;
            if (p >= self.packet.len) return error.PacketTooShort;
            const len = self.packet[p];
            if ((len & 0xc0) == 0xc0) {
                if (self.packet.len - p < 2) return error.PacketTooShort;
                const ptr = (@as(usize, len & 0x3f) << 8) | self.packet[p + 1];
                // Each pointer must reference an earlier name past the DNS header, preventing cycles and header spoofing.
                if (ptr < self.min_offset or ptr >= self.pointer_limit) return error.BadCompressionPointer;
                self.pointer_hops += 1;
                if (self.pointer_hops > max_compression_pointers) return error.BadCompressionPointer;
                self.pointer_limit = ptr;
                if (self.end == null) self.end = p + 2;
                self.cursor = ptr;
                continue;
            }
            if ((len & 0xc0) != 0) return error.InvalidDnsName;
            self.cursor = p + 1;
            if (len == 0) {
                if (self.end == null) self.end = self.cursor;
                return null;
            }
            if (len > self.packet.len - self.cursor) return error.PacketTooShort;
            self.wire_len += 1 + @as(usize, len);
            if (self.wire_len > 255) return error.InvalidDnsName;
            const label = self.packet[self.cursor..][0..len];
            self.cursor += len;
            return label;
        }
    }
};

pub fn parseResourceRecord(packet: []const u8, pos: *usize, allocator: std.mem.Allocator) !ResourceRecord {
    const min_offset: usize = if (pos.* >= 12) 12 else 0;
    var writer: std.Io.Writer.Allocating = .init(allocator);
    errdefer writer.deinit();
    reconstructNameWrite(packet, pos, &writer.writer, min_offset) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    const rr_name = try writer.toOwnedSlice();
    errdefer allocator.free(rr_name);
    if (pos.* + 10 > packet.len) return error.PacketTooShort;
    const rtype = std.mem.readInt(u16, packet[pos.*..][0..2], .big);
    const class = std.mem.readInt(u16, packet[pos.* + 2 ..][0..2], .big);
    const ttl = std.mem.readInt(u32, packet[pos.* + 4 ..][0..4], .big);
    const rdlen = std.mem.readInt(u16, packet[pos.* + 8 ..][0..2], .big);
    pos.* += 10;
    if (pos.* + rdlen > packet.len) return error.PacketTooShort;
    defer pos.* += rdlen;
    return .{ .name = rr_name, .rtype = rtype, .class = class, .ttl = ttl, .rdata = packet[pos.* .. pos.* + rdlen] };
}

pub fn extractIpFromRdata(rtype: u16, rdata: []const u8, allocator: std.mem.Allocator) !?[]u8 {
    if (rtype == 1 and rdata.len == 4) return try allocator.print("{d}.{d}.{d}.{d}", .{ rdata[0], rdata[1], rdata[2], rdata[3] });
    if (rtype == 28 and rdata.len == 16) {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        writeIpv6(&out.writer, rdata[0..16].*) catch return error.OutOfMemory;
        return @as(?[]u8, try out.toOwnedSlice());
    }
    return null;
}

pub fn writeIpv6(w: *std.Io.Writer, bytes: [16]u8) !void {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*group, i| group.* = std.mem.readInt(u16, bytes[i * 2 ..][0..2], .big);

    const run = longestZeroRun(&groups);
    var i: usize = 0;
    var wrote = false;
    var after_compression = false;
    while (i < groups.len) {
        if (run.len >= 2 and i == run.start) {
            try w.writeAll("::");
            wrote = true;
            after_compression = true;
            i += run.len;
            continue;
        }
        if (wrote and !after_compression) try w.writeByte(':');
        try w.print("{x}", .{groups[i]});
        wrote = true;
        after_compression = false;
        i += 1;
    }
}

fn longestZeroRun(groups: *const [8]u16) struct { start: usize, len: usize } {
    var best_start: usize = 0;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < groups.len) {
        if (groups[i] != 0) {
            i += 1;
            continue;
        }
        const start = i;
        while (i < groups.len and groups[i] == 0) i += 1;
        const len = i - start;
        if (len > best_len) {
            best_start = start;
            best_len = len;
        }
    }
    return .{ .start = best_start, .len = best_len };
}

pub const edns = struct {
    pub const OptionCode = enum(u16) {
        NSID = 3,
        DAU = 5,
        DHU = 6,
        N3U = 7,
        CLIENT_SUBNET = 8,
        COOKIE = 10,
        TCP_KEEPALIVE = 11,
        PADDING = 12,
        EXTENDED_DNS_ERROR = 15,
        REPORT_CHANNEL = 18,
        _,

        pub fn fromU16(value: u16) OptionCode {
            return @fromBackingInt(@intCast(value));
        }
    };

    pub const EdnsOption = struct {
        code: OptionCode,
        data: []const u8,
    };

    pub const EdnsOpt = struct {
        udp_size: u16,
        extended_rcode: u8,
        version: u8,
        dnssec_ok: bool,
        z: u16,
        options: []EdnsOption,

        pub fn deinitView(self: *const EdnsOpt, allocator: std.mem.Allocator) void {
            allocator.free(self.options);
        }
    };

    pub const EcsOption = struct {
        family: u16,
        source_prefix_length: u8,
        scope_prefix_length: u8 = 0,
        address: []const u8,

        pub fn fromCidr(cidr: []const u8, allocator: std.mem.Allocator) !EcsOption {
            const slash = std.mem.findScalar(u8, cidr, '/') orelse return error.InvalidEcs;
            const addr_text = cidr[0..slash];
            const prefix = std.fmt.parseInt(u8, cidr[slash + 1 ..], 10) catch return error.InvalidEcs;
            const parsed = ip_literal.parse(addr_text) catch return error.InvalidEcs;
            const family: u16 = switch (parsed) {
                .ip4 => 1,
                .ip6 => 2,
            };
            if (prefix > @as(u8, if (family == 1) 32 else 128)) return error.InvalidEcs;
            const keep = (@as(usize, prefix) + 7) / 8;
            const trimmed = switch (parsed) {
                .ip4 => |v| try allocator.dupe(u8, v[0..keep]),
                .ip6 => |v| try allocator.dupe(u8, v[0..keep]),
            };
            const tail_bits = prefix % 8;
            if (tail_bits != 0) trimmed[trimmed.len - 1] &= @as(u8, 0xff) << @intCast(8 - tail_bits);
            return .{ .family = family, .source_prefix_length = prefix, .address = trimmed };
        }

        pub fn parse(data: []const u8) !EcsOption {
            if (data.len < 4) return error.InvalidEcs;
            const family = std.mem.readInt(u16, data[0..2], .big);
            const max_prefix: u8 = switch (family) {
                1 => 32,
                2 => 128,
                else => return error.InvalidEcs,
            };
            const source_prefix = data[2];
            const scope_prefix = data[3];
            if (source_prefix > max_prefix or scope_prefix > max_prefix) return error.InvalidEcs;
            const address_len = (@as(usize, source_prefix) + 7) / 8;
            if (data.len != 4 + address_len) return error.InvalidEcs;
            const tail_bits = source_prefix % 8;
            if (tail_bits != 0 and data[data.len - 1] & ~(@as(u8, 0xff) << @intCast(8 - tail_bits)) != 0) return error.InvalidEcs;
            return .{
                .family = family,
                .source_prefix_length = source_prefix,
                .scope_prefix_length = scope_prefix,
                .address = data[4..],
            };
        }

        pub fn serialize(self: *const EcsOption, allocator: std.mem.Allocator) ![]u8 {
            var out = try std.ArrayList(u8).initCapacity(allocator, 4 + self.address.len);
            errdefer out.deinit(allocator);
            try appendInt(&out, allocator, u16, self.family);
            try out.append(allocator, self.source_prefix_length);
            try out.append(allocator, self.scope_prefix_length);
            try out.appendSlice(allocator, self.address);
            return out.toOwnedSlice(allocator);
        }
    };

    pub fn hasEdnsOption(opt: *const EdnsOpt, code: OptionCode) bool {
        return findOption(opt, code) != null;
    }

    pub fn findOption(opt: *const EdnsOpt, code: OptionCode) ?[]const u8 {
        for (opt.options) |item| {
            if (item.code == code) return item.data;
        }
        return null;
    }

    const RawOpt = struct {
        udp_size: u16,
        ttl: u32,
        rdata: []const u8,
    };

    fn findRawOpt(packet: []const u8) !?RawOpt {
        const header = try parseHeader(packet);
        var pos: usize = 12;
        try skipQuestions(packet, &pos, header.qdcount);
        try skipRecords(packet, &pos, header.ancount);
        try skipRecords(packet, &pos, header.nscount);
        for (0..header.arcount) |_| {
            const name_start = pos;
            try skipName(packet, &pos);
            if (pos + 10 > packet.len) return error.PacketTooShort;
            const rtype = std.mem.readInt(u16, packet[pos..][0..2], .big);
            const class = std.mem.readInt(u16, packet[pos + 2 ..][0..2], .big);
            const ttl = std.mem.readInt(u32, packet[pos + 4 ..][0..4], .big);
            const rdlen = std.mem.readInt(u16, packet[pos + 8 ..][0..2], .big);
            pos += 10;
            if (pos + rdlen > packet.len) return error.PacketTooShort;
            const rdata = packet[pos .. pos + rdlen];
            pos += rdlen;
            if (rtype != 41) continue;
            // RFC 6891 §6.1.1: OPT owner name MUST be root (single 0x00 octet).
            if (packet[name_start] != 0) return error.InvalidDnsResponse;
            return .{ .udp_size = class, .ttl = ttl, .rdata = rdata };
        }
        return null;
    }

    /// Zero-allocation lookup for a single EDNS option's RDATA inside an already-located OPT RDATA slice.
    pub fn findOptionDataInRdata(rdata: []const u8, target: OptionCode) !?[]const u8 {
        var p: usize = 0;
        while (p < rdata.len) {
            if (rdata.len - p < 4) return error.PacketTooShort;
            const code = OptionCode.fromU16(std.mem.readInt(u16, rdata[p..][0..2], .big));
            const len = std.mem.readInt(u16, rdata[p + 2 ..][0..2], .big);
            p += 4;
            if (len > rdata.len - p) return error.PacketTooShort;
            if (code == target) return rdata[p .. p + len];
            p += len;
        }
        return null;
    }

    /// Zero-allocation lookup for a single EDNS option's RDATA inside a wire packet.
    pub fn findOptionData(packet: []const u8, target: OptionCode) !?[]const u8 {
        const raw = (try findRawOpt(packet)) orelse return null;
        return findOptionDataInRdata(raw.rdata, target);
    }

    pub fn parseEdnsFromPacket(packet: []const u8, allocator: std.mem.Allocator) !?EdnsOpt {
        const raw = (try findRawOpt(packet)) orelse return null;
        var options: std.ArrayList(EdnsOption) = .empty;
        errdefer options.deinit(allocator);
        var p: usize = 0;
        while (p < raw.rdata.len) {
            if (raw.rdata.len - p < 4) return error.PacketTooShort;
            const code = std.mem.readInt(u16, raw.rdata[p..][0..2], .big);
            const len = std.mem.readInt(u16, raw.rdata[p + 2 ..][0..2], .big);
            p += 4;
            if (len > raw.rdata.len - p) return error.PacketTooShort;
            try options.append(allocator, .{ .code = OptionCode.fromU16(code), .data = raw.rdata[p .. p + len] });
            p += len;
        }
        return .{
            .udp_size = raw.udp_size,
            .extended_rcode = @intCast((raw.ttl >> 24) & 0xff),
            .version = @intCast((raw.ttl >> 16) & 0xff),
            .dnssec_ok = (raw.ttl & 0x8000) != 0,
            .z = @intCast(raw.ttl & 0x7fff),
            .options = try options.toOwnedSlice(allocator),
        };
    }

    pub fn extendedRcodeFromPacket(packet: []const u8) !?u8 {
        const raw = (try findRawOpt(packet)) orelse return null;
        return @intCast((raw.ttl >> 24) & 0xff);
    }
};

pub const response_validation = struct {
    pub const ValidatedResponse = struct {
        header: Header,
        extended_rcode: u8 = 0,
        opt_rdata: ?[]const u8 = null,
        nodata: bool = false,

        pub fn isNegative(self: ValidatedResponse) bool {
            const rc = self.fullRcode();
            return rc == 3 or (rc == 0 and self.nodata);
        }

        pub fn fullRcode(self: ValidatedResponse) u16 {
            return (@as(u16, self.extended_rcode) << 4) | self.header.rcode;
        }
    };

    pub fn validateResponseMatchesQuery(response: []const u8, query: []const u8) !void {
        _ = try validateAndParse(response, query);
    }

    /// Validates response matches query AND returns the parsed response header.
    pub fn validateAndParseHeader(response: []const u8, query: []const u8) !Header {
        return (try validateAndParse(response, query)).header;
    }

    /// Single-pass validation of DNS response against query, extracting header,
    /// EDNS extended RCODE, and OPT RDATA without rescanning sections.
    pub fn validateAndParse(response: []const u8, query: []const u8) !ValidatedResponse {
        const qh = try parseHeader(query);
        const rh = try parseHeader(response);
        if (rh.qr != 1 or rh.opcode != qh.opcode or rh.z != 0 or qh.qdcount != 1) return error.InvalidDnsResponse;

        var result: ValidatedResponse = .{ .header = rh };
        var rpos: usize = 12;
        if (rh.qdcount == 0) {
            // RFC 1035 / RFC 6891 allow servers to omit Question on error RCODEs
            // (FORMERR, NOTIMP, REFUSED, or extended BADVERS via OPT).
            try validateRecordsAndOpt(response, &rpos, rh, false, &result);
            const full_rcode = result.fullRcode();
            if (full_rcode != 1 and full_rcode != 4 and full_rcode != 5 and full_rcode != 16) {
                return error.InvalidDnsResponse;
            }
            return result;
        }
        if (rh.qdcount != 1) return error.InvalidDnsResponse;

        if (fastMatchUncompressedQuestion(query, response)) |matched_end| {
            rpos = matched_end;
        } else {
            var qlabels = NameLabels.init(query, 12, 12);
            var rlabels = NameLabels.init(response, 12, 12);
            while (true) {
                const qlabel = try qlabels.next();
                const rlabel = try rlabels.next();
                if (qlabel == null or rlabel == null) {
                    if (qlabel != null or rlabel != null) return error.InvalidDnsResponse;
                    break;
                }
                if (!std.ascii.eqlIgnoreCase(qlabel.?, rlabel.?)) return error.InvalidDnsResponse;
            }
            const qpos = qlabels.end.?;
            rpos = rlabels.end.?;
            if (qpos + 4 > query.len or rpos + 4 > response.len) return error.InvalidDnsResponse;
            if (!std.mem.eql(u8, query[qpos .. qpos + 4], response[rpos .. rpos + 4])) return error.InvalidDnsResponse;
            rpos += 4;
        }

        if (rh.tc == 1) {
            // Allow mid-RR truncation on TC=1 so UDP callers can trigger TCP fallback.
            validateRecordsAndOpt(response, &rpos, rh, true, &result) catch |err| switch (err) {
                error.PacketTooShort => return result,
                else => return err,
            };
            return result;
        }
        try validateRecordsAndOpt(response, &rpos, rh, true, &result);
        return result;
    }

    /// Fast path for uncompressed query questions whose response echoes identical wire bytes.
    fn fastMatchUncompressedQuestion(query: []const u8, response: []const u8) ?usize {
        var pos: usize = 12;
        var wire_len: usize = 1;
        while (true) {
            if (pos >= query.len) return null;
            const len = query[pos];
            if (len == 0) {
                pos += 1;
                break;
            }
            if ((len & 0xc0) != 0) return null;
            pos += 1;
            if (len > query.len - pos) return null;
            wire_len += 1 + @as(usize, len);
            if (wire_len > 255) return null;
            pos += len;
        }
        if (pos + 4 > query.len or pos + 4 > response.len) return null;
        const end = pos + 4;
        if (std.mem.eql(u8, query[12..end], response[12..end])) return end;
        return null;
    }

    fn validateRecordsAndOpt(
        response: []const u8,
        pos: *usize,
        header: Header,
        qname_validated: bool,
        out: *ValidatedResponse,
    ) !void {
        const qtype = if (qname_validated) std.mem.readInt(u16, response[pos.* - 4 ..][0..2], .big) else 0;
        var answered = false;
        for (0..header.ancount) |_| {
            const t = try skipRecordFast(response, pos, qname_validated);
            if (t == qtype or qtype == 255) answered = true;
        }
        var soa = false;
        var ns = false;
        for (0..header.nscount) |_| {
            const t = try skipRecordFast(response, pos, qname_validated);
            if (t == 6) soa = true;
            if (t == 2) ns = true;
        }
        // An alias-only answer needs negative evidence. NS without SOA can be a referral.
        out.nodata = header.tc == 0 and !answered and (soa or (header.ancount == 0 and !ns));
        for (0..header.arcount) |_| {
            const name_start = pos.*;
            try skipNameFast(response, pos, qname_validated);
            if (pos.* + 10 > response.len) return error.PacketTooShort;
            const rtype = std.mem.readInt(u16, response[pos.*..][0..2], .big);
            const ttl = std.mem.readInt(u32, response[pos.* + 4 ..][0..4], .big);
            const rdlen = std.mem.readInt(u16, response[pos.* + 8 ..][0..2], .big);
            pos.* += 10;
            if (pos.* + rdlen > response.len) return error.PacketTooShort;
            const rdata = response[pos.* .. pos.* + rdlen];
            pos.* += rdlen;
            if (rtype == 41 and out.opt_rdata == null) {
                // RFC 6891 §6.1.1: OPT owner name MUST be root (single 0x00 octet).
                if (response[name_start] != 0) return error.InvalidDnsResponse;
                out.extended_rcode = @intCast((ttl >> 24) & 0xff);
                out.opt_rdata = rdata;
            }
        }
        if (pos.* != response.len) return error.InvalidDnsResponse;
    }
};

pub const rr_types = struct {
    pub const QueryType = enum(u16) {
        A = 1,
        NS = 2,
        CNAME = 5,
        SOA = 6,
        PTR = 12,
        HINFO = 13,
        MX = 15,
        TXT = 16,
        RP = 17,
        AAAA = 28,
        LOC = 29,
        SRV = 33,
        NAPTR = 35,
        CERT = 37,
        DNAME = 39,
        OPT = 41,
        DS = 43,
        SSHFP = 44,
        RRSIG = 46,
        NSEC = 47,
        DNSKEY = 48,
        NSEC3 = 50,
        NSEC3PARAM = 51,
        TLSA = 52,
        SMIMEA = 53,
        CDS = 59,
        CDNSKEY = 60,
        OPENPGPKEY = 61,
        CSYNC = 62,
        ZONEMD = 63,
        SVCB = 64,
        HTTPS = 65,
        SPF = 99,
        ANY = 255,
        URI = 256,
        CAA = 257,
        UNKNOWN = 0xffff,

        pub fn fromString(text: []const u8) ?QueryType {
            const info = @typeInfo(QueryType).@"enum";
            inline for (info.field_names, info.field_values) |field_name, field_value| {
                if (comptime !std.mem.eql(u8, field_name, "UNKNOWN")) {
                    if (std.ascii.eqlIgnoreCase(text, field_name)) return @fromBackingInt(@intCast(field_value));
                }
            }
            return null;
        }

        pub fn fromU16(value: u16) QueryType {
            inline for (@typeInfo(QueryType).@"enum".field_values) |field_value| {
                if (field_value == value) return @fromBackingInt(@intCast(field_value));
            }
            return .UNKNOWN;
        }

        pub fn toU16(self: QueryType) u16 {
            return @backingInt(self);
        }

        pub fn toString(self: QueryType) []const u8 {
            return switch (self) {
                inline else => |v| @tagName(v),
            };
        }
    };

    pub fn parseType(text: []const u8) !u16 {
        if (QueryType.fromString(text)) |t| return t.toU16();
        if (std.ascii.startsWithIgnoreCase(text, "TYPE")) {
            if (text.len == 4) return error.UnknownType;
            return std.fmt.parseInt(u16, text[4..], 10) catch error.UnknownType;
        }
        return std.fmt.parseInt(u16, text, 10) catch error.UnknownType;
    }

    pub fn parseClass(text: []const u8) !u16 {
        if (std.ascii.eqlIgnoreCase(text, "IN")) return 1;
        if (std.ascii.eqlIgnoreCase(text, "CS")) return 2;
        if (std.ascii.eqlIgnoreCase(text, "CH")) return 3;
        if (std.ascii.eqlIgnoreCase(text, "HS")) return 4;
        if (std.ascii.eqlIgnoreCase(text, "ANY")) return 255;
        if (std.ascii.startsWithIgnoreCase(text, "CLASS")) {
            if (text.len == 5) return error.UnknownClass;
            return std.fmt.parseInt(u16, text[5..], 10) catch error.UnknownClass;
        }
        return std.fmt.parseInt(u16, text, 10) catch error.UnknownClass;
    }
};

pub const ip_literal = struct {
    pub const Address = union(enum) {
        ip4: [4]u8,
        ip6: [16]u8,
    };

    pub fn parse(text: []const u8) !Address {
        if (std.mem.findScalar(u8, text, ':') != null) {
            if (std.mem.findScalar(u8, text, '%') != null) return error.InvalidAddress;
            const parsed = std.Io.net.Ip6Address.parse(text, 0) catch return error.InvalidAddress;
            return .{ .ip6 = parsed.bytes };
        }
        var out: [4]u8 = undefined;
        var parts = std.mem.splitScalar(u8, text, '.');
        var i: usize = 0;
        while (parts.next()) |part| : (i += 1) {
            if (i >= 4 or part.len == 0 or part.len > 3) return error.InvalidAddress;
            if (part.len > 1 and part[0] == '0') return error.InvalidAddress;
            var val: u16 = 0;
            for (part) |ch| {
                if (!std.ascii.isDigit(ch)) return error.InvalidAddress;
                val = val * 10 + (ch - '0');
            }
            if (val > 255) return error.InvalidAddress;
            out[i] = @intCast(val);
        }
        if (i != 4) return error.InvalidAddress;
        return .{ .ip4 = out };
    }
};

pub fn skipQuestions(packet: []const u8, pos: *usize, count: u16) !void {
    for (0..count) |_| {
        try skipName(packet, pos);
        if (pos.* + 4 > packet.len) return error.PacketTooShort;
        pos.* += 4;
    }
}

pub fn skipRecords(packet: []const u8, pos: *usize, count: u16) !void {
    for (0..count) |_| _ = try skipRecordFast(packet, pos, false);
}

fn skipRecordFast(packet: []const u8, pos: *usize, qname_validated: bool) !u16 {
    try skipNameFast(packet, pos, qname_validated);
    if (pos.* + 10 > packet.len) return error.PacketTooShort;
    const t = std.mem.readInt(u16, packet[pos.*..][0..2], .big);
    const rdlen = std.mem.readInt(u16, packet[pos.* + 8 ..][0..2], .big);
    pos.* += 10;
    if (pos.* + rdlen > packet.len) return error.PacketTooShort;
    pos.* += rdlen;
    return t;
}

fn skipNameFast(packet: []const u8, pos: *usize, qname_validated: bool) !void {
    const p = pos.*;
    if (p >= packet.len) return error.PacketTooShort;
    const first = packet[p];
    // Fast path for root owner (OPT) and direct compression pointer to validated QNAME at offset 12.
    if (first == 0) {
        pos.* = p + 1;
        return;
    }
    if (qname_validated and first == 0xc0 and p + 1 < packet.len and packet[p + 1] == 0x0c) {
        pos.* = p + 2;
        return;
    }
    try skipName(packet, pos);
}

fn skipName(packet: []const u8, pos: *usize) !void {
    var labels = NameLabels.init(packet, pos.*, 12);
    while (try labels.next() != null) {}
    pos.* = labels.end.?;
}

fn appendInt(list: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, buf[0..], value, .big);
    try list.appendSlice(allocator, buf[0..]);
}
