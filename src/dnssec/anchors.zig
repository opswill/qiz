// Built-in IANA root trust anchors, text/XML anchor parsers (pure bytes), and longest-suffix selector.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const crypto = @import("../platform/compat/dnssec_crypto.zig");

pub const AnchorKind = enum {
    ds,
    dnskey,
};

pub const AnchorSource = enum {
    builtin,
    inline_arg,
    file,

    pub fn label(self: AnchorSource) []const u8 {
        return switch (self) {
            .builtin => "builtin",
            .inline_arg => "inline",
            .file => "file",
        };
    }
};

pub const BuiltinRootAnchorSpec = struct {
    id: []const u8,
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest_hex: []const u8,
    valid_from: i64,
    valid_until: ?i64,
};

/// Reviewed IANA root-anchors.xml snapshot (KSK-2024 primary + KSK-2017 transition metadata).
pub const builtin_root_anchors = [_]BuiltinRootAnchorSpec{
    .{
        .id = "Kjqmt7v-2024",
        .key_tag = 38696,
        .algorithm = 8,
        .digest_type = 2,
        .digest_hex = "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
        .valid_from = 1721260800, // 2024-07-18T00:00:00Z
        .valid_until = null,
    },
    .{
        .id = "Klajeyz-2017",
        .key_tag = 20326,
        .algorithm = 8,
        .digest_type = 2,
        .digest_hex = "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        .valid_from = 1485993600, // 2017-02-02T00:00:00Z
        .valid_until = 1799625600, // 2027-01-11T00:00:00Z (planned KSK-2017 revocation)
    },
};

pub const TrustAnchor = struct {
    zone: canonical.WireName,
    kind: AnchorKind,
    source: AnchorSource,
    key_tag: u16,
    algorithm: u8,
    digest_type: u8 = 0,
    data: []u8,
    valid_from: ?i64 = null,
    valid_until: ?i64 = null,

    pub fn deinit(self: *TrustAnchor, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
        self.* = undefined;
    }

    pub fn clone(self: *const TrustAnchor, allocator: std.mem.Allocator) !TrustAnchor {
        return .{
            .zone = self.zone,
            .kind = self.kind,
            .source = self.source,
            .key_tag = self.key_tag,
            .algorithm = self.algorithm,
            .digest_type = self.digest_type,
            .data = try allocator.dupe(u8, self.data),
            .valid_from = self.valid_from,
            .valid_until = self.valid_until,
        };
    }

    pub fn isActiveAt(self: *const TrustAnchor, epoch_sec: i64) bool {
        if (self.valid_from) |vf| {
            if (epoch_sec < vf) return false;
        }
        if (self.valid_until) |vu| {
            if (epoch_sec >= vu) return false;
        }
        return true;
    }

    pub fn asDs(self: *const TrustAnchor) ?records.Ds {
        if (self.kind != .ds) return null;
        return .{
            .key_tag = self.key_tag,
            .algorithm = self.algorithm,
            .digest_type = self.digest_type,
            .digest = self.data,
        };
    }

    pub fn asDnskey(self: *const TrustAnchor) ?records.Dnskey {
        if (self.kind != .dnskey) return null;
        return records.Dnskey.parse(self.data) catch null;
    }

    pub fn equalsContent(self: *const TrustAnchor, other: *const TrustAnchor) bool {
        return self.kind == other.kind and
            self.key_tag == other.key_tag and
            self.algorithm == other.algorithm and
            self.digest_type == other.digest_type and
            self.zone.eql(&other.zone) and
            std.mem.eql(u8, self.data, other.data);
    }
};

pub const Selection = struct {
    zone: canonical.WireName,
    anchors: []const TrustAnchor,

    pub fn deinit(self: *Selection, allocator: std.mem.Allocator) void {
        allocator.free(self.anchors);
        self.* = undefined;
    }
};

pub const SelectResult = union(enum) {
    matched: Selection,
    none,
    expired_only: canonical.WireName,
};

pub const AnchorStore = struct {
    items: std.ArrayList(TrustAnchor) = .empty,

    pub fn deinit(self: *AnchorStore, allocator: std.mem.Allocator) void {
        for (self.items.items) |*item| item.deinit(allocator);
        self.items.deinit(allocator);
    }

    pub fn addBuiltinRootAnchors(self: *AnchorStore, allocator: std.mem.Allocator) !void {
        for (builtin_root_anchors) |spec| {
            const digest = try decodeHexAlloc(allocator, spec.digest_hex);
            // Ownership of `digest` transfers unconditionally to `appendUnique`.
            try self.appendUnique(allocator, .{
                .zone = canonical.WireName.root,
                .kind = .ds,
                .source = .builtin,
                .key_tag = spec.key_tag,
                .algorithm = spec.algorithm,
                .digest_type = spec.digest_type,
                .data = digest,
                .valid_from = spec.valid_from,
                .valid_until = spec.valid_until,
            });
        }
    }

    pub fn appendUnique(self: *AnchorStore, allocator: std.mem.Allocator, anchor: TrustAnchor) !void {
        for (self.items.items) |*existing| {
            if (existing.equalsContent(&anchor)) {
                var owned = anchor;
                owned.deinit(allocator);
                return;
            }
        }
        errdefer {
            var owned = anchor;
            owned.deinit(allocator);
        }
        try self.items.append(allocator, anchor);
    }

    /// Selects the longest-matching trust anchor zone for `(qname_wire, qtype)` at `verification_time`.
    /// For `qtype == DS (43)`, matches against the parent zone (a child anchor cannot authenticate its own DS).
    /// Never silently falls back to an ancestor zone when the longest-matching zone's anchors are all expired.
    pub fn selectForTarget(
        self: *const AnchorStore,
        allocator: std.mem.Allocator,
        qname_wire: []const u8,
        qtype: u16,
        verification_time: i64,
    ) !SelectResult {
        const match_target: []const u8 = if (qtype == 43)
            canonical.parentName(qname_wire) orelse qname_wire
        else
            qname_wire;

        var best_zone: ?canonical.WireName = null;
        var best_labels: u8 = 0;

        for (self.items.items) |*anchor| {
            if (!canonical.isSubdomainOf(match_target, anchor.zone.slice())) continue;
            const lcount = canonical.labelCount(anchor.zone.slice());
            if (best_zone == null or lcount > best_labels) {
                best_zone = anchor.zone;
                best_labels = lcount;
            }
        }

        const zone = best_zone orelse return .none;
        var active: std.ArrayList(TrustAnchor) = .empty;
        errdefer active.deinit(allocator);

        for (self.items.items) |anchor| {
            if (!anchor.zone.eql(&zone)) continue;
            if (!anchor.isActiveAt(verification_time)) continue;
            try active.append(allocator, anchor);
        }

        if (active.items.len == 0) {
            active.deinit(allocator);
            return .{ .expired_only = zone };
        }
        return .{ .matched = .{
            .zone = zone,
            .anchors = try active.toOwnedSlice(allocator),
        } };
    }
};

/// Parses a single standard text `DS` or `DNSKEY` record into a `TrustAnchor`.
pub fn parseTextRecord(allocator: std.mem.Allocator, raw_line: []const u8, source: AnchorSource) !TrustAnchor {
    const cleaned = stripLineComment(raw_line);
    var tokens: std.ArrayList([]const u8) = .empty;
    defer tokens.deinit(allocator);

    var it = std.mem.tokenizeAny(u8, cleaned, " \t\r\n()");
    while (it.next()) |tok| {
        try tokens.append(allocator, tok);
    }
    if (tokens.items.len < 5) return error.InvalidTrustAnchor;

    const owner_text = tokens.items[0];
    const zone = canonical.WireName.fromText(owner_text) catch return error.InvalidTrustAnchor;

    var idx: usize = 1;
    // Optional TTL (all digits)
    if (idx < tokens.items.len and isAllDigits(tokens.items[idx])) {
        _ = std.fmt.parseInt(u32, tokens.items[idx], 10) catch return error.InvalidTrustAnchor;
        idx += 1;
    }
    // Optional class (IN only; reject explicit non-IN)
    if (idx < tokens.items.len) {
        if (std.ascii.eqlIgnoreCase(tokens.items[idx], "IN")) {
            idx += 1;
        } else if (std.ascii.eqlIgnoreCase(tokens.items[idx], "CH") or
            std.ascii.eqlIgnoreCase(tokens.items[idx], "HS") or
            std.ascii.eqlIgnoreCase(tokens.items[idx], "CS") or
            std.ascii.startsWithIgnoreCase(tokens.items[idx], "CLASS"))
        {
            return error.InvalidTrustAnchor;
        }
    }
    // Optional TTL after class (valid in RFC 1035 master files)
    if (idx < tokens.items.len and isAllDigits(tokens.items[idx])) {
        _ = std.fmt.parseInt(u32, tokens.items[idx], 10) catch return error.InvalidTrustAnchor;
        idx += 1;
    }
    if (idx >= tokens.items.len) return error.InvalidTrustAnchor;

    const rtype_tok = tokens.items[idx];
    idx += 1;

    if (std.ascii.eqlIgnoreCase(rtype_tok, "DS")) {
        if (idx + 3 >= tokens.items.len) return error.InvalidTrustAnchor;
        const key_tag = std.fmt.parseInt(u16, tokens.items[idx], 10) catch return error.InvalidTrustAnchor;
        const algorithm = std.fmt.parseInt(u8, tokens.items[idx + 1], 10) catch return error.InvalidTrustAnchor;
        const digest_type = std.fmt.parseInt(u8, tokens.items[idx + 2], 10) catch return error.InvalidTrustAnchor;
        const hex_joined = try joinTokens(allocator, tokens.items[idx + 3 ..]);
        defer allocator.free(hex_joined);
        const digest = decodeHexAlloc(allocator, hex_joined) catch return error.InvalidTrustAnchor;
        errdefer allocator.free(digest);
        if (digest.len == 0) return error.InvalidTrustAnchor;
        if (crypto.DigestType.fromU8(digest_type)) |dt| {
            if (digest.len != dt.digestLen()) return error.InvalidTrustAnchor;
        }
        return .{
            .zone = zone,
            .kind = .ds,
            .source = source,
            .key_tag = key_tag,
            .algorithm = algorithm,
            .digest_type = digest_type,
            .data = digest,
        };
    }

    if (std.ascii.eqlIgnoreCase(rtype_tok, "DNSKEY")) {
        if (idx + 3 >= tokens.items.len) return error.InvalidTrustAnchor;
        const flags = std.fmt.parseInt(u16, tokens.items[idx], 10) catch return error.InvalidTrustAnchor;
        const protocol = std.fmt.parseInt(u8, tokens.items[idx + 1], 10) catch return error.InvalidTrustAnchor;
        const algorithm = std.fmt.parseInt(u8, tokens.items[idx + 2], 10) catch return error.InvalidTrustAnchor;
        const b64_joined = try joinTokens(allocator, tokens.items[idx + 3 ..]);
        defer allocator.free(b64_joined);
        if (b64_joined.len == 0) return error.InvalidTrustAnchor;
        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_joined) catch return error.InvalidTrustAnchor;
        if (decoded_len == 0) return error.InvalidTrustAnchor;

        const rdata = try allocator.alloc(u8, 4 + decoded_len);
        errdefer allocator.free(rdata);
        std.mem.writeInt(u16, rdata[0..2], flags, .big);
        rdata[2] = protocol;
        rdata[3] = algorithm;
        std.base64.standard.Decoder.decode(rdata[4..], b64_joined) catch return error.InvalidTrustAnchor;

        const key_tag = records.computeKeyTag(rdata);
        return .{
            .zone = zone,
            .kind = .dnskey,
            .source = source,
            .key_tag = key_tag,
            .algorithm = algorithm,
            .digest_type = 0,
            .data = rdata,
        };
    }

    return error.InvalidTrustAnchor;
}

/// Auto-detects IANA XML, BIND `trust-anchors`, or standard text `DS`/`DNSKEY` anchor bytes and appends to `store`.
pub fn parseFileBytes(allocator: std.mem.Allocator, content: []const u8, store: *AnchorStore) !usize {
    const trimmed = std.mem.trim(u8, content, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidTrustAnchor;
    if (trimmed[0] == '<') {
        return parseIanaXml(allocator, content, .file, store);
    }
    if (looksLikeBindTrustAnchors(content)) {
        return parseBindTrustAnchors(allocator, content, .file, store);
    }
    return parseTextFileBytes(allocator, content, .file, store);
}

/// Parses BIND 9 `trust-anchors { ... };` configuration blocks supporting
/// `initial-ds`, `static-ds`, `initial-key`, and `static-key` entries as well as
/// `//`, `#`, and `/* ... */` comments.
pub fn parseBindTrustAnchors(allocator: std.mem.Allocator, content: []const u8, source: AnchorSource, store: *AnchorStore) !usize {
    var cursor: usize = 0;
    var added: usize = 0;

    while (try nextBindToken(content, &cursor)) |kw| {
        if (kw.quoted or !std.mem.eql(u8, kw.text, "trust-anchors")) return error.InvalidTrustAnchor;
        const open_brace = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
        if (open_brace.quoted or !std.mem.eql(u8, open_brace.text, "{")) return error.InvalidTrustAnchor;

        while (true) {
            const first = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            if (!first.quoted and std.mem.eql(u8, first.text, "}")) {
                const semi = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
                if (semi.quoted or !std.mem.eql(u8, semi.text, ";")) return error.InvalidTrustAnchor;
                break;
            }

            const zone = canonical.WireName.fromText(first.text) catch return error.InvalidTrustAnchor;
            const kind_tok = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            if (kind_tok.quoted) return error.InvalidTrustAnchor;

            const is_ds = std.mem.eql(u8, kind_tok.text, "initial-ds") or std.mem.eql(u8, kind_tok.text, "static-ds");
            const is_key = std.mem.eql(u8, kind_tok.text, "initial-key") or std.mem.eql(u8, kind_tok.text, "static-key");
            if (!is_ds and !is_key) return error.InvalidTrustAnchor;

            const n1 = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            const n2 = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            const n3 = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            const payload = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            const semi = (try nextBindToken(content, &cursor)) orelse return error.InvalidTrustAnchor;
            if (n1.quoted or n2.quoted or n3.quoted or !payload.quoted or semi.quoted or !std.mem.eql(u8, semi.text, ";")) {
                return error.InvalidTrustAnchor;
            }

            if (is_ds) {
                const key_tag = std.fmt.parseInt(u16, n1.text, 10) catch return error.InvalidTrustAnchor;
                const algorithm = std.fmt.parseInt(u8, n2.text, 10) catch return error.InvalidTrustAnchor;
                const digest_type = std.fmt.parseInt(u8, n3.text, 10) catch return error.InvalidTrustAnchor;
                const digest = decodeHexIgnoringWhitespace(allocator, payload.text) catch return error.InvalidTrustAnchor;
                if (digest.len == 0) {
                    allocator.free(digest);
                    return error.InvalidTrustAnchor;
                }
                if (crypto.DigestType.fromU8(digest_type)) |dt| {
                    if (digest.len != dt.digestLen()) {
                        allocator.free(digest);
                        return error.InvalidTrustAnchor;
                    }
                }
                // Ownership of `digest` transfers unconditionally to `appendUnique`.
                try store.appendUnique(allocator, .{
                    .zone = zone,
                    .kind = .ds,
                    .source = source,
                    .key_tag = key_tag,
                    .algorithm = algorithm,
                    .digest_type = digest_type,
                    .data = digest,
                });
            } else {
                const flags = std.fmt.parseInt(u16, n1.text, 10) catch return error.InvalidTrustAnchor;
                const protocol = std.fmt.parseInt(u8, n2.text, 10) catch return error.InvalidTrustAnchor;
                const algorithm = std.fmt.parseInt(u8, n3.text, 10) catch return error.InvalidTrustAnchor;
                const b64_compact = try stripWhitespaceAlloc(allocator, payload.text);
                defer allocator.free(b64_compact);
                if (b64_compact.len == 0) return error.InvalidTrustAnchor;
                const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_compact) catch return error.InvalidTrustAnchor;
                if (decoded_len == 0) return error.InvalidTrustAnchor;

                const rdata = try allocator.alloc(u8, 4 + decoded_len);
                std.mem.writeInt(u16, rdata[0..2], flags, .big);
                rdata[2] = protocol;
                rdata[3] = algorithm;
                std.base64.standard.Decoder.decode(rdata[4..], b64_compact) catch {
                    allocator.free(rdata);
                    return error.InvalidTrustAnchor;
                };
                // Ownership of `rdata` transfers unconditionally to `appendUnique`.
                try store.appendUnique(allocator, .{
                    .zone = zone,
                    .kind = .dnskey,
                    .source = source,
                    .key_tag = records.computeKeyTag(rdata),
                    .algorithm = algorithm,
                    .digest_type = 0,
                    .data = rdata,
                });
            }
            added += 1;
        }
    }

    if (added == 0) return error.InvalidTrustAnchor;
    return added;
}

/// Parses multi-line standard text `DS`/`DNSKEY` anchor records (supporting `;`/`#` comments and `(...)` spans).
pub fn parseTextFileBytes(allocator: std.mem.Allocator, content: []const u8, source: AnchorSource, store: *AnchorStore) !usize {
    var added: usize = 0;
    var record_buf: std.ArrayList(u8) = .empty;
    defer record_buf.deinit(allocator);
    var paren_depth: usize = 0;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, stripLineComment(raw_line), " \t\r");
        if (line.len == 0) continue;
        if (record_buf.items.len != 0) try record_buf.append(allocator, ' ');
        for (line) |ch| {
            if (ch == '(') {
                paren_depth += 1;
                try record_buf.append(allocator, ' ');
            } else if (ch == ')') {
                if (paren_depth == 0) return error.InvalidTrustAnchor;
                paren_depth -= 1;
                try record_buf.append(allocator, ' ');
            } else {
                try record_buf.append(allocator, ch);
            }
        }
        if (paren_depth == 0) {
            const anchor = try parseTextRecord(allocator, record_buf.items, source);
            try store.appendUnique(allocator, anchor);
            added += 1;
            record_buf.clearRetainingCapacity();
        }
    }
    if (paren_depth != 0 or added == 0) return error.InvalidTrustAnchor;
    return added;
}

/// Pure-Zig lightweight parser for IANA `root-anchors.xml` (RFC 7958).
pub fn parseIanaXml(allocator: std.mem.Allocator, xml: []const u8, source: AnchorSource, store: *AnchorStore) !usize {
    const clean = try stripXmlCommentsAndPi(allocator, xml);
    defer allocator.free(clean);

    const ta_open = findTagOpen(clean, 0, "TrustAnchor") orelse return error.InvalidTrustAnchor;
    const ta_close = std.mem.findPos(u8, clean, ta_open.body_start, "</TrustAnchor>") orelse return error.InvalidTrustAnchor;
    const body = clean[ta_open.body_start..ta_close];

    const zone_text = std.mem.trim(u8, extractSimpleElement(body, 0, "Zone") orelse return error.InvalidTrustAnchor, " \t\r\n");
    const zone = canonical.WireName.fromText(zone_text) catch return error.InvalidTrustAnchor;

    var added: usize = 0;
    var cursor: usize = 0;
    while (findTagOpen(body, cursor, "KeyDigest")) |kd_open| {
        const kd_close = std.mem.findPos(u8, body, kd_open.body_start, "</KeyDigest>") orelse return error.InvalidTrustAnchor;
        const kd_body = body[kd_open.body_start..kd_close];

        const valid_from_attr = extractAttribute(kd_open.attrs, "validFrom") orelse return error.InvalidTrustAnchor;
        const valid_from = records.parseIso8601Utc(valid_from_attr) catch return error.InvalidTrustAnchor;
        const valid_until: ?i64 = if (extractAttribute(kd_open.attrs, "validUntil")) |vu_attr|
            records.parseIso8601Utc(vu_attr) catch return error.InvalidTrustAnchor
        else
            null;

        const kt_text = std.mem.trim(u8, extractSimpleElement(kd_body, 0, "KeyTag") orelse return error.InvalidTrustAnchor, " \t\r\n");
        const alg_text = std.mem.trim(u8, extractSimpleElement(kd_body, 0, "Algorithm") orelse return error.InvalidTrustAnchor, " \t\r\n");
        const dt_text = std.mem.trim(u8, extractSimpleElement(kd_body, 0, "DigestType") orelse return error.InvalidTrustAnchor, " \t\r\n");
        const dig_raw = extractSimpleElement(kd_body, 0, "Digest") orelse return error.InvalidTrustAnchor;

        const key_tag = std.fmt.parseInt(u16, kt_text, 10) catch return error.InvalidTrustAnchor;
        const algorithm = std.fmt.parseInt(u8, alg_text, 10) catch return error.InvalidTrustAnchor;
        const digest_type = std.fmt.parseInt(u8, dt_text, 10) catch return error.InvalidTrustAnchor;
        const digest = decodeHexIgnoringWhitespace(allocator, dig_raw) catch return error.InvalidTrustAnchor;
        if (digest.len == 0) {
            allocator.free(digest);
            return error.InvalidTrustAnchor;
        }
        if (crypto.DigestType.fromU8(digest_type)) |dt| {
            if (digest.len != dt.digestLen()) {
                allocator.free(digest);
                return error.InvalidTrustAnchor;
            }
        }

        // Ownership of `digest` transfers unconditionally to `appendUnique`.
        try store.appendUnique(allocator, .{
            .zone = zone,
            .kind = .ds,
            .source = source,
            .key_tag = key_tag,
            .algorithm = algorithm,
            .digest_type = digest_type,
            .data = digest,
            .valid_from = valid_from,
            .valid_until = valid_until,
        });
        added += 1;
        cursor = kd_close + "</KeyDigest>".len;
    }

    if (added == 0) return error.InvalidTrustAnchor;
    return added;
}

const TagOpen = struct {
    attrs: []const u8,
    body_start: usize,
};

fn findTagOpen(xml: []const u8, start: usize, tag: []const u8) ?TagOpen {
    var pos = start;
    while (pos < xml.len) {
        const lt = std.mem.findScalarPos(u8, xml, pos, '<') orelse return null;
        if (lt + 1 + tag.len >= xml.len) return null;
        if (std.mem.eql(u8, xml[lt + 1 .. lt + 1 + tag.len], tag)) {
            const after_name = lt + 1 + tag.len;
            const next_ch = xml[after_name];
            if (next_ch == '>' or std.ascii.isWhitespace(next_ch)) {
                const gt = findTagCloseAngle(xml, after_name) orelse return null;
                return .{
                    .attrs = std.mem.trim(u8, xml[after_name..gt], " \t\r\n"),
                    .body_start = gt + 1,
                };
            }
        }
        pos = lt + 1;
    }
    return null;
}

fn findTagCloseAngle(xml: []const u8, start: usize) ?usize {
    var in_quote: u8 = 0;
    var i = start;
    while (i < xml.len) : (i += 1) {
        const ch = xml[i];
        if (in_quote != 0) {
            if (ch == in_quote) in_quote = 0;
        } else if (ch == '"' or ch == '\'') {
            in_quote = ch;
        } else if (ch == '>') {
            return i;
        }
    }
    return null;
}

fn extractSimpleElement(xml: []const u8, start: usize, tag: []const u8) ?[]const u8 {
    const open = findTagOpen(xml, start, tag) orelse return null;
    var close_buf: [64]u8 = undefined;
    const close_tag = std.fmt.bufPrint(&close_buf, "</{s}>", .{tag}) catch return null;
    const close_pos = std.mem.findPos(u8, xml, open.body_start, close_tag) orelse return null;
    return xml[open.body_start..close_pos];
}

fn extractAttribute(attrs: []const u8, attr_name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < attrs.len) {
        while (i < attrs.len and std.ascii.isWhitespace(attrs[i])) : (i += 1) {}
        if (i >= attrs.len) break;
        const name_start = i;
        while (i < attrs.len and attrs[i] != '=' and !std.ascii.isWhitespace(attrs[i])) : (i += 1) {}
        const name = attrs[name_start..i];
        while (i < attrs.len and std.ascii.isWhitespace(attrs[i])) : (i += 1) {}
        if (i >= attrs.len or attrs[i] != '=') return null;
        i += 1;
        while (i < attrs.len and std.ascii.isWhitespace(attrs[i])) : (i += 1) {}
        if (i >= attrs.len or (attrs[i] != '"' and attrs[i] != '\'')) return null;
        const quote = attrs[i];
        i += 1;
        const val_start = i;
        while (i < attrs.len and attrs[i] != quote) : (i += 1) {}
        if (i >= attrs.len) return null;
        const val = attrs[val_start..i];
        i += 1;
        if (std.mem.eql(u8, name, attr_name)) return val;
    }
    return null;
}

fn stripXmlCommentsAndPi(allocator: std.mem.Allocator, xml: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < xml.len) {
        if (std.mem.startsWith(u8, xml[i..], "<!--")) {
            const end = std.mem.findPos(u8, xml, i + 4, "-->") orelse return error.InvalidTrustAnchor;
            i = end + 3;
            continue;
        }
        if (std.mem.startsWith(u8, xml[i..], "<?")) {
            const end = std.mem.findPos(u8, xml, i + 2, "?>") orelse return error.InvalidTrustAnchor;
            i = end + 2;
            continue;
        }
        try out.append(allocator, xml[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn stripLineComment(line: []const u8) []const u8 {
    for (line, 0..) |ch, i| {
        if (ch == ';' or ch == '#') return line[0..i];
    }
    return line;
}

fn isAllDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| if (!std.ascii.isDigit(ch)) return false;
    return true;
}

fn joinTokens(allocator: std.mem.Allocator, toks: []const []const u8) ![]u8 {
    var total: usize = 0;
    for (toks) |t| total += t.len;
    const out = try allocator.alloc(u8, total);
    var pos: usize = 0;
    for (toks) |t| {
        @memcpy(out[pos .. pos + t.len], t);
        pos += t.len;
    }
    return out;
}

fn decodeHexAlloc(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len == 0 or hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(out);
    _ = std.fmt.hexToBytes(out, hex) catch return error.InvalidHex;
    return out;
}

fn decodeHexIgnoringWhitespace(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const compact = try stripWhitespaceAlloc(allocator, raw);
    defer allocator.free(compact);
    return decodeHexAlloc(allocator, compact);
}

fn stripWhitespaceAlloc(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var compact: std.ArrayList(u8) = .empty;
    errdefer compact.deinit(allocator);
    for (raw) |ch| {
        if (std.ascii.isWhitespace(ch)) continue;
        try compact.append(allocator, ch);
    }
    return compact.toOwnedSlice(allocator);
}

const BindToken = struct {
    text: []const u8,
    quoted: bool,
};

fn looksLikeBindTrustAnchors(content: []const u8) bool {
    var pos: usize = 0;
    const tok = (nextBindToken(content, &pos) catch return false) orelse return false;
    return !tok.quoted and std.mem.eql(u8, tok.text, "trust-anchors");
}

fn skipBindTrivia(content: []const u8, pos: *usize) !void {
    while (pos.* < content.len) {
        const ch = content[pos.*];
        if (std.ascii.isWhitespace(ch)) {
            pos.* += 1;
        } else if (ch == '#') {
            while (pos.* < content.len and content[pos.*] != '\n') : (pos.* += 1) {}
        } else if (std.mem.startsWith(u8, content[pos.*..], "//")) {
            while (pos.* < content.len and content[pos.*] != '\n') : (pos.* += 1) {}
        } else if (std.mem.startsWith(u8, content[pos.*..], "/*")) {
            const end = std.mem.findPos(u8, content, pos.* + 2, "*/") orelse return error.InvalidTrustAnchor;
            pos.* = end + 2;
        } else {
            break;
        }
    }
}

fn nextBindToken(content: []const u8, pos: *usize) !?BindToken {
    try skipBindTrivia(content, pos);
    if (pos.* >= content.len) return null;
    const ch = content[pos.*];
    if (ch == '{' or ch == '}' or ch == ';') {
        const start = pos.*;
        pos.* += 1;
        return .{ .text = content[start..pos.*], .quoted = false };
    }
    if (ch == '"') {
        pos.* += 1;
        const start = pos.*;
        while (pos.* < content.len and content[pos.*] != '"') : (pos.* += 1) {}
        if (pos.* >= content.len) return error.InvalidTrustAnchor;
        const slice = content[start..pos.*];
        pos.* += 1;
        return .{ .text = slice, .quoted = true };
    }
    const start = pos.*;
    while (pos.* < content.len) {
        const c = content[pos.*];
        if (std.ascii.isWhitespace(c) or c == '{' or c == '}' or c == ';' or c == '"' or c == '#') break;
        if (std.mem.startsWith(u8, content[pos.*..], "//") or std.mem.startsWith(u8, content[pos.*..], "/*")) break;
        pos.* += 1;
    }
    return .{ .text = content[start..pos.*], .quoted = false };
}
