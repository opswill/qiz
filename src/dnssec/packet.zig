// Lossless DNS response packet parsing and RRset/RRSIG/NSEC/NSEC3 extraction for DNSSEC validation.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const rrsig_mod = @import("rrsig.zig");
const nsec = @import("nsec.zig");
const nsec3 = @import("nsec3.zig");

pub const Section = enum { answer, authority };

pub const ParsedRecord = struct {
    owner: canonical.WireName,
    rtype: u16,
    class: u16,
    ttl: u32,
    canonical_rdata: []u8,

    pub fn deinit(self: *ParsedRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.canonical_rdata);
    }
};

pub const ParsedResponse = struct {
    header: dns.Header,
    full_rcode: u16,
    has_edns: bool,
    edns_do: bool,
    answers: std.ArrayList(ParsedRecord) = .empty,
    authorities: std.ArrayList(ParsedRecord) = .empty,
    total_records: usize = 0,

    pub fn deinit(self: *ParsedResponse, allocator: std.mem.Allocator) void {
        for (self.answers.items) |*rr| rr.deinit(allocator);
        self.answers.deinit(allocator);
        for (self.authorities.items) |*rr| rr.deinit(allocator);
        self.authorities.deinit(allocator);
        self.* = undefined;
    }

    /// Parses a complete DNS wire response packet losslessly into canonicalized records.
    pub fn parse(allocator: std.mem.Allocator, packet: []const u8) !ParsedResponse {
        const header = try dns.parseHeader(packet);
        if (header.qr != 1) return error.InvalidDnsResponse;
        if (header.tc == 1) return error.TruncatedDnsResponse;

        var pos: usize = 12;
        try dns.skipQuestions(packet, &pos, header.qdcount);

        var out: ParsedResponse = .{
            .header = header,
            .full_rcode = header.rcode,
            .has_edns = false,
            .edns_do = false,
        };
        errdefer out.deinit(allocator);

        try parseSection(allocator, packet, &pos, header.ancount, &out.answers);
        try parseSection(allocator, packet, &pos, header.nscount, &out.authorities);

        // Scan Additional section only for OPT (EXTENDED RCODE + DO bit) while validating wire framing.
        for (0..header.arcount) |_| {
            const raw = try dns.parseRawResourceRecord(packet, &pos);
            if (raw.rtype == 41 and !out.has_edns) {
                if (raw.owner.len != 1 or raw.owner.buf[0] != 0) return error.InvalidDnsResponse;
                out.has_edns = true;
                const ext_rcode: u8 = @intCast((raw.ttl >> 24) & 0xff);
                out.full_rcode = (@as(u16, ext_rcode) << 4) | header.rcode;
                out.edns_do = (raw.ttl & 0x8000) != 0;
            }
        }
        if (pos != packet.len) return error.InvalidDnsResponse;
        out.total_records = out.answers.items.len + out.authorities.items.len;
        return out;
    }

    pub fn sectionSlice(self: *const ParsedResponse, sec: Section) []const ParsedRecord {
        return switch (sec) {
            .answer => self.answers.items,
            .authority => self.authorities.items,
        };
    }

    /// Returns true if the response contains zero DNSSEC metadata (no RRSIG, NSEC, NSEC3)
    /// and the server omitted EDNS DO=1, indicating an upstream resolver stripped DNSSEC.
    pub fn looksStrippedDnssec(self: *const ParsedResponse) bool {
        if (self.edns_do) return false;
        for (self.answers.items) |rr| {
            if (rr.rtype == 46 or rr.rtype == 47 or rr.rtype == 50) return false;
        }
        for (self.authorities.items) |rr| {
            if (rr.rtype == 46 or rr.rtype == 47 or rr.rtype == 50) return false;
        }
        return true;
    }

    /// Finds the deepest RRSIG signer zone (if any) covering `(owner, rtype)` in `sec`.
    pub fn findSignerFor(self: *const ParsedResponse, sec: Section, owner: []const u8, rtype: u16) ?canonical.WireName {
        var best: ?canonical.WireName = null;
        var best_labels: u8 = 0;
        for (self.sectionSlice(sec)) |*rr| {
            if (rr.rtype != 46 or rr.class != 1) continue;
            if (!canonical.eqlWireName(rr.owner.slice(), owner)) continue;
            const sig = records.Rrsig.parseUncompressed(rr.canonical_rdata) catch continue;
            if (sig.type_covered != rtype) continue;
            if (!canonical.isSubdomainOf(owner, sig.signer_name.slice())) continue;
            const lcount = canonical.labelCount(sig.signer_name.slice());
            if (best == null or lcount > best_labels) {
                best = sig.signer_name;
                best_labels = lcount;
            }
        }
        return best;
    }

    /// Finds the deepest RRSIG signer zone among Authority NSEC/NSEC3/SOA records that is an ancestor of `target`.
    pub fn findAuthoritySignerFor(self: *const ParsedResponse, target: []const u8) ?canonical.WireName {
        var best: ?canonical.WireName = null;
        var best_labels: u8 = 0;
        for (self.authorities.items) |*rr| {
            if (rr.rtype != 46 or rr.class != 1) continue;
            const sig = records.Rrsig.parseUncompressed(rr.canonical_rdata) catch continue;
            if (sig.type_covered != 47 and sig.type_covered != 50 and sig.type_covered != 6) continue;
            if (!canonical.isSubdomainOf(target, sig.signer_name.slice())) continue;
            const lcount = canonical.labelCount(sig.signer_name.slice());
            if (best == null or lcount > best_labels) {
                best = sig.signer_name;
                best_labels = lcount;
            }
        }
        return best;
    }

    /// Collects canonical RDATA slices for `(owner, rtype)` (class IN) in `sec`.
    pub fn collectRrset(
        self: *const ParsedResponse,
        allocator: std.mem.Allocator,
        sec: Section,
        owner: []const u8,
        rtype: u16,
    ) !std.ArrayList([]const u8) {
        var out: std.ArrayList([]const u8) = .empty;
        errdefer out.deinit(allocator);
        for (self.sectionSlice(sec)) |*rr| {
            if (rr.class != 1 or rr.rtype != rtype) continue;
            if (!canonical.eqlWireName(rr.owner.slice(), owner)) continue;
            try out.append(allocator, rr.canonical_rdata);
        }
        return out;
    }

    /// Collects parsed RRSIG records covering `(owner, rtype)` in `sec`.
    pub fn collectRrsigs(
        self: *const ParsedResponse,
        allocator: std.mem.Allocator,
        sec: Section,
        owner: []const u8,
        rtype: u16,
    ) !std.ArrayList(records.Rrsig) {
        var out: std.ArrayList(records.Rrsig) = .empty;
        errdefer out.deinit(allocator);
        for (self.sectionSlice(sec)) |*rr| {
            if (rr.class != 1 or rr.rtype != 46) continue;
            if (!canonical.eqlWireName(rr.owner.slice(), owner)) continue;
            const sig = records.Rrsig.parseUncompressed(rr.canonical_rdata) catch continue;
            if (sig.type_covered != rtype) continue;
            try out.append(allocator, sig);
        }
        return out;
    }
};

pub const VerifiedDenialRecords = struct {
    nsecs: std.ArrayList(nsec.NsecEntry) = .empty,
    nsec3s: std.ArrayList(nsec3.Nsec3Entry) = .empty,
    first_sig_failure: ?rrsig_mod.VerifyFailure = null,

    pub fn deinit(self: *VerifiedDenialRecords, allocator: std.mem.Allocator) void {
        self.nsecs.deinit(allocator);
        self.nsec3s.deinit(allocator);
    }
};

/// Extracts and RRSIG-verifies all Authority NSEC (47) and NSEC3 (50) RRsets belonging to `zone`.
pub fn collectVerifiedDenialRecords(
    allocator: std.mem.Allocator,
    resp: *const ParsedResponse,
    zone: []const u8,
    dnskeys: []const records.Dnskey,
    verification_time: i64,
    sig_attempts: *u32,
    sig_limit: u32,
) !VerifiedDenialRecords {
    var out: VerifiedDenialRecords = .{};
    errdefer out.deinit(allocator);

    // Track distinct (owner, rtype) RRsets already verified in Authority.
    var seen_owners: std.ArrayList(struct { owner: canonical.WireName, rtype: u16 }) = .empty;
    defer seen_owners.deinit(allocator);

    for (resp.authorities.items) |*rr| {
        if (rr.class != 1 or (rr.rtype != 47 and rr.rtype != 50)) continue;
        if (!canonical.isSubdomainOf(rr.owner.slice(), zone)) continue;

        var already = false;
        for (seen_owners.items) |s| {
            if (s.rtype == rr.rtype and s.owner.eql(&rr.owner)) {
                already = true;
                break;
            }
        }
        if (already) continue;
        try seen_owners.append(allocator, .{ .owner = rr.owner, .rtype = rr.rtype });

        var rdatas = try resp.collectRrset(allocator, .authority, rr.owner.slice(), rr.rtype);
        defer rdatas.deinit(allocator);
        var sigs = try resp.collectRrsigs(allocator, .authority, rr.owner.slice(), rr.rtype);
        defer sigs.deinit(allocator);

        const outcome = try rrsig_mod.verifyRrset(
            allocator,
            zone,
            rr.owner.slice(),
            rr.rtype,
            1,
            rdatas.items,
            sigs.items,
            dnskeys,
            null,
            verification_time,
            sig_attempts,
            sig_limit,
        );
        switch (outcome) {
            .valid => |vsig| {
                // RFC 4035 / RFC 5155: NSEC and NSEC3 records are never wildcard-synthesized.
                if (vsig.is_wildcard) {
                    if (out.first_sig_failure == null) out.first_sig_failure = .signature_invalid;
                    continue;
                }
                if (rr.rtype == 47) {
                    for (rdatas.items) |rd| {
                        const parsed = records.Nsec.parseUncompressed(rd) catch continue;
                        try out.nsecs.append(allocator, .{ .owner = rr.owner, .nsec = parsed });
                    }
                } else {
                    for (rdatas.items) |rd| {
                        const parsed = records.Nsec3.parse(rd) catch continue;
                        const entry = (try nsec3.decodeEntry(zone, rr.owner, parsed)) orelse continue;
                        try out.nsec3s.append(allocator, entry);
                    }
                }
            },
            .failed => |fail| {
                if (fail == .signature_limit_exceeded) return error.SignatureLimitExceeded;
                if (out.first_sig_failure == null) out.first_sig_failure = fail;
            },
        }
    }

    return out;
}

fn parseSection(
    allocator: std.mem.Allocator,
    packet: []const u8,
    pos: *usize,
    count: u16,
    out: *std.ArrayList(ParsedRecord),
) !void {
    for (0..count) |_| {
        const raw = try dns.parseRawResourceRecord(packet, pos);
        const owner_lower = try canonical.WireName.fromRawLower(raw.owner.slice());
        const canon_rdata = try canonical.canonicalizeRdata(allocator, packet, raw.rtype, raw.rdata_offset, raw.rdata.len);
        errdefer allocator.free(canon_rdata);
        try out.append(allocator, .{
            .owner = owner_lower,
            .rtype = raw.rtype,
            .class = raw.class,
            .ttl = raw.ttl,
            .canonical_rdata = canon_rdata,
        });
    }
}
