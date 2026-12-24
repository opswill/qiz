// DNSSEC trust-chain descent, zone DNSKEY/DS authentication, and cached chain fetching.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const anchors = @import("anchors.zig");
const ds_mod = @import("ds.zig");
const rrsig_mod = @import("rrsig.zig");
const nsec3 = @import("nsec3.zig");
const proof = @import("proof.zig");
const cache_mod = @import("cache.zig");
const packet_mod = @import("packet.zig");
const types = @import("../dnssec_types.zig");

pub const max_chain_depth: usize = 32;
pub const max_signature_attempts: u32 = 256;
pub const max_nsec3_hashes: u32 = nsec3.default_hash_limit;

pub const FetchPurpose = enum {
    /// Primary query or CNAME/DNAME target query (eligible for --ecs).
    target,
    /// Trust-chain sub-query (DS / DNSKEY; MUST NOT carry --ecs).
    chain,
};

pub const FetchError = enum {
    timeout,
    network_error,
    query_limit_exceeded,
    deadline_exceeded,
    upstream_error,
};

pub const FetchResult = union(enum) {
    response: []u8,
    err: FetchError,
};

pub const FetchFn = *const fn (
    ctx: *anyopaque,
    allocator: std.mem.Allocator,
    qname_fqdn: []const u8,
    qtype: u16,
    purpose: FetchPurpose,
) std.mem.Allocator.Error!FetchResult;

pub const Config = struct {
    anchor_store: *const anchors.AnchorStore,
    verification_time: i64,
    fetch_ctx: *anyopaque,
    fetch_fn: FetchFn,
    sig_limit: u32 = max_signature_attempts,
    nsec3_hash_limit: u32 = max_nsec3_hashes,
};

pub const ZoneResolution = struct {
    status: types.Status,
    reason: ?types.Reason = null,
    zone: ?*const cache_mod.ZoneState = null,
};

const DelegationStep = union(enum) {
    delegated_secure: *const cache_mod.ZoneState,
    same_zone,
    terminal: ZoneResolution,
};

pub const ChainResolver = struct {
    allocator: std.mem.Allocator,
    cfg: Config,
    result: *types.VerifyResult,
    cache: cache_mod.SessionCache = .{},
    sig_attempts: u32 = 0,
    nsec3_hashes: u32 = 0,

    pub fn deinit(self: *ChainResolver) void {
        self.cache.deinit(self.allocator);
    }

    pub fn fetchPacket(self: *ChainResolver, qname: canonical.WireName, qtype: u16, purpose: FetchPurpose) !FetchResult {
        if (purpose == .chain) {
            if (self.cache.findPacket(qname.slice(), qtype)) |cached| {
                return .{ .response = try self.allocator.dupe(u8, cached) };
            }
        }
        const fqdn = try canonical.formatFqdnAlloc(self.allocator, qname.slice());
        defer self.allocator.free(fqdn);

        const res = try self.cfg.fetch_fn(self.cfg.fetch_ctx, self.allocator, fqdn, qtype, purpose);
        errdefer if (res == .response) self.allocator.free(res.response);
        if (res == .response and purpose == .chain) {
            try self.cache.putPacket(self.allocator, qname, qtype, res.response, countResponseRecords(res.response));
        }
        return res;
    }

    /// Walks the trust chain from the longest-matching active trust anchor down to
    /// `signer_hint` (when provided and valid) or down through `target`'s parent hierarchy.
    pub fn resolveZoneForTarget(
        self: *ChainResolver,
        target: canonical.WireName,
        anchor_qtype: u16,
        signer_hint: ?canonical.WireName,
    ) !ZoneResolution {
        const sel = try self.cfg.anchor_store.selectForTarget(self.allocator, target.slice(), anchor_qtype, self.cfg.verification_time);
        const matched = switch (sel) {
            .none, .expired_only => return .{ .status = .indeterminate, .reason = .no_trust_anchor },
            .matched => |m| m,
        };
        defer {
            var owned = matched;
            owned.deinit(self.allocator);
        }

        for (matched.anchors) |*ta| {
            const zfqdn = try canonical.formatFqdnAlloc(self.allocator, ta.zone.slice());
            defer self.allocator.free(zfqdn);
            try self.result.addTrustAnchorUnique(
                self.allocator,
                zfqdn,
                if (ta.kind == .ds) "DS" else "DNSKEY",
                ta.key_tag,
                ta.algorithm,
                if (ta.kind == .ds) ta.digest_type else null,
                ta.source.label(),
            );
        }

        var current_zone = try self.authenticateAnchorZone(matched.zone, matched.anchors);
        if (current_zone.status != .secure) return current_zone;

        const max_walk_target: canonical.WireName = if (anchor_qtype == 43) blk: {
            const p = canonical.parentName(target.slice()) orelse target.slice();
            break :blk canonical.WireName.fromRawLower(p) catch target;
        } else if (signer_hint) |hint| blk: {
            if (canonical.isSubdomainOf(hint.slice(), matched.zone.slice()) and
                canonical.isSubdomainOf(target.slice(), hint.slice()))
            {
                break :blk hint;
            }
            if (!canonical.isSubdomainOf(hint.slice(), matched.zone.slice())) {
                return .{ .status = .bogus, .reason = .signature_invalid };
            }
            break :blk target;
        } else target;

        if (canonical.eqlWireName(current_zone.zone.?.zone.slice(), max_walk_target.slice())) {
            return current_zone;
        }

        var descent_buf: [max_chain_depth + 1]canonical.WireName = undefined;
        var descent_len: usize = 0;
        {
            var cur = max_walk_target.slice();
            while (!canonical.eqlWireName(cur, matched.zone.slice())) {
                if (descent_len >= max_chain_depth) {
                    return .{ .status = .@"error", .reason = .chain_limit_exceeded };
                }
                descent_buf[descent_len] = try canonical.WireName.fromRawLower(cur);
                descent_len += 1;
                cur = canonical.parentName(cur) orelse break;
            }
        }

        var idx: usize = descent_len;
        while (idx > 0) {
            idx -= 1;
            const child = descent_buf[idx];
            if (self.cache.findZone(child.slice())) |cached| {
                if (cached.status == .secure) {
                    current_zone = .{ .status = .secure, .zone = cached };
                    const cfqdn = try canonical.formatFqdnAlloc(self.allocator, child.slice());
                    defer self.allocator.free(cfqdn);
                    try self.result.addChainStepUnique(self.allocator, cfqdn, .secure);
                    continue;
                }
                return .{ .status = cached.status, .reason = cached.reason };
            }

            switch (try self.stepDelegation(current_zone.zone.?, child)) {
                .delegated_secure => |child_state| current_zone = .{ .status = .secure, .zone = child_state },
                .same_zone => {},
                .terminal => |res| return res,
            }
        }

        return current_zone;
    }

    fn authenticateAnchorZone(
        self: *ChainResolver,
        zone: canonical.WireName,
        ta_list: []const anchors.TrustAnchor,
    ) !ZoneResolution {
        const zfqdn = try canonical.formatFqdnAlloc(self.allocator, zone.slice());
        defer self.allocator.free(zfqdn);

        if (self.cache.findZone(zone.slice())) |cached| {
            try self.result.addChainStepUnique(self.allocator, zfqdn, cached.status);
            return .{ .status = cached.status, .reason = cached.reason, .zone = cached };
        }

        var ds_anchors: std.ArrayList(records.Ds) = .empty;
        defer ds_anchors.deinit(self.allocator);
        var dnskey_anchors: std.ArrayList(records.Dnskey) = .empty;
        defer dnskey_anchors.deinit(self.allocator);
        for (ta_list) |*ta| {
            if (ta.asDs()) |d| try ds_anchors.append(self.allocator, d);
            if (ta.asDnskey()) |k| try dnskey_anchors.append(self.allocator, k);
        }

        return self.fetchAndVerifyZoneDnskeys(zone, zfqdn, ds_anchors.items, dnskey_anchors.items);
    }

    fn stepDelegation(self: *ChainResolver, parent: *const cache_mod.ZoneState, child: canonical.WireName) !DelegationStep {
        const parent_fqdn = try canonical.formatFqdnAlloc(self.allocator, parent.zone.slice());
        defer self.allocator.free(parent_fqdn);
        const child_fqdn = try canonical.formatFqdnAlloc(self.allocator, child.slice());
        defer self.allocator.free(child_fqdn);

        const fetched = try self.fetchPacket(child, 43, .chain);
        const pkt = switch (fetched) {
            .response => |bytes| bytes,
            .err => |ferr| return .{ .terminal = .{ .status = .@"error", .reason = mapFetchError(ferr) } },
        };
        defer self.allocator.free(pkt);

        var resp = packet_mod.ParsedResponse.parse(self.allocator, pkt) catch |err| {
            if (err == error.TruncatedDnsResponse) {
                try self.result.setErrorDetail(self.allocator, "truncated DNS response (TC=1); enable TCP fallback or use --tcp");
            }
            return .{ .terminal = .{ .status = .@"error", .reason = .upstream_error } };
        };
        defer resp.deinit(self.allocator);

        if (resp.full_rcode != 0 and resp.full_rcode != 3) {
            return .{ .terminal = .{ .status = .@"error", .reason = .upstream_error } };
        }

        var parent_keys: std.ArrayList(records.Dnskey) = .empty;
        defer parent_keys.deinit(self.allocator);
        for (parent.keys.items) |k| try parent_keys.append(self.allocator, k.key);

        var ds_rdatas = try resp.collectRrset(self.allocator, .answer, child.slice(), 43);
        defer ds_rdatas.deinit(self.allocator);

        if (ds_rdatas.items.len != 0) {
            var ds_sigs = try resp.collectRrsigs(self.allocator, .answer, child.slice(), 43);
            defer ds_sigs.deinit(self.allocator);

            const sig_out = try rrsig_mod.verifyRrset(
                self.allocator,
                parent.zone.slice(),
                child.slice(),
                43,
                1,
                ds_rdatas.items,
                ds_sigs.items,
                parent_keys.items,
                null,
                self.cfg.verification_time,
                &self.sig_attempts,
                self.cfg.sig_limit,
            );
            switch (sig_out) {
                .valid => |vsig| {
                    var inc_buf: [32]u8 = undefined;
                    var exp_buf: [32]u8 = undefined;
                    try self.result.addEvent(
                        self.allocator,
                        parent_fqdn,
                        "DS RRset for {s} verified by key tag {d} (alg {d}, valid {s}..{s})",
                        .{
                            child_fqdn,
                            vsig.key_tag,
                            vsig.algorithm,
                            records.formatIso8601Utc(@as(i64, vsig.inception), &inc_buf),
                            records.formatIso8601Utc(@as(i64, vsig.expiration), &exp_buf),
                        },
                    );
                },
                .failed => |f| {
                    const st: types.Status = if (f == .signature_limit_exceeded) .@"error" else .bogus;
                    const rsn: types.Reason = if (f == .rrsig_missing and resp.looksStrippedDnssec())
                        .upstream_stripped_dnssec
                    else
                        mapVerifyFailure(f);
                    try self.result.addChainStepUnique(self.allocator, child_fqdn, st);
                    return .{ .terminal = .{ .status = st, .reason = rsn } };
                },
            }

            var parsed_ds: std.ArrayList(records.Ds) = .empty;
            defer parsed_ds.deinit(self.allocator);
            for (ds_rdatas.items) |rd| {
                const d = records.Ds.parse(rd) catch continue;
                try parsed_ds.append(self.allocator, d);
            }
            if (parsed_ds.items.len == 0) {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .bogus);
                return .{ .terminal = .{ .status = .bogus, .reason = .ds_mismatch } };
            }
            // RFC 6840 §5.11: if no validated DS uses a supported algorithm/digest,
            // downgrade to INSECURE immediately without fetching child DNSKEYs.
            if (ds_mod.matchDsToDnskeys(child.slice(), parsed_ds.items, &.{}, null) == .unsupported_algorithm) {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .insecure);
                try self.result.addEvent(self.allocator, child_fqdn, "all DS algorithms/digests unsupported (RFC 6840 §5.11); degrading to INSECURE", .{});
                _ = try self.cache.putZone(self.allocator, .{ .zone = child, .status = .insecure, .reason = .unsupported_algorithm });
                return .{ .terminal = .{ .status = .insecure, .reason = .unsupported_algorithm } };
            }
            const child_res = try self.fetchAndVerifyZoneDnskeys(child, child_fqdn, parsed_ds.items, &.{});
            if (child_res.status == .secure) return .{ .delegated_secure = child_res.zone.? };
            return .{ .terminal = child_res };
        }

        // RFC 4035 §5.2 / RFC 6840 §4.1: a parent-signed CNAME at `child` proves `child`
        // is an alias inside `parent`, not a zone cut (CNAME cannot coexist with NS/DS).
        var cname_rdatas = try resp.collectRrset(self.allocator, .answer, child.slice(), 5);
        defer cname_rdatas.deinit(self.allocator);
        var cname_sig_failure: ?rrsig_mod.VerifyFailure = null;
        if (cname_rdatas.items.len != 0) {
            var cname_sigs = try resp.collectRrsigs(self.allocator, .answer, child.slice(), 5);
            defer cname_sigs.deinit(self.allocator);
            const cname_sig = try rrsig_mod.verifyRrset(
                self.allocator,
                parent.zone.slice(),
                child.slice(),
                5,
                1,
                cname_rdatas.items,
                cname_sigs.items,
                parent_keys.items,
                null,
                self.cfg.verification_time,
                &self.sig_attempts,
                self.cfg.sig_limit,
            );
            switch (cname_sig) {
                .valid => |vsig| {
                    // Only a non-wildcard CNAME at `child` directly proves no delegation cut.
                    if (!vsig.is_wildcard) {
                        try self.result.addEvent(self.allocator, parent_fqdn, "verified CNAME at {s}; no delegation cut", .{child_fqdn});
                        return .same_zone;
                    }
                },
                .failed => |f| {
                    if (f == .signature_limit_exceeded) {
                        return .{ .terminal = .{ .status = .@"error", .reason = .signature_limit_exceeded } };
                    }
                    cname_sig_failure = f;
                },
            }
        }

        var denial = packet_mod.collectVerifiedDenialRecords(
            self.allocator,
            &resp,
            parent.zone.slice(),
            parent_keys.items,
            self.cfg.verification_time,
            &self.sig_attempts,
            self.cfg.sig_limit,
        ) catch |err| switch (err) {
            error.Nsec3IterationLimit => return .{ .terminal = .{ .status = .@"error", .reason = .nsec3_iteration_limit } },
            error.SignatureLimitExceeded => return .{ .terminal = .{ .status = .@"error", .reason = .signature_limit_exceeded } },
            else => return err,
        };
        defer denial.deinit(self.allocator);

        if (denial.nsecs.items.len == 0 and denial.nsec3s.items.len == 0) {
            const rsn: types.Reason = if (denial.first_sig_failure) |f|
                mapVerifyFailure(f)
            else if (cname_sig_failure) |f|
                if (f == .rrsig_missing and resp.looksStrippedDnssec())
                    .upstream_stripped_dnssec
                else
                    mapVerifyFailure(f)
            else if (resp.looksStrippedDnssec())
                .upstream_stripped_dnssec
            else
                .invalid_denial_proof;
            try self.result.addChainStepUnique(self.allocator, child_fqdn, .bogus);
            return .{ .terminal = .{ .status = .bogus, .reason = rsn } };
        }

        const deleg = proof.proveDelegation(
            parent.zone.slice(),
            child.slice(),
            denial.nsecs.items,
            denial.nsec3s.items,
            &self.nsec3_hashes,
            self.cfg.nsec3_hash_limit,
        );
        switch (deleg) {
            .unsigned_delegation_nsec => {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .insecure);
                try self.result.setProof(self.allocator, .nsec, "unsigned delegation (NSEC)");
                try self.result.addEvent(self.allocator, parent_fqdn, "proved unsigned delegation for {s} via NSEC", .{child_fqdn});
                _ = try self.cache.putZone(self.allocator, .{ .zone = child, .status = .insecure, .reason = .unsigned_delegation });
                return .{ .terminal = .{ .status = .insecure, .reason = .unsigned_delegation } };
            },
            .unsigned_delegation_nsec3 => {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .insecure);
                try self.result.setProof(self.allocator, .nsec3, "unsigned delegation (NSEC3)");
                try self.result.addEvent(self.allocator, parent_fqdn, "proved unsigned delegation for {s} via NSEC3", .{child_fqdn});
                _ = try self.cache.putZone(self.allocator, .{ .zone = child, .status = .insecure, .reason = .unsigned_delegation });
                return .{ .terminal = .{ .status = .insecure, .reason = .unsigned_delegation } };
            },
            .opt_out_insecure => {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .insecure);
                try self.result.setProof(self.allocator, .nsec3_optout, "unsigned delegation (NSEC3 Opt-Out)");
                try self.result.addEvent(self.allocator, parent_fqdn, "proved Opt-Out unsigned delegation for {s}", .{child_fqdn});
                _ = try self.cache.putZone(self.allocator, .{ .zone = child, .status = .insecure, .reason = .nsec3_optout });
                return .{ .terminal = .{ .status = .insecure, .reason = .nsec3_optout } };
            },
            .no_delegation => {
                try self.result.addEvent(self.allocator, parent_fqdn, "no delegation cut at {s}; remaining in {s}", .{ child_fqdn, parent_fqdn });
                return .same_zone;
            },
            .invalid => {
                try self.result.addChainStepUnique(self.allocator, child_fqdn, .bogus);
                return .{ .terminal = .{ .status = .bogus, .reason = .invalid_denial_proof } };
            },
            .nsec3_iteration_limit => return .{ .terminal = .{ .status = .@"error", .reason = .nsec3_iteration_limit } },
            .nsec3_hash_limit => return .{ .terminal = .{ .status = .@"error", .reason = .nsec3_hash_limit } },
        }
    }

    fn fetchAndVerifyZoneDnskeys(
        self: *ChainResolver,
        zone: canonical.WireName,
        zfqdn: []const u8,
        ds_list: []const records.Ds,
        dnskey_anchors: []const records.Dnskey,
    ) !ZoneResolution {
        const fetched = try self.fetchPacket(zone, 48, .chain);
        const pkt = switch (fetched) {
            .response => |bytes| bytes,
            .err => |ferr| return .{ .status = .@"error", .reason = mapFetchError(ferr) },
        };
        defer self.allocator.free(pkt);

        var resp = packet_mod.ParsedResponse.parse(self.allocator, pkt) catch |err| {
            if (err == error.TruncatedDnsResponse) {
                try self.result.setErrorDetail(self.allocator, "truncated DNS response (TC=1); enable TCP fallback or use --tcp");
            }
            return .{ .status = .@"error", .reason = .upstream_error };
        };
        defer resp.deinit(self.allocator);

        if (resp.full_rcode != 0 and resp.full_rcode != 3) {
            return .{ .status = .@"error", .reason = .upstream_error };
        }

        var key_rdatas = try resp.collectRrset(self.allocator, .answer, zone.slice(), 48);
        defer key_rdatas.deinit(self.allocator);
        if (key_rdatas.items.len == 0) {
            if (ds_list.len != 0 and dnskey_anchors.len == 0) {
                if (ds_mod.matchDsToDnskeys(zone.slice(), ds_list, &.{}, null) == .unsupported_algorithm) {
                    try self.result.addChainStepUnique(self.allocator, zfqdn, .insecure);
                    _ = try self.cache.putZone(self.allocator, .{ .zone = zone, .status = .insecure, .reason = .unsupported_algorithm });
                    return .{ .status = .insecure, .reason = .unsupported_algorithm };
                }
            }
            const rsn: types.Reason = if (resp.looksStrippedDnssec()) .upstream_stripped_dnssec else .dnskey_missing;
            try self.result.addChainStepUnique(self.allocator, zfqdn, .bogus);
            return .{ .status = .bogus, .reason = rsn };
        }

        var keys: std.ArrayList(records.Dnskey) = .empty;
        defer keys.deinit(self.allocator);
        for (key_rdatas.items) |rd| {
            const k = records.Dnskey.parse(rd) catch continue;
            try keys.append(self.allocator, k);
        }

        const auth_mask = try self.allocator.alloc(bool, keys.items.len);
        defer self.allocator.free(auth_mask);
        @memset(auth_mask, false);

        var any_matched = false;
        var all_ds_unsupported = false;

        if (ds_list.len != 0) {
            switch (ds_mod.matchDsToDnskeys(zone.slice(), ds_list, keys.items, auth_mask)) {
                .matched => |m| {
                    any_matched = true;
                    try self.result.addEvent(self.allocator, zfqdn, "DS matched DNSKEY key tag {d} (alg {d}, digest {d})", .{ m.key_tag, m.algorithm, m.digest_type });
                },
                .unsupported_algorithm => all_ds_unsupported = true,
                .mismatch => {},
            }
        }

        for (dnskey_anchors) |anchor_key| {
            if (!anchor_key.isUsableZoneKey()) continue;
            for (keys.items, 0..) |k, ki| {
                if (!k.isUsableZoneKey()) continue;
                if (std.mem.eql(u8, k.raw_rdata, anchor_key.raw_rdata)) {
                    auth_mask[ki] = true;
                    any_matched = true;
                    try self.result.addEvent(self.allocator, zfqdn, "DNSKEY trust anchor matched key tag {d} (alg {d})", .{ k.key_tag, k.algorithm });
                }
            }
        }

        if (!any_matched) {
            if (all_ds_unsupported and dnskey_anchors.len == 0) {
                try self.result.addChainStepUnique(self.allocator, zfqdn, .insecure);
                try self.result.addEvent(self.allocator, zfqdn, "all DS algorithms/digests unsupported (RFC 6840 §5.11); degrading to INSECURE", .{});
                _ = try self.cache.putZone(self.allocator, .{ .zone = zone, .status = .insecure, .reason = .unsupported_algorithm });
                return .{ .status = .insecure, .reason = .unsupported_algorithm };
            }
            try self.result.addChainStepUnique(self.allocator, zfqdn, .bogus);
            return .{ .status = .bogus, .reason = .ds_mismatch };
        }

        var key_sigs = try resp.collectRrsigs(self.allocator, .answer, zone.slice(), 48);
        defer key_sigs.deinit(self.allocator);

        const sig_out = try rrsig_mod.verifyRrset(
            self.allocator,
            zone.slice(),
            zone.slice(),
            48,
            1,
            key_rdatas.items,
            key_sigs.items,
            keys.items,
            auth_mask,
            self.cfg.verification_time,
            &self.sig_attempts,
            self.cfg.sig_limit,
        );
        switch (sig_out) {
            .valid => |vsig| {
                var inc_buf: [32]u8 = undefined;
                var exp_buf: [32]u8 = undefined;
                try self.result.addEvent(
                    self.allocator,
                    zfqdn,
                    "DNSKEY RRset self-signature verified by key tag {d} (alg {d}, valid {s}..{s})",
                    .{
                        vsig.key_tag,
                        vsig.algorithm,
                        records.formatIso8601Utc(@as(i64, vsig.inception), &inc_buf),
                        records.formatIso8601Utc(@as(i64, vsig.expiration), &exp_buf),
                    },
                );
            },
            .failed => |f| {
                const st: types.Status = if (f == .signature_limit_exceeded) .@"error" else .bogus;
                const rsn: types.Reason = if (f == .rrsig_missing and resp.looksStrippedDnssec())
                    .upstream_stripped_dnssec
                else
                    mapVerifyFailure(f);
                try self.result.addChainStepUnique(self.allocator, zfqdn, st);
                return .{ .status = st, .reason = rsn };
            },
        }

        var zstate: cache_mod.ZoneState = .{ .zone = zone, .status = .secure };
        var handed_off = false;
        errdefer if (!handed_off) zstate.deinit(self.allocator);
        for (keys.items, 0..) |k, ki| {
            const copy = try self.allocator.dupe(u8, k.raw_rdata);
            errdefer self.allocator.free(copy);
            const reparsed = try records.Dnskey.parse(copy);
            try zstate.keys.append(self.allocator, .{
                .raw_rdata = copy,
                .key = reparsed,
                .authenticated_by_anchor_or_ds = auth_mask[ki],
            });
        }

        // Ownership of `zstate` transfers unconditionally to `cache.putZone`.
        handed_off = true;
        const stored = try self.cache.putZone(self.allocator, zstate);
        try self.result.addChainStepUnique(self.allocator, zfqdn, .secure);
        return .{ .status = .secure, .zone = stored };
    }
};

pub fn mapFetchError(err: FetchError) types.Reason {
    return switch (err) {
        .timeout => .query_timeout,
        .network_error => .network_error,
        .query_limit_exceeded => .query_limit_exceeded,
        .deadline_exceeded => .deadline_exceeded,
        .upstream_error => .upstream_error,
    };
}

pub fn mapVerifyFailure(fail: rrsig_mod.VerifyFailure) types.Reason {
    return switch (fail) {
        .rrsig_missing => .rrsig_missing,
        .rrsig_expired => .rrsig_expired,
        .rrsig_not_yet_valid => .rrsig_not_yet_valid,
        .signature_invalid => .signature_invalid,
        .signature_limit_exceeded => .signature_limit_exceeded,
    };
}

fn countResponseRecords(packet: []const u8) usize {
    if (packet.len < 12) return 0;
    const an = std.mem.readInt(u16, packet[6..8], .big);
    const ns = std.mem.readInt(u16, packet[8..10], .big);
    return @as(usize, an) + @as(usize, ns);
}
