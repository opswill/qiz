// Pure in-memory DNSSEC target validation state machine (positive, CNAME/DNAME, wildcard, NXDOMAIN, NODATA).
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const rrsig_mod = @import("rrsig.zig");
const proof = @import("proof.zig");
const packet_mod = @import("packet.zig");
const chain_mod = @import("chain.zig");
const types = @import("../dnssec_types.zig");

pub const max_cname_depth: usize = 16;
pub const max_chain_depth = chain_mod.max_chain_depth;
pub const max_signature_attempts = chain_mod.max_signature_attempts;
pub const max_nsec3_hashes = chain_mod.max_nsec3_hashes;

pub const FetchPurpose = chain_mod.FetchPurpose;
pub const FetchError = chain_mod.FetchError;
pub const FetchResult = chain_mod.FetchResult;
pub const FetchFn = chain_mod.FetchFn;
pub const Config = chain_mod.Config;

pub fn validate(
    allocator: std.mem.Allocator,
    qname_text: []const u8,
    qtype: u16,
    cfg: Config,
    result: *types.VerifyResult,
) !void {
    const start_wire = canonical.WireName.fromText(qname_text) catch {
        result.status = .@"error";
        result.reason = .upstream_error;
        try result.setErrorDetail(allocator, "invalid query name");
        return;
    };

    var v = Validator{
        .allocator = allocator,
        .result = result,
        .chain = .{
            .allocator = allocator,
            .cfg = cfg,
            .result = result,
        },
    };
    defer v.chain.deinit();

    try v.run(start_wire, qtype);
}

const StepOutcome = struct {
    status: types.Status,
    reason: ?types.Reason = null,
};

const Validator = struct {
    allocator: std.mem.Allocator,
    result: *types.VerifyResult,
    chain: chain_mod.ChainResolver,

    fn run(self: *Validator, initial_qname: canonical.WireName, qtype: u16) !void {
        var visited: [max_cname_depth + 1]canonical.WireName = undefined;
        var visited_len: usize = 0;

        var current_name = initial_qname;
        var overall_status: types.Status = .secure;
        var overall_reason: ?types.Reason = null;

        while (true) {
            if (!try self.recordVisited(&visited, &visited_len, current_name)) return;

            const fetched = try self.chain.fetchPacket(current_name, qtype, .target);
            const packet_bytes = switch (fetched) {
                .response => |bytes| bytes,
                .err => |ferr| return self.finishFetchError(ferr),
            };
            defer self.allocator.free(packet_bytes);

            var resp = packet_mod.ParsedResponse.parse(self.allocator, packet_bytes) catch |err| {
                const detail = if (err == error.TruncatedDnsResponse)
                    "truncated DNS response (TC=1); enable TCP fallback or use --tcp"
                else
                    "malformed DNS response packet";
                return self.finishError(.upstream_error, detail);
            };
            defer resp.deinit(self.allocator);

            self.result.response_rcode = resp.full_rcode;
            if (resp.full_rcode != 0 and resp.full_rcode != 3) {
                self.result.response_kind = .@"error";
                return self.finishError(.upstream_error, "upstream returned non-verifiable RCODE");
            }

            var need_followup = false;
            while (true) {
                // 0. ANY (255) positive answers: validate each distinct non-RRSIG RRset at current_name.
                if (qtype == 255 and hasAnyAnswer(&resp, current_name.slice())) {
                    var seen_types: std.ArrayList(u16) = .empty;
                    defer seen_types.deinit(self.allocator);
                    for (resp.answers.items) |*rr| {
                        if (rr.class != 1 or rr.rtype == 46) continue;
                        if (!canonical.eqlWireName(rr.owner.slice(), current_name.slice())) continue;
                        if (std.mem.findScalar(u16, seen_types.items, rr.rtype) != null) continue;
                        try seen_types.append(self.allocator, rr.rtype);

                        const step = try self.validateRrsetInPacket(&resp, .answer, current_name, rr.rtype);
                        overall_status = types.Status.combine(overall_status, step.status);
                        if (step.reason) |r| overall_reason = pickReason(overall_status, overall_reason, r);
                        if (isTerminalFailure(step.status)) return self.finish(overall_status, overall_reason);
                        try self.appendAnswerRecords(&resp, current_name.slice(), rr.rtype, step.status);
                    }
                    self.result.response_kind = .positive;
                    return self.finish(overall_status, overall_reason);
                }

                // 1. Direct answer match for (current_name, qtype)
                if (hasAnswer(&resp, current_name.slice(), qtype)) {
                    const step = try self.validateRrsetInPacket(&resp, .answer, current_name, qtype);
                    overall_status = types.Status.combine(overall_status, step.status);
                    if (step.reason) |r| overall_reason = pickReason(overall_status, overall_reason, r);
                    if (isTerminalFailure(step.status)) return self.finish(overall_status, overall_reason);
                    try self.appendAnswerRecords(&resp, current_name.slice(), qtype, step.status);
                    self.result.response_kind = .positive;
                    return self.finish(overall_status, overall_reason);
                }

                // 2. DNAME synthesis (RFC 6672) matching a strict ancestor of current_name
                if (qtype != 39) {
                    if (findMatchingDname(&resp, current_name.slice())) |dname_rec| {
                        const step = try self.validateRrsetInPacket(&resp, .answer, dname_rec.owner, 39);
                        overall_status = types.Status.combine(overall_status, step.status);
                        if (step.reason) |r| overall_reason = pickReason(overall_status, overall_reason, r);
                        if (isTerminalFailure(step.status)) return self.finish(overall_status, overall_reason);

                        const synth = synthesizeDnameTarget(current_name.slice(), dname_rec.owner.slice(), dname_rec.canonical_rdata) catch {
                            return self.finish(.bogus, .signature_invalid);
                        };
                        try self.appendAnswerRecords(&resp, dname_rec.owner.slice(), 39, step.status);

                        if (hasAnswer(&resp, current_name.slice(), 5)) {
                            const cname_target = findSingleCname(&resp, current_name.slice()) orelse {
                                return self.finish(.bogus, .signature_invalid);
                            };
                            if (!canonical.eqlWireName(cname_target.slice(), synth.slice())) {
                                return self.finish(.bogus, .signature_invalid);
                            }
                            try self.appendAnswerRecords(&resp, current_name.slice(), 5, step.status);
                        }

                        current_name = synth;
                        if (needsFollowupQuery(&resp, current_name.slice(), qtype)) {
                            need_followup = true;
                            break;
                        }
                        if (!try self.recordVisited(&visited, &visited_len, current_name)) return;
                        continue;
                    }
                }

                // 3. CNAME hop (when qtype != CNAME)
                if (qtype != 5 and hasAnswer(&resp, current_name.slice(), 5)) {
                    const step = try self.validateRrsetInPacket(&resp, .answer, current_name, 5);
                    overall_status = types.Status.combine(overall_status, step.status);
                    if (step.reason) |r| overall_reason = pickReason(overall_status, overall_reason, r);
                    if (isTerminalFailure(step.status)) return self.finish(overall_status, overall_reason);

                    const next_target = findSingleCname(&resp, current_name.slice()) orelse {
                        return self.finish(.bogus, .signature_invalid);
                    };
                    try self.appendAnswerRecords(&resp, current_name.slice(), 5, step.status);

                    current_name = next_target;
                    if (needsFollowupQuery(&resp, current_name.slice(), qtype)) {
                        need_followup = true;
                        break;
                    }
                    if (!try self.recordVisited(&visited, &visited_len, current_name)) return;
                    continue;
                }

                // 4. Terminal negative response (NXDOMAIN or NODATA) for current_name
                self.result.response_kind = if (resp.full_rcode == 3) .nxdomain else .nodata;
                const neg = try self.validateNegative(&resp, current_name, qtype);
                overall_status = types.Status.combine(overall_status, neg.status);
                if (neg.reason) |r| overall_reason = pickReason(overall_status, overall_reason, r);
                return self.finish(overall_status, overall_reason);
            }

            if (!need_followup) break;
        }
    }

    fn recordVisited(self: *Validator, visited: *[max_cname_depth + 1]canonical.WireName, visited_len: *usize, name: canonical.WireName) !bool {
        if (visited_len.* > max_cname_depth) {
            try self.finishError(.chain_limit_exceeded, "CNAME/DNAME redirection depth exceeded limit");
            return false;
        }
        for (visited[0..visited_len.*]) |prev| {
            if (prev.eql(&name)) {
                try self.finishError(.chain_limit_exceeded, "CNAME/DNAME loop detected");
                return false;
            }
        }
        visited[visited_len.*] = name;
        visited_len.* += 1;
        return true;
    }

    fn validateRrsetInPacket(
        self: *Validator,
        resp: *const packet_mod.ParsedResponse,
        sec: packet_mod.Section,
        owner: canonical.WireName,
        rtype: u16,
    ) !StepOutcome {
        const signer_hint = resp.findSignerFor(sec, owner.slice(), rtype);
        const zone_res = try self.chain.resolveZoneForTarget(owner, rtype, signer_hint);
        if (zone_res.status != .secure) {
            return .{ .status = zone_res.status, .reason = zone_res.reason };
        }
        const zstate = zone_res.zone.?;

        var rdatas = try resp.collectRrset(self.allocator, sec, owner.slice(), rtype);
        defer rdatas.deinit(self.allocator);
        var sigs = try resp.collectRrsigs(self.allocator, sec, owner.slice(), rtype);
        defer sigs.deinit(self.allocator);

        var dnskeys: std.ArrayList(records.Dnskey) = .empty;
        defer dnskeys.deinit(self.allocator);
        var auth_mask: std.ArrayList(bool) = .empty;
        defer auth_mask.deinit(self.allocator);
        for (zstate.keys.items) |k| {
            try dnskeys.append(self.allocator, k.key);
            try auth_mask.append(self.allocator, k.authenticated_by_anchor_or_ds);
        }

        const use_mask: ?[]const bool = if (rtype == 48 and canonical.eqlWireName(owner.slice(), zstate.zone.slice()))
            auth_mask.items
        else
            null;

        const outcome = try rrsig_mod.verifyRrset(
            self.allocator,
            zstate.zone.slice(),
            owner.slice(),
            rtype,
            1,
            rdatas.items,
            sigs.items,
            dnskeys.items,
            use_mask,
            self.chain.cfg.verification_time,
            &self.chain.sig_attempts,
            self.chain.cfg.sig_limit,
        );

        switch (outcome) {
            .valid => |vsig| {
                const zname = try canonical.formatFqdnAlloc(self.allocator, zstate.zone.slice());
                defer self.allocator.free(zname);
                const oname = try canonical.formatFqdnAlloc(self.allocator, owner.slice());
                defer self.allocator.free(oname);
                var inc_buf: [32]u8 = undefined;
                var exp_buf: [32]u8 = undefined;
                try self.result.addEvent(
                    self.allocator,
                    zname,
                    "RRSIG verified for {s} (type {d}) with key tag {d} alg {d} (valid {s}..{s})",
                    .{
                        oname,
                        rtype,
                        vsig.key_tag,
                        vsig.algorithm,
                        records.formatIso8601Utc(@as(i64, vsig.inception), &inc_buf),
                        records.formatIso8601Utc(@as(i64, vsig.expiration), &exp_buf),
                    },
                );

                if (vsig.is_wildcard) {
                    var denial = packet_mod.collectVerifiedDenialRecords(
                        self.allocator,
                        resp,
                        zstate.zone.slice(),
                        dnskeys.items,
                        self.chain.cfg.verification_time,
                        &self.chain.sig_attempts,
                        self.chain.cfg.sig_limit,
                    ) catch |err| switch (err) {
                        error.Nsec3IterationLimit => return .{ .status = .@"error", .reason = .nsec3_iteration_limit },
                        error.SignatureLimitExceeded => return .{ .status = .@"error", .reason = .signature_limit_exceeded },
                        else => return err,
                    };
                    defer denial.deinit(self.allocator);

                    if (denial.nsecs.items.len == 0 and denial.nsec3s.items.len == 0) {
                        if (denial.first_sig_failure) |f| {
                            return .{ .status = .bogus, .reason = chain_mod.mapVerifyFailure(f) };
                        }
                    }

                    const wc_proof = proof.proveWildcardExpansion(
                        zstate.zone.slice(),
                        owner.slice(),
                        vsig.labels,
                        denial.nsecs.items,
                        denial.nsec3s.items,
                        &self.chain.nsec3_hashes,
                        self.chain.cfg.nsec3_hash_limit,
                    );
                    return try self.mapProofResult(wc_proof, "wildcard expansion", zname);
                }

                return .{ .status = .secure };
            },
            .failed => |fail| {
                if (fail == .signature_limit_exceeded) {
                    return .{ .status = .@"error", .reason = .signature_limit_exceeded };
                }
                if (fail == .rrsig_missing and resp.looksStrippedDnssec()) {
                    return .{ .status = .bogus, .reason = .upstream_stripped_dnssec };
                }
                return .{ .status = .bogus, .reason = chain_mod.mapVerifyFailure(fail) };
            },
        }
    }

    fn validateNegative(
        self: *Validator,
        resp: *const packet_mod.ParsedResponse,
        qname: canonical.WireName,
        qtype: u16,
    ) !StepOutcome {
        const signer_hint = resp.findAuthoritySignerFor(qname.slice());
        const zone_res = try self.chain.resolveZoneForTarget(qname, qtype, signer_hint);
        if (zone_res.status != .secure) {
            return .{ .status = zone_res.status, .reason = zone_res.reason };
        }
        const zstate = zone_res.zone.?;

        var dnskeys: std.ArrayList(records.Dnskey) = .empty;
        defer dnskeys.deinit(self.allocator);
        for (zstate.keys.items) |k| try dnskeys.append(self.allocator, k.key);

        var denial = packet_mod.collectVerifiedDenialRecords(
            self.allocator,
            resp,
            zstate.zone.slice(),
            dnskeys.items,
            self.chain.cfg.verification_time,
            &self.chain.sig_attempts,
            self.chain.cfg.sig_limit,
        ) catch |err| switch (err) {
            error.Nsec3IterationLimit => return .{ .status = .@"error", .reason = .nsec3_iteration_limit },
            error.SignatureLimitExceeded => return .{ .status = .@"error", .reason = .signature_limit_exceeded },
            else => return err,
        };
        defer denial.deinit(self.allocator);

        if (denial.nsecs.items.len == 0 and denial.nsec3s.items.len == 0) {
            if (denial.first_sig_failure) |f| {
                return .{ .status = .bogus, .reason = chain_mod.mapVerifyFailure(f) };
            }
            if (resp.looksStrippedDnssec()) {
                return .{ .status = .bogus, .reason = .upstream_stripped_dnssec };
            }
            return .{ .status = .bogus, .reason = .invalid_denial_proof };
        }

        const zname = try canonical.formatFqdnAlloc(self.allocator, zstate.zone.slice());
        defer self.allocator.free(zname);

        const pr = if (resp.full_rcode == 3)
            proof.proveNxdomain(zstate.zone.slice(), qname.slice(), denial.nsecs.items, denial.nsec3s.items, &self.chain.nsec3_hashes, self.chain.cfg.nsec3_hash_limit)
        else
            proof.proveNodata(zstate.zone.slice(), qname.slice(), qtype, denial.nsecs.items, denial.nsec3s.items, &self.chain.nsec3_hashes, self.chain.cfg.nsec3_hash_limit);

        const label = if (resp.full_rcode == 3) "authenticated denial of existence" else "authenticated NODATA";
        return try self.mapProofResult(pr, label, zname);
    }

    fn mapProofResult(self: *Validator, pr: proof.ProofResult, label: []const u8, zname: []const u8) !StepOutcome {
        return switch (pr) {
            .proven_nsec => {
                const desc = try self.allocator.print("{s} (NSEC)", .{label});
                defer self.allocator.free(desc);
                try self.result.setProof(self.allocator, .nsec, desc);
                try self.result.addEvent(self.allocator, zname, "verified {s}", .{desc});
                return .{ .status = .secure };
            },
            .proven_nsec3 => {
                const desc = try self.allocator.print("{s} (NSEC3)", .{label});
                defer self.allocator.free(desc);
                try self.result.setProof(self.allocator, .nsec3, desc);
                try self.result.addEvent(self.allocator, zname, "verified {s}", .{desc});
                return .{ .status = .secure };
            },
            .opt_out_insecure => {
                const desc = try self.allocator.print("{s} (NSEC3 Opt-Out)", .{label});
                defer self.allocator.free(desc);
                try self.result.setProof(self.allocator, .nsec3_optout, desc);
                try self.result.addEvent(self.allocator, zname, "NSEC3 Opt-Out span degrades {s} to INSECURE", .{label});
                return .{ .status = .insecure, .reason = .nsec3_optout };
            },
            .invalid => .{ .status = .bogus, .reason = .invalid_denial_proof },
            .nsec3_iteration_limit => .{ .status = .@"error", .reason = .nsec3_iteration_limit },
            .nsec3_hash_limit => .{ .status = .@"error", .reason = .nsec3_hash_limit },
        };
    }

    fn appendAnswerRecords(self: *Validator, resp: *const packet_mod.ParsedResponse, owner: []const u8, rtype: u16, status: types.Status) !void {
        for (resp.answers.items) |*rr| {
            if (rr.class != 1 or rr.rtype != rtype) continue;
            if (!canonical.eqlWireName(rr.owner.slice(), owner)) continue;
            const fqdn = try canonical.formatFqdnAlloc(self.allocator, rr.owner.slice());
            errdefer self.allocator.free(fqdn);
            const rdata_copy = try self.allocator.dupe(u8, rr.canonical_rdata);
            errdefer self.allocator.free(rdata_copy);
            try self.result.answers.append(self.allocator, .{
                .name = fqdn,
                .ttl = rr.ttl,
                .class = rr.class,
                .rtype = rr.rtype,
                .rdata = rdata_copy,
                .status = status,
            });
        }
    }

    fn finish(self: *Validator, status: types.Status, reason: ?types.Reason) !void {
        self.result.status = status;
        self.result.reason = if (status == .secure) null else reason;
        if (status == .@"error" and self.result.error_detail == null) {
            if (reason) |r| {
                try self.result.setErrorDetail(self.allocator, r.description());
            }
        }
    }

    fn finishError(self: *Validator, reason: types.Reason, detail: []const u8) !void {
        self.result.status = .@"error";
        self.result.reason = reason;
        try self.result.setErrorDetail(self.allocator, detail);
    }

    fn finishFetchError(self: *Validator, ferr: FetchError) !void {
        const reason = chain_mod.mapFetchError(ferr);
        self.result.status = .@"error";
        self.result.reason = reason;
        if (self.result.error_detail == null) {
            try self.result.setErrorDetail(self.allocator, reason.description());
        }
    }
};

fn isTerminalFailure(status: types.Status) bool {
    return status == .@"error" or status == .bogus or status == .indeterminate;
}

fn hasAnswer(resp: *const packet_mod.ParsedResponse, owner: []const u8, rtype: u16) bool {
    for (resp.answers.items) |*rr| {
        if (rr.class == 1 and rr.rtype == rtype and canonical.eqlWireName(rr.owner.slice(), owner)) return true;
    }
    return false;
}

fn hasAnyAnswer(resp: *const packet_mod.ParsedResponse, owner: []const u8) bool {
    for (resp.answers.items) |*rr| {
        if (rr.class == 1 and rr.rtype != 46 and canonical.eqlWireName(rr.owner.slice(), owner)) return true;
    }
    return false;
}

fn needsFollowupQuery(resp: *const packet_mod.ParsedResponse, target: []const u8, qtype: u16) bool {
    const has_target_answer = if (qtype == 255)
        hasAnyAnswer(resp, target)
    else
        hasAnswer(resp, target, qtype);
    if (has_target_answer or hasAnswer(resp, target, 5) or findMatchingDname(resp, target) != null) {
        return false;
    }
    if (resp.full_rcode == 3) return false;
    // Stay in the current response only if Authority already carries negative proof
    // (SOA, NSEC, or NSEC3) for a zone covering `target`. Authoritative responses to
    // cross-zone CNAMEs often include the source zone's NS records in Authority, which
    // must still trigger a follow-up query for `target`.
    return !hasNegativeAuthorityFor(resp, target);
}

fn hasNegativeAuthorityFor(resp: *const packet_mod.ParsedResponse, target: []const u8) bool {
    if (resp.findAuthoritySignerFor(target) != null) return true;
    for (resp.authorities.items) |*rr| {
        if (rr.class == 1 and rr.rtype == 6 and canonical.isSubdomainOf(target, rr.owner.slice())) return true;
    }
    return false;
}

fn findSingleCname(resp: *const packet_mod.ParsedResponse, owner: []const u8) ?canonical.WireName {
    var target: ?canonical.WireName = null;
    for (resp.answers.items) |*rr| {
        if (rr.class != 1 or rr.rtype != 5) continue;
        if (!canonical.eqlWireName(rr.owner.slice(), owner)) continue;
        const parsed = canonical.WireName.fromRawLower(rr.canonical_rdata) catch return null;
        if (target) |prev| {
            if (!prev.eql(&parsed)) return null;
        } else {
            target = parsed;
        }
    }
    return target;
}

fn findMatchingDname(resp: *const packet_mod.ParsedResponse, qname: []const u8) ?*const packet_mod.ParsedRecord {
    var best: ?*const packet_mod.ParsedRecord = null;
    var best_labels: u8 = 0;
    for (resp.answers.items) |*rr| {
        if (rr.class != 1 or rr.rtype != 39) continue;
        if (canonical.eqlWireName(qname, rr.owner.slice())) continue;
        if (!canonical.isSubdomainOf(qname, rr.owner.slice())) continue;
        const lc = canonical.labelCount(rr.owner.slice());
        if (best == null or lc > best_labels) {
            best = rr;
            best_labels = lc;
        }
    }
    return best;
}

/// RFC 6672 §2.2: replaces the `dname_owner` suffix of `qname` with `dname_target`.
fn synthesizeDnameTarget(qname: []const u8, dname_owner: []const u8, dname_target: []const u8) !canonical.WireName {
    const q_labels = canonical.labelCount(qname);
    const d_labels = canonical.labelCount(dname_owner);
    if (q_labels <= d_labels) return error.InvalidDnameSynthesis;
    const prefix_labels = q_labels - d_labels;

    var pos: usize = 0;
    var i: usize = 0;
    while (i < prefix_labels) : (i += 1) {
        if (pos >= qname.len) return error.InvalidDnameSynthesis;
        const llen = qname[pos];
        if (llen == 0 or pos + 1 + llen > qname.len) return error.InvalidDnameSynthesis;
        pos += 1 + llen;
    }

    const target_wire = try canonical.WireName.fromRawLower(dname_target);
    if (pos + target_wire.len > canonical.max_wire_name_len) return error.InvalidDnameSynthesis;

    var out: canonical.WireName = .{ .len = pos + target_wire.len };
    @memcpy(out.buf[0..pos], qname[0..pos]);
    @memcpy(out.buf[pos .. pos + target_wire.len], target_wire.slice());
    return out;
}

fn pickReason(overall: types.Status, existing: ?types.Reason, incoming: types.Reason) types.Reason {
    if (existing == null) return incoming;
    return switch (overall) {
        .bogus, .@"error", .indeterminate => incoming,
        else => existing.?,
    };
}
