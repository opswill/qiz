// RFC 5155 and RFC 9276 NSEC3 denial-of-existence, Opt-Out, wildcard, and delegation proofs with hard hash limits.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");

pub const max_iterations_limit: u16 = 100;
pub const default_hash_limit: u32 = 2048;

pub const Nsec3Entry = struct {
    owner: canonical.WireName,
    owner_hash: [20]u8,
    nsec3: records.Nsec3,
};

pub const ProofOutcome = enum {
    proven,
    opt_out_insecure,
    invalid,
    iteration_limit,
    hash_limit,
};

pub const DelegationOutcome = enum {
    unsigned_delegation,
    opt_out_insecure,
    no_delegation,
    invalid,
    iteration_limit,
    hash_limit,
};

/// Decodes an NSEC3 owner `<base32hex>.<zone>` and validates it belongs to `zone`
/// with SHA-1 hash algorithm (1) and no unknown flags (`flags & 0xFE == 0`).
pub fn decodeEntry(zone: []const u8, owner: canonical.WireName, nsec3: records.Nsec3) !?Nsec3Entry {
    if (nsec3.hash_algorithm != 1) return null;
    if (nsec3.hasUnknownFlags()) return null;
    if (nsec3.iterations > max_iterations_limit) return error.Nsec3IterationLimit;
    if (nsec3.next_hashed_owner.len != 20) return null;

    const parent = canonical.parentName(owner.slice()) orelse return null;
    if (!canonical.eqlWireName(parent, zone)) return null;
    const first_len = owner.slice()[0];
    if (first_len == 0 or 1 + @as(usize, first_len) >= owner.len) return null;
    const first_label = owner.slice()[1 .. 1 + first_len];

    var hash_buf: [20]u8 = undefined;
    const decoded = records.decodeBase32Hex(first_label, &hash_buf) catch return null;
    if (decoded.len != 20) return null;

    return .{
        .owner = owner,
        .owner_hash = hash_buf,
        .nsec3 = nsec3,
    };
}

/// Computes RFC 5155 §5 iterated SHA-1 hash `IH(salt, wire_name_lower, iterations)`,
/// enforcing the global cumulative hash budget (`hash_count` / `hash_limit`).
pub fn computeHash(
    wire_name_lower: []const u8,
    salt: []const u8,
    iterations: u16,
    hash_count: *u32,
    hash_limit: u32,
) error{ Nsec3IterationLimit, Nsec3HashLimit }![20]u8 {
    if (iterations > max_iterations_limit) return error.Nsec3IterationLimit;
    const needed: u32 = @as(u32, iterations) + 1;
    if (hash_count.* > hash_limit or needed > hash_limit - hash_count.*) {
        return error.Nsec3HashLimit;
    }

    var digest: [20]u8 = undefined;
    {
        var h = std.crypto.hash.Sha1.init(.{});
        h.update(wire_name_lower);
        h.update(salt);
        h.final(&digest);
        hash_count.* += 1;
    }

    var i: u16 = 0;
    while (i < iterations) : (i += 1) {
        var h = std.crypto.hash.Sha1.init(.{});
        h.update(&digest);
        h.update(salt);
        h.final(&digest);
        hash_count.* += 1;
    }
    return digest;
}

/// Returns true if `entry`'s hash interval `(owner_hash, next_hashed_owner)` strictly covers `target_hash`.
pub fn coversHash(entry: *const Nsec3Entry, target_hash: *const [20]u8) bool {
    const owner = entry.owner_hash[0..];
    const next = entry.nsec3.next_hashed_owner;
    const target = target_hash[0..];

    const owner_vs_next = std.mem.order(u8, owner, next);
    const owner_vs_target = std.mem.order(u8, owner, target);
    const target_vs_next = std.mem.order(u8, target, next);

    return switch (owner_vs_next) {
        .lt => owner_vs_target == .lt and target_vs_next == .lt,
        .gt => owner_vs_target == .lt or target_vs_next == .lt,
        .eq => owner_vs_target != .eq,
    };
}

pub fn matchesHash(entry: *const Nsec3Entry, target_hash: *const [20]u8) bool {
    return std.mem.eql(u8, &entry.owner_hash, target_hash);
}

const ParamGroup = struct {
    iterations: u16,
    salt: []const u8,

    fn eql(self: ParamGroup, other: ParamGroup) bool {
        return self.iterations == other.iterations and std.mem.eql(u8, self.salt, other.salt);
    }

    fn matchesEntry(self: ParamGroup, entry: *const Nsec3Entry) bool {
        return entry.nsec3.iterations == self.iterations and std.mem.eql(u8, entry.nsec3.salt, self.salt);
    }
};

fn collectParamGroups(entries: []const Nsec3Entry, out: *[16]ParamGroup) []const ParamGroup {
    var count: usize = 0;
    for (entries) |*e| {
        const g = ParamGroup{ .iterations = e.nsec3.iterations, .salt = e.nsec3.salt };
        var exists = false;
        for (out[0..count]) |prev| {
            if (prev.eql(g)) {
                exists = true;
                break;
            }
        }
        if (!exists and count < out.len) {
            out[count] = g;
            count += 1;
        }
    }
    return out[0..count];
}

fn findMatchInGroup(entries: []const Nsec3Entry, group: ParamGroup, target_hash: *const [20]u8) ?*const Nsec3Entry {
    for (entries) |*e| {
        if (!group.matchesEntry(e)) continue;
        if (matchesHash(e, target_hash)) return e;
    }
    return null;
}

fn findCoverInGroup(entries: []const Nsec3Entry, group: ParamGroup, target_hash: *const [20]u8) ?*const Nsec3Entry {
    for (entries) |*e| {
        if (!group.matchesEntry(e)) continue;
        if (coversHash(e, target_hash)) return e;
    }
    return null;
}

const ClosestEncloserProof = struct {
    encloser: []const u8,
    next_closer: []const u8,
    encloser_entry: *const Nsec3Entry,
    next_closer_cover: *const Nsec3Entry,
};

fn findClosestEncloserProof(
    zone: []const u8,
    qname: []const u8,
    entries: []const Nsec3Entry,
    group: ParamGroup,
    hash_count: *u32,
    hash_limit: u32,
) error{ Nsec3IterationLimit, Nsec3HashLimit }!?ClosestEncloserProof {
    var next_closer = qname;
    while (true) {
        const encloser = canonical.parentName(next_closer) orelse return null;
        if (!canonical.isSubdomainOf(encloser, zone)) return null;

        const enc_hash = try computeHash(encloser, group.salt, group.iterations, hash_count, hash_limit);
        if (findMatchInGroup(entries, group, &enc_hash)) |enc_entry| {
            // RFC 5155 §8.3: Closest encloser cannot be a delegation cut (NS without SOA) or DNAME.
            const is_deleg = enc_entry.nsec3.hasType(2) and !enc_entry.nsec3.hasType(6);
            if (!is_deleg and !enc_entry.nsec3.hasType(39)) {
                const nc_hash = try computeHash(next_closer, group.salt, group.iterations, hash_count, hash_limit);
                if (findCoverInGroup(entries, group, &nc_hash)) |nc_cover| {
                    return .{
                        .encloser = encloser,
                        .next_closer = next_closer,
                        .encloser_entry = enc_entry,
                        .next_closer_cover = nc_cover,
                    };
                }
            }
        }
        if (canonical.eqlWireName(encloser, zone)) return null;
        next_closer = encloser;
    }
}

/// Proves NXDOMAIN via NSEC3 (RFC 5155 §7.2.2).
/// Opt-Out on the NSEC3 covering Next Closer Name degrades cleanly to `.opt_out_insecure`.
pub fn proveNxdomain(
    zone: []const u8,
    qname: []const u8,
    entries: []const Nsec3Entry,
    hash_count: *u32,
    hash_limit: u32,
) ProofOutcome {
    var groups_buf: [16]ParamGroup = undefined;
    const groups = collectParamGroups(entries, &groups_buf);
    var saw_opt_out = false;

    for (groups) |group| {
        const ce = findClosestEncloserProof(zone, qname, entries, group, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        } orelse continue;

        const wc = canonical.makeWildcard(ce.encloser) catch continue;
        const wc_hash = computeHash(wc.slice(), group.salt, group.iterations, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        };
        if (findCoverInGroup(entries, group, &wc_hash) != null) {
            if (ce.next_closer_cover.nsec3.isOptOut()) {
                saw_opt_out = true;
            } else {
                return .proven;
            }
        }
    }
    return if (saw_opt_out) .opt_out_insecure else .invalid;
}

/// Proves NODATA via NSEC3 (RFC 5155 §7.2.3, §7.2.4, §7.2.5, §7.2.7).
pub fn proveNodata(
    zone: []const u8,
    qname: []const u8,
    qtype: u16,
    entries: []const Nsec3Entry,
    hash_count: *u32,
    hash_limit: u32,
) ProofOutcome {
    const check_no_cname = (qtype != 5 and qtype != 43 and qtype != 46 and qtype != 47);
    var groups_buf: [16]ParamGroup = undefined;
    const groups = collectParamGroups(entries, &groups_buf);
    var saw_opt_out = false;

    for (groups) |group| {
        // 1. Direct match at H(qname)
        const q_hash = computeHash(qname, group.salt, group.iterations, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        };
        if (findMatchInGroup(entries, group, &q_hash)) |matched| {
            const is_deleg = matched.nsec3.hasType(2) and !matched.nsec3.hasType(6);
            if (!(qtype != 43 and qtype != 2 and is_deleg)) {
                if (qtype == 255) {
                    if (!matched.nsec3.hasAnyDataType()) return .proven;
                } else if (!matched.nsec3.hasType(qtype) and !(check_no_cname and matched.nsec3.hasType(5))) {
                    return .proven;
                }
            }
        }

        // 2. Closest Encloser Proof: Opt-Out DS NODATA (§7.2.7) or Wildcard NODATA (§7.2.5)
        const ce = findClosestEncloserProof(zone, qname, entries, group, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        } orelse continue;

        if (qtype == 43 and canonical.eqlWireName(ce.next_closer, qname) and ce.next_closer_cover.nsec3.isOptOut()) {
            saw_opt_out = true;
            continue;
        }

        const wc = canonical.makeWildcard(ce.encloser) catch continue;
        const wc_hash = computeHash(wc.slice(), group.salt, group.iterations, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        };
        if (findMatchInGroup(entries, group, &wc_hash)) |wc_match| {
            const absent = if (qtype == 255)
                !wc_match.nsec3.hasAnyDataType()
            else
                (!wc_match.nsec3.hasType(qtype) and !(check_no_cname and wc_match.nsec3.hasType(5)));
            if (absent) {
                if (ce.next_closer_cover.nsec3.isOptOut()) {
                    saw_opt_out = true;
                } else {
                    return .proven;
                }
            }
        }
    }
    return if (saw_opt_out) .opt_out_insecure else .invalid;
}

/// Proves wildcard expansion via NSEC3 (RFC 5155 §7.2.6):
/// An NSEC3 must cover H(next_closer). If that covering NSEC3 has Opt-Out set, returns `.opt_out_insecure`.
pub fn proveWildcardExpansion(
    zone: []const u8,
    qname: []const u8,
    rrsig_labels: u8,
    entries: []const Nsec3Entry,
    hash_count: *u32,
    hash_limit: u32,
) ProofOutcome {
    const owner_labels = canonical.rrsigLabelCount(qname);
    if (rrsig_labels >= owner_labels) return .invalid;
    const base = if (canonical.isWildcard(qname))
        canonical.parentName(qname) orelse return .invalid
    else
        qname;
    const strip_to_next_closer = (owner_labels - rrsig_labels) - 1;
    const next_closer = canonical.stripLeftLabels(base, strip_to_next_closer) orelse return .invalid;
    if (!canonical.isSubdomainOf(next_closer, zone)) return .invalid;

    var groups_buf: [16]ParamGroup = undefined;
    const groups = collectParamGroups(entries, &groups_buf);
    var saw_opt_out = false;

    for (groups) |group| {
        const nc_hash = computeHash(next_closer, group.salt, group.iterations, hash_count, hash_limit) catch |err| {
            return mapBudgetError(err);
        };
        if (findCoverInGroup(entries, group, &nc_hash)) |cover| {
            if (cover.nsec3.isOptOut()) {
                saw_opt_out = true;
            } else {
                return .proven;
            }
        }
    }
    return if (saw_opt_out) .opt_out_insecure else .invalid;
}

/// Evaluates whether parent `zone`'s NSEC3 records prove an unsigned delegation at (or above) `child_zone`,
/// an Opt-Out unsigned delegation, or prove that `child_zone` is NOT delegated (stays in `zone`).
pub fn proveDelegationStatus(
    zone: []const u8,
    child_zone: []const u8,
    entries: []const Nsec3Entry,
    hash_count: *u32,
    hash_limit: u32,
) DelegationOutcome {
    var groups_buf: [16]ParamGroup = undefined;
    const groups = collectParamGroups(entries, &groups_buf);
    var saw_opt_out = false;

    for (groups) |group| {
        // 1. Check direct match at child_zone or ancestors strictly below zone
        var cur = child_zone;
        while (!canonical.eqlWireName(cur, zone)) {
            const cur_hash = computeHash(cur, group.salt, group.iterations, hash_count, hash_limit) catch |err| {
                return mapDelegBudgetError(err);
            };
            if (findMatchInGroup(entries, group, &cur_hash)) |matched| {
                if (matched.nsec3.hasType(43)) return .invalid; // DS exists
                if (matched.nsec3.hasType(2) and !matched.nsec3.hasType(6)) {
                    return .unsigned_delegation;
                }
                if (canonical.eqlWireName(cur, child_zone)) {
                    // Direct match without NS and without DS -> ENT or normal RRset inside zone
                    return .no_delegation;
                }
            }
            cur = canonical.parentName(cur) orelse break;
            if (!canonical.isSubdomainOf(cur, zone)) break;
        }

        // 2. Closest Encloser Proof for child_zone
        const ce = findClosestEncloserProof(zone, child_zone, entries, group, hash_count, hash_limit) catch |err| {
            return mapDelegBudgetError(err);
        } orelse continue;

        if (ce.next_closer_cover.nsec3.isOptOut()) {
            saw_opt_out = true;
        } else {
            return .no_delegation;
        }
    }
    return if (saw_opt_out) .opt_out_insecure else .invalid;
}

fn mapBudgetError(err: error{ Nsec3IterationLimit, Nsec3HashLimit }) ProofOutcome {
    return switch (err) {
        error.Nsec3IterationLimit => .iteration_limit,
        error.Nsec3HashLimit => .hash_limit,
    };
}

fn mapDelegBudgetError(err: error{ Nsec3IterationLimit, Nsec3HashLimit }) DelegationOutcome {
    return switch (err) {
        error.Nsec3IterationLimit => .iteration_limit,
        error.Nsec3HashLimit => .hash_limit,
    };
}
