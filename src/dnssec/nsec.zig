// RFC 4035 §5.4 and RFC 6840 §4 NSEC denial-of-existence, wildcard, and delegation proofs.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");

pub const NsecEntry = struct {
    owner: canonical.WireName,
    nsec: records.Nsec,
};

pub const DelegationOutcome = enum {
    unsigned_delegation,
    no_delegation,
    invalid,
};

/// Returns true if `entry` is an ancestor delegation cut (NS without SOA) strictly above `target`.
fn isAncestorDelegationCut(entry: *const NsecEntry, target: []const u8) bool {
    if (!entry.nsec.hasType(2) or entry.nsec.hasType(6)) return false;
    return canonical.isSubdomainOf(target, entry.owner.slice()) and
        !canonical.eqlWireName(target, entry.owner.slice());
}

/// Returns true if `entry` strictly covers `target` in canonical DNS name order within `zone`,
/// ignoring delegation cuts strictly above `target`.
pub fn covers(entry: *const NsecEntry, target: []const u8, zone: []const u8) bool {
    const owner = entry.owner.slice();
    const next = entry.nsec.next_domain_name.slice();
    if (!canonical.isSubdomainOf(owner, zone) or !canonical.isSubdomainOf(next, zone)) return false;
    if (!canonical.isSubdomainOf(target, zone)) return false;
    if (isAncestorDelegationCut(entry, target)) return false;

    const owner_vs_next = canonical.compareCanonicalName(owner, next);
    const owner_vs_target = canonical.compareCanonicalName(owner, target);
    const target_vs_next = canonical.compareCanonicalName(target, next);

    return switch (owner_vs_next) {
        .lt => owner_vs_target == .lt and target_vs_next == .lt,
        // RFC 4035 §5.4: a wrap-around NSEC must point back to the zone apex.
        .gt => canonical.eqlWireName(next, zone) and owner_vs_target == .lt,
        // Single-name zone: apex NSEC points to itself and covers all strict descendants.
        .eq => canonical.eqlWireName(owner, zone) and owner_vs_target != .eq,
    };
}

/// Returns true if `entry` proves `target` is an Empty Non-Terminal (ENT):
/// `entry` covers `target` AND `next` is a strict descendant of `target`.
pub fn provesEnt(entry: *const NsecEntry, target: []const u8, zone: []const u8) bool {
    if (!covers(entry, target, zone)) return false;
    const next = entry.nsec.next_domain_name.slice();
    return canonical.isSubdomainOf(next, target) and !canonical.eqlWireName(next, target);
}

/// Returns true if `entry` proves `target` does not exist at all (neither directly nor as an ENT).
pub fn provesNonExistence(entry: *const NsecEntry, target: []const u8, zone: []const u8) bool {
    return covers(entry, target, zone) and !provesEnt(entry, target, zone);
}

/// Computes the closest encloser of `qname` within `zone` given a covering NSEC `(owner, next)`.
fn closestEncloserFromNsec(qname: []const u8, entry: *const NsecEntry, zone: []const u8) []const u8 {
    var cand = qname;
    while (true) {
        if (canonical.isSubdomainOf(entry.owner.slice(), cand) or
            canonical.isSubdomainOf(entry.nsec.next_domain_name.slice(), cand))
        {
            if (canonical.isSubdomainOf(cand, zone)) return cand;
            return zone;
        }
        cand = canonical.parentName(cand) orelse return zone;
        if (!canonical.isSubdomainOf(cand, zone)) return zone;
    }
}

/// Proves NXDOMAIN for `qname` in `zone`:
/// 1) Some NSEC proves `qname` does not exist (and is not an ENT);
/// 2) Some NSEC proves the wildcard `*.<closest_encloser>` does not exist.
pub fn proveNxdomain(zone: []const u8, qname: []const u8, entries: []const NsecEntry) bool {
    for (entries) |*n1| {
        if (!provesNonExistence(n1, qname, zone)) continue;
        const ce = closestEncloserFromNsec(qname, n1, zone);
        const wc = canonical.makeWildcard(ce) catch continue;
        for (entries) |*n2| {
            if (provesNonExistence(n2, wc.slice(), zone)) return true;
        }
    }
    return false;
}

/// Proves NODATA for `(qname, qtype)` in `zone`:
/// 1) Direct NSEC match at `qname` lacking `qtype` (and lacking `CNAME` when applicable);
/// 2) ENT proof where an NSEC covers `qname` with `next` strictly below `qname`;
/// 3) Wildcard NODATA where `qname` does not exist and `*.<closest_encloser>` matches NSEC lacking `qtype`/`CNAME`.
pub fn proveNodata(zone: []const u8, qname: []const u8, qtype: u16, entries: []const NsecEntry) bool {
    const check_no_cname = (qtype != 5 and qtype != 43 and qtype != 46 and qtype != 47);

    // 1. Direct match at qname
    for (entries) |*entry| {
        if (!canonical.isSubdomainOf(entry.owner.slice(), zone)) continue;
        if (!canonical.eqlWireName(entry.owner.slice(), qname)) continue;
        // Delegation cut (NS without SOA) is only authoritative for DS (and NS).
        if (qtype != 43 and qtype != 2 and entry.nsec.hasType(2) and !entry.nsec.hasType(6)) continue;
        if (qtype == 255) {
            if (entry.nsec.hasAnyDataType()) continue;
            return true;
        }
        if (entry.nsec.hasType(qtype)) continue;
        if (check_no_cname and entry.nsec.hasType(5)) continue;
        return true;
    }

    // 2. Empty Non-Terminal (ENT) proof
    for (entries) |*entry| {
        if (provesEnt(entry, qname, zone)) return true;
    }

    // 3. Wildcard NODATA proof
    for (entries) |*n1| {
        if (!provesNonExistence(n1, qname, zone)) continue;
        const ce = closestEncloserFromNsec(qname, n1, zone);
        const wc = canonical.makeWildcard(ce) catch continue;
        for (entries) |*n2| {
            if (!canonical.isSubdomainOf(n2.owner.slice(), zone)) continue;
            if (!canonical.eqlWireName(n2.owner.slice(), wc.slice())) continue;
            if (qtype == 255) {
                if (n2.nsec.hasAnyDataType()) continue;
                return true;
            }
            if (n2.nsec.hasType(qtype)) continue;
            if (check_no_cname and n2.nsec.hasType(5)) continue;
            return true;
        }
    }

    return false;
}

/// Proves wildcard expansion for `qname` synthesized from `*.<suffix of rrsig_labels>` (RFC 4035 §5.3.4):
/// The next-closer name (direct child of the closest encloser along `qname`) MUST NOT exist (not even as an ENT).
pub fn proveWildcardExpansion(zone: []const u8, qname: []const u8, rrsig_labels: u8, entries: []const NsecEntry) bool {
    const owner_labels = canonical.rrsigLabelCount(qname);
    if (rrsig_labels >= owner_labels) return false;
    const base = if (canonical.isWildcard(qname))
        canonical.parentName(qname) orelse return false
    else
        qname;
    const strip_to_next_closer = (owner_labels - rrsig_labels) - 1;
    const next_closer = canonical.stripLeftLabels(base, strip_to_next_closer) orelse return false;

    for (entries) |*entry| {
        if (provesNonExistence(entry, next_closer, zone)) return true;
    }
    return false;
}

/// Evaluates whether parent `zone`'s NSEC records prove an unsigned delegation at (or above) `child_zone`,
/// or prove that `child_zone` is NOT delegated (stays inside `zone`).
pub fn proveDelegationStatus(zone: []const u8, child_zone: []const u8, entries: []const NsecEntry) DelegationOutcome {
    // 1. Check direct match at child_zone or any ancestor strictly below zone for an unsigned delegation cut.
    var cur = child_zone;
    while (!canonical.eqlWireName(cur, zone)) {
        for (entries) |*entry| {
            if (!canonical.eqlWireName(entry.owner.slice(), cur)) continue;
            if (entry.nsec.hasType(43)) return .invalid; // DS exists -> cannot prove unsigned delegation
            if (entry.nsec.hasType(2) and !entry.nsec.hasType(6)) {
                return .unsigned_delegation;
            }
            if (canonical.eqlWireName(cur, child_zone)) {
                // Direct match at child_zone with no NS (or SOA present) and no DS -> NOT a delegation cut!
                return .no_delegation;
            }
        }
        cur = canonical.parentName(cur) orelse break;
        if (!canonical.isSubdomainOf(cur, zone)) break;
    }

    // 2. If child_zone is covered as an ENT or non-existent name (without an ancestor delegation cut),
    // there is no delegation cut at child_zone.
    for (entries) |*entry| {
        if (covers(entry, child_zone, zone)) return .no_delegation;
    }
    return .invalid;
}
