// Unified denial-of-existence, wildcard expansion, and delegation proof dispatch (NSEC + NSEC3).
const std = @import("std");
const nsec = @import("nsec.zig");
const nsec3 = @import("nsec3.zig");

pub const ProofResult = enum {
    proven_nsec,
    proven_nsec3,
    opt_out_insecure,
    invalid,
    nsec3_iteration_limit,
    nsec3_hash_limit,
};

pub const DelegationProofResult = enum {
    unsigned_delegation_nsec,
    unsigned_delegation_nsec3,
    opt_out_insecure,
    no_delegation,
    invalid,
    nsec3_iteration_limit,
    nsec3_hash_limit,
};

pub fn proveNxdomain(
    zone: []const u8,
    qname: []const u8,
    nsecs: []const nsec.NsecEntry,
    nsec3s: []const nsec3.Nsec3Entry,
    nsec3_hash_count: *u32,
    nsec3_hash_limit: u32,
) ProofResult {
    if (nsecs.len != 0 and nsec.proveNxdomain(zone, qname, nsecs)) {
        return .proven_nsec;
    }
    if (nsec3s.len != 0) {
        return mapNsec3Outcome(nsec3.proveNxdomain(zone, qname, nsec3s, nsec3_hash_count, nsec3_hash_limit));
    }
    return .invalid;
}

pub fn proveNodata(
    zone: []const u8,
    qname: []const u8,
    qtype: u16,
    nsecs: []const nsec.NsecEntry,
    nsec3s: []const nsec3.Nsec3Entry,
    nsec3_hash_count: *u32,
    nsec3_hash_limit: u32,
) ProofResult {
    if (nsecs.len != 0 and nsec.proveNodata(zone, qname, qtype, nsecs)) {
        return .proven_nsec;
    }
    if (nsec3s.len != 0) {
        return mapNsec3Outcome(nsec3.proveNodata(zone, qname, qtype, nsec3s, nsec3_hash_count, nsec3_hash_limit));
    }
    return .invalid;
}

pub fn proveWildcardExpansion(
    zone: []const u8,
    qname: []const u8,
    rrsig_labels: u8,
    nsecs: []const nsec.NsecEntry,
    nsec3s: []const nsec3.Nsec3Entry,
    nsec3_hash_count: *u32,
    nsec3_hash_limit: u32,
) ProofResult {
    if (nsecs.len != 0 and nsec.proveWildcardExpansion(zone, qname, rrsig_labels, nsecs)) {
        return .proven_nsec;
    }
    if (nsec3s.len != 0) {
        return mapNsec3Outcome(nsec3.proveWildcardExpansion(zone, qname, rrsig_labels, nsec3s, nsec3_hash_count, nsec3_hash_limit));
    }
    return .invalid;
}

pub fn proveDelegation(
    zone: []const u8,
    child_zone: []const u8,
    nsecs: []const nsec.NsecEntry,
    nsec3s: []const nsec3.Nsec3Entry,
    nsec3_hash_count: *u32,
    nsec3_hash_limit: u32,
) DelegationProofResult {
    if (nsecs.len != 0) {
        switch (nsec.proveDelegationStatus(zone, child_zone, nsecs)) {
            .unsigned_delegation => return .unsigned_delegation_nsec,
            .no_delegation => return .no_delegation,
            .invalid => {},
        }
    }
    if (nsec3s.len != 0) {
        return switch (nsec3.proveDelegationStatus(zone, child_zone, nsec3s, nsec3_hash_count, nsec3_hash_limit)) {
            .unsigned_delegation => .unsigned_delegation_nsec3,
            .opt_out_insecure => .opt_out_insecure,
            .no_delegation => .no_delegation,
            .invalid => .invalid,
            .iteration_limit => .nsec3_iteration_limit,
            .hash_limit => .nsec3_hash_limit,
        };
    }
    return .invalid;
}

fn mapNsec3Outcome(outcome: nsec3.ProofOutcome) ProofResult {
    return switch (outcome) {
        .proven => .proven_nsec3,
        .opt_out_insecure => .opt_out_insecure,
        .invalid => .invalid,
        .iteration_limit => .nsec3_iteration_limit,
        .hash_limit => .nsec3_hash_limit,
    };
}
