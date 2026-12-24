// Pure health-check evaluation for collected qiz check delegation and NS probe results.
const std = @import("std");
const iterative = @import("iterative.zig");
const check_types = @import("../check_types.zig");

const CheckStatus = check_types.CheckStatus;
const CheckResult = check_types.CheckResult;

/// Evaluates all core delegation and authoritative NS health checks from collected probe data.
pub fn evaluateChecks(allocator: std.mem.Allocator, result: *CheckResult) !void {
    if (result.parent_ns.items.len == 0) {
        try addCheck(allocator, result, "delegation", .fail, "no delegated NS records found for '{s}'", .{result.zone});
        finalizeStatus(result);
        return;
    }
    try addCheck(allocator, result, "delegation", .pass, "found {d} delegated NS record(s) for '{s}'", .{ result.parent_ns.items.len, result.zone });

    var unreachable_count: usize = 0;
    var family_missing_count: usize = 0;
    var reachable_ok_count: usize = 0;
    var lame_count: usize = 0;
    var bad_rcode_count: usize = 0;
    var unique_ips: std.ArrayList([]const u8) = .empty;
    defer unique_ips.deinit(allocator);

    for (result.probes.items) |probe| {
        if (probe.ip.len != 0 and !containsSlice(unique_ips.items, probe.ip)) {
            try unique_ips.append(allocator, probe.ip);
        }
        if (!probe.reachable) {
            if (probe.err_name) |ename| {
                if (std.mem.eql(u8, ename, "NoAddressForFamily")) {
                    family_missing_count += 1;
                    continue;
                }
            }
            unreachable_count += 1;
        } else if (probe.rcode != 0) {
            bad_rcode_count += 1;
        } else {
            reachable_ok_count += 1;
            if (!probe.aa) lame_count += 1;
        }
    }

    if (unreachable_count != 0 or bad_rcode_count != 0 or reachable_ok_count == 0) {
        try addCheck(allocator, result, "ns_reachability", .fail, "{d} unreachable and {d} error-rcode probe(s) out of {d}", .{ unreachable_count + if (reachable_ok_count == 0) family_missing_count else 0, bad_rcode_count, result.probes.items.len });
    } else if (family_missing_count != 0) {
        try addCheck(allocator, result, "ns_reachability", .warn, "all {d} available endpoint(s) responded with NOERROR ({d} NS lack an address in the requested IP family)", .{ reachable_ok_count, family_missing_count });
    } else {
        try addCheck(allocator, result, "ns_reachability", .pass, "all {d} NS endpoint(s) responded with NOERROR", .{result.probes.items.len});
    }

    if (lame_count != 0) {
        try addCheck(allocator, result, "ns_authority", .fail, "{d} NS endpoint(s) returned non-authoritative response (AA=0, lame delegation)", .{lame_count});
    } else if (reachable_ok_count != 0) {
        try addCheck(allocator, result, "ns_authority", .pass, "all responding NS endpoints returned AA=1", .{});
    }

    if (result.parent_ns.items.len < 2 or unique_ips.items.len < 2) {
        try addCheck(allocator, result, "ns_redundancy", .warn, "insufficient redundancy ({d} NS name(s), {d} unique IP(s); recommend >= 2)", .{ result.parent_ns.items.len, unique_ips.items.len });
    } else {
        try addCheck(allocator, result, "ns_redundancy", .pass, "{d} NS names across {d} unique IP addresses", .{ result.parent_ns.items.len, unique_ips.items.len });
    }

    var missing_ns: std.ArrayList([]const u8) = .empty;
    defer missing_ns.deinit(allocator);
    var extra_ns: std.ArrayList([]const u8) = .empty;
    defer extra_ns.deinit(allocator);
    var any_child_ns = false;
    for (result.probes.items) |probe| {
        if (!probe.reachable or !probe.aa or probe.rcode != 0) continue;
        any_child_ns = true;
        for (result.parent_ns.items) |pns| {
            if (!containsCaseInsensitive(probe.child_ns.items, pns) and !containsCaseInsensitiveConst(missing_ns.items, pns)) {
                try missing_ns.append(allocator, pns);
            }
        }
        for (probe.child_ns.items) |cns| {
            if (!containsCaseInsensitive(result.parent_ns.items, cns) and !containsCaseInsensitiveConst(extra_ns.items, cns)) {
                try extra_ns.append(allocator, cns);
            }
        }
    }
    if (!any_child_ns) {
        try addCheck(allocator, result, "ns_consistency", .fail, "could not retrieve authoritative child NS records", .{});
    } else if (missing_ns.items.len != 0) {
        try addCheck(allocator, result, "ns_consistency", .fail, "parent delegated NS missing from child authoritative NS set ({d} missing)", .{missing_ns.items.len});
    } else if (extra_ns.items.len != 0) {
        try addCheck(allocator, result, "ns_consistency", .warn, "child authoritative NS set contains extra NS not delegated by parent ({d} extra)", .{extra_ns.items.len});
    } else {
        try addCheck(allocator, result, "ns_consistency", .pass, "parent and child NS sets match", .{});
    }

    if (!std.mem.eql(u8, result.zone, ".")) {
        var missing_glue: usize = 0;
        var glue_mismatch: usize = 0;
        var glue_missing_in_parent: usize = 0;
        var in_bailiwick_count: usize = 0;
        for (result.parent_ns.items) |pns| {
            if (!iterative.isSubdomainOf(pns, result.zone)) continue;
            in_bailiwick_count += 1;
            var has_glue = false;
            for (result.parent_glue.items) |g| {
                if (std.ascii.eqlIgnoreCase(g.ns_name, pns)) {
                    has_glue = true;
                    break;
                }
            }
            if (!has_glue) missing_glue += 1;

            var auth_ips: std.ArrayList([]const u8) = .empty;
            defer auth_ips.deinit(allocator);
            var any_checked = false;
            for (result.probes.items) |probe| {
                if (!std.ascii.eqlIgnoreCase(probe.ns_name, pns)) continue;
                if (!probe.glue_checked and probe.authoritative_glue_ips.items.len == 0) continue;
                any_checked = true;
                for (probe.authoritative_glue_ips.items) |ip| {
                    if (!containsSlice(auth_ips.items, ip)) {
                        try auth_ips.append(allocator, ip);
                    }
                }
            }
            if (any_checked) {
                for (result.parent_glue.items) |g| {
                    if (!std.ascii.eqlIgnoreCase(g.ns_name, pns)) continue;
                    if (result.address_family == .ipv4 and g.family != 4) continue;
                    if (result.address_family == .ipv6 and g.family != 6) continue;
                    if (!containsSlice(auth_ips.items, g.ip)) glue_mismatch += 1;
                }
                for (auth_ips.items) |ip| {
                    var in_parent = false;
                    for (result.parent_glue.items) |g| {
                        if (!std.ascii.eqlIgnoreCase(g.ns_name, pns)) continue;
                        if (std.mem.eql(u8, g.ip, ip)) {
                            in_parent = true;
                            break;
                        }
                    }
                    if (!in_parent) glue_missing_in_parent += 1;
                }
            }
        }
        if (in_bailiwick_count > 0) {
            if (missing_glue != 0 or glue_mismatch != 0) {
                try addCheck(allocator, result, "glue_consistency", .fail, "in-bailiwick glue error ({d} missing, {d} mismatching authoritative A/AAAA)", .{ missing_glue, glue_mismatch });
            } else if (glue_missing_in_parent != 0) {
                try addCheck(allocator, result, "glue_consistency", .warn, "parent glue omits {d} authoritative A/AAAA address(es) for in-bailiwick NS", .{glue_missing_in_parent});
            } else {
                try addCheck(allocator, result, "glue_consistency", .pass, "parent glue matches child authoritative records for {d} in-bailiwick NS", .{in_bailiwick_count});
            }
        }
    }

    var expected_serial: ?u32 = null;
    var serial_mismatch = false;
    var missing_soa: usize = 0;
    for (result.probes.items) |probe| {
        if (!probe.reachable or !probe.aa or probe.rcode != 0) continue;
        if (probe.soa_serial) |serial| {
            if (expected_serial) |exp| {
                if (serial != exp) serial_mismatch = true;
            } else {
                expected_serial = serial;
            }
        } else {
            missing_soa += 1;
        }
    }
    if (expected_serial == null and missing_soa == 0) {
        try addCheck(allocator, result, "soa_consistency", .fail, "could not retrieve SOA from any authoritative NS endpoint", .{});
    } else if (missing_soa != 0) {
        try addCheck(allocator, result, "soa_consistency", .fail, "missing SOA response on {d} authoritative NS endpoint(s)", .{missing_soa});
    } else if (serial_mismatch) {
        try addCheck(allocator, result, "soa_consistency", .warn, "SOA serial numbers differ across authoritative NS endpoints", .{});
    } else {
        try addCheck(allocator, result, "soa_consistency", .pass, "all authoritative NS agree on SOA serial {d}", .{expected_serial.?});
    }

    if (result.check_tcp) {
        var tcp_fail: usize = 0;
        var tcp_tested: usize = 0;
        for (result.probes.items) |probe| {
            if (probe.tcp_ok) |ok| {
                tcp_tested += 1;
                if (!ok) tcp_fail += 1;
            }
        }
        if (tcp_tested == 0) {
            try addCheck(allocator, result, "tcp_connectivity", .fail, "TCP SOA probe unavailable (no reachable NS endpoints)", .{});
        } else if (tcp_fail != 0) {
            try addCheck(allocator, result, "tcp_connectivity", .fail, "TCP SOA probe failed on {d}/{d} endpoint(s)", .{ tcp_fail, tcp_tested });
        } else {
            try addCheck(allocator, result, "tcp_connectivity", .pass, "TCP SOA succeeded with AA=1 on all {d} endpoint(s)", .{tcp_tested});
        }
    }

    if (result.check_edns) {
        var edns_bad: usize = 0;
        var edns_tested: usize = 0;
        for (result.probes.items) |probe| {
            if (probe.edns_ok) |ok| {
                edns_tested += 1;
                if (!ok) edns_bad += 1;
            }
        }
        if (edns_bad != 0) {
            try addCheck(allocator, result, "edns_support", .warn, "EDNS0 failed or ignored on {d}/{d} endpoint(s)", .{ edns_bad, edns_tested });
        } else if (edns_tested != 0) {
            try addCheck(allocator, result, "edns_support", .pass, "EDNS0 accepted by all {d} responding endpoint(s)", .{edns_tested});
        }
    }

    finalizeStatus(result);
}

pub fn finalizeStatus(result: *CheckResult) void {
    var status: CheckStatus = .pass;
    for (result.checks.items) |item| {
        if (item.status == .fail) {
            status = .fail;
            break;
        }
        if (item.status == .warn) status = .warn;
    }
    result.status = status;
}

pub fn addCheck(
    allocator: std.mem.Allocator,
    result: *CheckResult,
    id: []const u8,
    status: CheckStatus,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    const msg = try std.fmt.allocPrint(allocator, fmt, args);
    errdefer allocator.free(msg);
    try result.checks.append(allocator, .{ .id = id, .status = status, .message = msg });
}

fn containsCaseInsensitive(list: []const []u8, target: []const u8) bool {
    for (list) |item| {
        if (std.ascii.eqlIgnoreCase(item, target)) return true;
    }
    return false;
}

fn containsCaseInsensitiveConst(list: []const []const u8, target: []const u8) bool {
    for (list) |item| {
        if (std.ascii.eqlIgnoreCase(item, target)) return true;
    }
    return false;
}

fn containsSlice(list: []const []const u8, target: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, target)) return true;
    }
    return false;
}
