// Search-list candidate domain expansion and NXDOMAIN continuation helpers.
const std = @import("std");
const dns = @import("../dns/wire.zig");

pub const max_domain_len: usize = 253;

pub const CandidateList = struct {
    items: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *CandidateList, allocator: std.mem.Allocator) void {
        for (self.items.items) |name| allocator.free(name);
        self.items.deinit(allocator);
    }
};

/// Expands `name` into ordered lookup candidates according to `search_domains`
/// and `ndots` (resolv.conf(5) semantics).
/// - Names ending with `.` (FQDNs) or when `search_domains` is empty yield `[name]`.
/// - When dot count >= `ndots`: try `name` first, then `name.<suffix>` for each suffix.
/// - When dot count < `ndots`: try `name.<suffix>` for each suffix first, then `name`.
pub fn buildCandidates(
    allocator: std.mem.Allocator,
    name: []const u8,
    search_domains: []const []const u8,
    ndots: u8,
) !CandidateList {
    var out: CandidateList = .{};
    errdefer out.deinit(allocator);

    if (name.len == 0 or name[name.len - 1] == '.' or search_domains.len == 0) {
        try appendUnique(allocator, &out, name);
        return out;
    }

    const dots = countDots(name);
    if (dots >= ndots) {
        try appendUnique(allocator, &out, name);
        try appendSuffixed(allocator, &out, name, search_domains);
    } else {
        try appendSuffixed(allocator, &out, name, search_domains);
        try appendUnique(allocator, &out, name);
    }
    return out;
}

/// Returns true when the DNS response has RCODE NXDOMAIN (3) with no extended
/// RCODE upper bits, indicating search-list expansion should try the next candidate.
pub fn isNxdomainResponse(packet: []const u8) bool {
    const header = dns.parseHeader(packet) catch return false;
    if (header.rcode != 3) return false;
    const ext = (dns.edns.extendedRcodeFromPacket(packet) catch null) orelse 0;
    return ext == 0;
}

fn countDots(name: []const u8) usize {
    var dots: usize = 0;
    for (name) |ch| {
        if (ch == '.') dots += 1;
    }
    return dots;
}

fn appendSuffixed(
    allocator: std.mem.Allocator,
    out: *CandidateList,
    name: []const u8,
    search_domains: []const []const u8,
) !void {
    for (search_domains) |raw_suffix| {
        const suffix = std.mem.trim(u8, raw_suffix, ".");
        if (suffix.len == 0) continue;
        if (name.len + 1 + suffix.len > max_domain_len) continue;
        const candidate = try allocator.print("{s}.{s}", .{ name, suffix });
        if (containsIgnoreCase(out.items.items, candidate)) {
            allocator.free(candidate);
            continue;
        }
        out.items.append(allocator, candidate) catch |err| {
            allocator.free(candidate);
            return err;
        };
    }
}

fn appendUnique(allocator: std.mem.Allocator, out: *CandidateList, name: []const u8) !void {
    if (containsIgnoreCase(out.items.items, name)) return;
    const duped = try allocator.dupe(u8, name);
    errdefer allocator.free(duped);
    try out.items.append(allocator, duped);
}

fn containsIgnoreCase(items: []const []const u8, needle: []const u8) bool {
    for (items) |item| {
        if (std.ascii.eqlIgnoreCase(item, needle)) return true;
    }
    return false;
}
