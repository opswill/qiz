// Bounded single-session DNSSEC validation cache for fetched packets and authenticated zones.
const std = @import("std");
const canonical = @import("canonical.zig");
const records = @import("records.zig");
const types = @import("../dnssec_types.zig");

pub const max_entries: usize = 256;
pub const max_bytes: usize = 2 * 1024 * 1024;
pub const max_records: usize = 2048;

pub const CachedPacket = struct {
    qname: canonical.WireName,
    qtype: u16,
    packet: []u8,
    record_count: usize,

    fn deinit(self: *CachedPacket, allocator: std.mem.Allocator) void {
        allocator.free(self.packet);
    }
};

pub const CachedZoneKey = struct {
    raw_rdata: []u8,
    key: records.Dnskey,
    authenticated_by_anchor_or_ds: bool,

    fn deinit(self: *CachedZoneKey, allocator: std.mem.Allocator) void {
        allocator.free(self.raw_rdata);
    }
};

pub const ZoneState = struct {
    zone: canonical.WireName,
    status: types.Status,
    reason: ?types.Reason = null,
    keys: std.ArrayList(CachedZoneKey) = .empty,

    pub fn deinit(self: *ZoneState, allocator: std.mem.Allocator) void {
        for (self.keys.items) |*k| k.deinit(allocator);
        self.keys.deinit(allocator);
    }
};

pub const SessionCache = struct {
    packets: std.ArrayList(CachedPacket) = .empty,
    /// Heap-allocated zone entries so pointers returned by `putZone`/`findZone`
    /// remain stable across subsequent insertions and list growth.
    zones: std.ArrayList(*ZoneState) = .empty,
    total_bytes: usize = 0,
    total_records: usize = 0,

    pub fn deinit(self: *SessionCache, allocator: std.mem.Allocator) void {
        for (self.packets.items) |*p| p.deinit(allocator);
        self.packets.deinit(allocator);
        for (self.zones.items) |z| {
            z.deinit(allocator);
            allocator.destroy(z);
        }
        self.zones.deinit(allocator);
        self.* = .{};
    }

    pub fn findPacket(self: *const SessionCache, qname_wire: []const u8, qtype: u16) ?[]const u8 {
        for (self.packets.items) |*entry| {
            if (entry.qtype == qtype and canonical.eqlWireName(entry.qname.slice(), qname_wire)) {
                return entry.packet;
            }
        }
        return null;
    }

    /// Inserts a copy of `packet` into the bounded cache, evicting oldest entries
    /// as needed to stay within `(max_entries, max_bytes, max_records)`.
    pub fn putPacket(
        self: *SessionCache,
        allocator: std.mem.Allocator,
        qname: canonical.WireName,
        qtype: u16,
        packet: []const u8,
        record_count: usize,
    ) !void {
        if (packet.len > max_bytes or record_count > max_records) return;
        if (self.findPacket(qname.slice(), qtype) != null) return;

        while (self.packets.items.len != 0 and
            (self.packets.items.len >= max_entries or
                self.total_bytes + packet.len > max_bytes or
                self.total_records + record_count > max_records))
        {
            var oldest = self.packets.orderedRemove(0);
            self.total_bytes -= oldest.packet.len;
            self.total_records -= oldest.record_count;
            oldest.deinit(allocator);
        }

        const copy = try allocator.dupe(u8, packet);
        errdefer allocator.free(copy);
        try self.packets.append(allocator, .{
            .qname = qname,
            .qtype = qtype,
            .packet = copy,
            .record_count = record_count,
        });
        self.total_bytes += copy.len;
        self.total_records += record_count;
    }

    pub fn findZone(self: *const SessionCache, zone_wire: []const u8) ?*const ZoneState {
        for (self.zones.items) |z| {
            if (canonical.eqlWireName(z.zone.slice(), zone_wire)) return z;
        }
        return null;
    }

    pub fn putZone(self: *SessionCache, allocator: std.mem.Allocator, state: ZoneState) !*const ZoneState {
        if (self.findZone(state.zone.slice())) |existing| {
            var owned = state;
            owned.deinit(allocator);
            return existing;
        }
        var owned = state;
        errdefer owned.deinit(allocator);
        const node = try allocator.create(ZoneState);
        errdefer allocator.destroy(node);
        node.* = owned;
        // Ownership transferred into `node`; prevent double-free if `append` fails.
        owned = .{ .zone = canonical.WireName.root, .status = .@"error" };
        errdefer node.deinit(allocator);
        try self.zones.append(allocator, node);
        return node;
    }
};
