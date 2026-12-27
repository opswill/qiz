// Shared data structures for DNS delegation and authoritative NS health checks (qiz check).
const std = @import("std");
const options = @import("options.zig");

pub const AddressFamily = options.AddressFamily;
pub const CheckStatus = enum {
    pass,
    warn,
    fail,
};

pub const CheckItem = struct {
    id: []const u8,
    status: CheckStatus,
    message: []u8,

    pub fn deinit(self: *CheckItem, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
    }
};

pub const GlueRecord = struct {
    ns_name: []u8,
    ip: []u8,
    port: u16 = 53,
    family: u8, // 4 or 6

    pub fn deinit(self: *GlueRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.ns_name);
        allocator.free(self.ip);
    }
};

pub const NsProbeResult = struct {
    ns_name: []u8,
    ip: []u8,
    port: u16 = 53,
    family: u8 = 4,
    from_glue: bool = false,
    reachable: bool = false,
    aa: bool = false,
    rcode: u16 = 0,
    elapsed_ms: u64 = 0,
    err_name: ?[]const u8 = null,
    soa_serial: ?u32 = null,
    soa_stopped: bool = false,
    child_ns: std.ArrayList([]u8) = .empty,
    authoritative_glue_ips: std.ArrayList([]u8) = .empty,
    glue_ipv4_checked: bool = false,
    glue_ipv6_checked: bool = false,
    stopped: ?[]const u8 = null,
    tcp_ok: ?bool = null,
    tcp_err: ?[]const u8 = null,
    edns_ok: ?bool = null,
    edns_rcode: ?u16 = null,

    pub fn deinit(self: *NsProbeResult, allocator: std.mem.Allocator) void {
        allocator.free(self.ns_name);
        allocator.free(self.ip);
        for (self.child_ns.items) |name| allocator.free(name);
        self.child_ns.deinit(allocator);
        for (self.authoritative_glue_ips.items) |ip| allocator.free(ip);
        self.authoritative_glue_ips.deinit(allocator);
    }
};

pub const CheckResult = struct {
    zone: []u8,
    parent_zone: ?[]u8 = null,
    parent_server: ?[]u8 = null,
    parent_ns: std.ArrayList([]u8) = .empty,
    parent_glue: std.ArrayList(GlueRecord) = .empty,
    probes: std.ArrayList(NsProbeResult) = .empty,
    checks: std.ArrayList(CheckItem) = .empty,
    status: CheckStatus = .pass,
    queries_sent: u32 = 0,
    address_family: AddressFamily = .any,
    check_tcp: bool = true,
    check_edns: bool = true,

    pub fn deinit(self: *CheckResult, allocator: std.mem.Allocator) void {
        allocator.free(self.zone);
        if (self.parent_zone) |pz| allocator.free(pz);
        if (self.parent_server) |ps| allocator.free(ps);
        for (self.parent_ns.items) |name| allocator.free(name);
        self.parent_ns.deinit(allocator);
        for (self.parent_glue.items) |*g| g.deinit(allocator);
        self.parent_glue.deinit(allocator);
        for (self.probes.items) |*p| p.deinit(allocator);
        self.probes.deinit(allocator);
        for (self.checks.items) |*c| c.deinit(allocator);
        self.checks.deinit(allocator);
    }

    pub fn exitCode(self: *const CheckResult) u8 {
        return if (self.status == .fail) 1 else 0;
    }
};
