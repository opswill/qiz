// Shared data structures for multi-server DNS response comparison (qiz diff).
const std = @import("std");
const options = @import("options.zig");
const diag_types = @import("query_diagnostics.zig");

pub const Protocol = options.Protocol;
pub const HttpVersion = options.HttpVersion;

pub const Flags = struct {
    aa: bool = false,
    tc: bool = false,
    rd: bool = false,
    ra: bool = false,
    ad: bool = false,
    cd: bool = false,

    pub fn eql(self: Flags, other: Flags) bool {
        return self.aa == other.aa and
            self.tc == other.tc and
            self.rd == other.rd and
            self.ra == other.ra and
            self.ad == other.ad and
            self.cd == other.cd;
    }
};

pub const Record = struct {
    /// Lowercased canonical owner name (e.g. "example.com" or ".").
    owner: []u8,
    rtype: u16,
    class: u16,
    ttl: u32,
    /// Offset of RDATA inside `ServerResult.response` for rendering with `rr_text`.
    rdata_offset: usize,
    rdata_len: usize,
    /// Decompressed, case-normalized canonical RDATA bytes used for equality and sorting.
    canonical_rdata: []u8,

    pub fn deinit(self: *Record, allocator: std.mem.Allocator) void {
        allocator.free(self.owner);
        allocator.free(self.canonical_rdata);
    }

    pub fn keyEql(self: *const Record, other: *const Record) bool {
        return self.rtype == other.rtype and
            self.class == other.class and
            std.mem.eql(u8, self.owner, other.owner) and
            std.mem.eql(u8, self.canonical_rdata, other.canonical_rdata);
    }

    pub fn keyOrder(self: *const Record, other: *const Record) std.math.Order {
        const owner_ord = std.mem.order(u8, self.owner, other.owner);
        if (owner_ord != .eq) return owner_ord;
        const type_ord = std.math.order(self.rtype, other.rtype);
        if (type_ord != .eq) return type_ord;
        const class_ord = std.math.order(self.class, other.class);
        if (class_ord != .eq) return class_ord;
        return std.mem.order(u8, self.canonical_rdata, other.canonical_rdata);
    }
};

pub const ServerResult = struct {
    server_index: usize,
    host: []u8,
    port: u16,
    protocol: Protocol,
    http_version: HttpVersion = .http1,
    elapsed_ms: u64 = 0,
    retries: u16 = 0,
    resolved_ip: ?[]u8 = null,
    err_name: ?[]const u8 = null,
    rcode: u16 = 0,
    flags: Flags = .{},
    response: ?[]u8 = null,
    answers: std.ArrayList(Record) = .empty,
    authority: std.ArrayList(Record) = .empty,
    additional: std.ArrayList(Record) = .empty,
    diagnostics: diag_types.QueryDiagnostics = .{},

    pub fn deinit(self: *ServerResult, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        if (self.resolved_ip) |ip| allocator.free(ip);
        if (self.response) |resp| allocator.free(resp);
        for (self.answers.items) |*rec| rec.deinit(allocator);
        self.answers.deinit(allocator);
        for (self.authority.items) |*rec| rec.deinit(allocator);
        self.authority.deinit(allocator);
        for (self.additional.items) |*rec| rec.deinit(allocator);
        self.additional.deinit(allocator);
        self.diagnostics.deinit(allocator);
    }
};

pub const DiffResult = struct {
    query_name: []u8,
    qtype: u16,
    qclass: u16,
    compare: options.DiffCompare,
    ttl_tolerance: ?u32 = null,
    servers: []ServerResult,
    equal: bool = true,
    all_succeeded: bool = true,
    rcode_equal: bool = true,
    flags_equal: bool = true,
    answer_equal: bool = true,
    authority_equal: bool = true,
    additional_equal: bool = true,
    ttl_equal: bool = true,

    pub fn deinit(self: *DiffResult, allocator: std.mem.Allocator) void {
        allocator.free(self.query_name);
        for (self.servers) |*srv| srv.deinit(allocator);
        allocator.free(self.servers);
    }

    pub fn exitCode(self: *const DiffResult) u8 {
        return if (self.equal) 0 else 1;
    }
};
