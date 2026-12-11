// Optional transport diagnostics (TLS, HTTP, and stage timing) for verbose query output.
const std = @import("std");

pub const StageTiming = struct {
    connect_ms: ?u64 = null,
    tls_ms: ?u64 = null,
    query_ms: ?u64 = null,
};

pub const TlsInfo = struct {
    version: ?[]u8 = null,
    cipher: ?[]u8 = null,
    alpn: ?[]u8 = null,
    cert_subject: ?[]u8 = null,
    cert_issuer: ?[]u8 = null,
    cert_not_after: ?[]u8 = null,
    cert_san: ?[]u8 = null,

    pub fn deinit(self: *TlsInfo, allocator: std.mem.Allocator) void {
        if (self.version) |v| allocator.free(v);
        if (self.cipher) |v| allocator.free(v);
        if (self.alpn) |v| allocator.free(v);
        if (self.cert_subject) |v| allocator.free(v);
        if (self.cert_issuer) |v| allocator.free(v);
        if (self.cert_not_after) |v| allocator.free(v);
        if (self.cert_san) |v| allocator.free(v);
        self.* = .{};
    }

    pub fn clone(self: *const TlsInfo, allocator: std.mem.Allocator) !TlsInfo {
        var out: TlsInfo = .{};
        errdefer out.deinit(allocator);
        if (self.version) |v| out.version = try allocator.dupe(u8, v);
        if (self.cipher) |v| out.cipher = try allocator.dupe(u8, v);
        if (self.alpn) |v| out.alpn = try allocator.dupe(u8, v);
        if (self.cert_subject) |v| out.cert_subject = try allocator.dupe(u8, v);
        if (self.cert_issuer) |v| out.cert_issuer = try allocator.dupe(u8, v);
        if (self.cert_not_after) |v| out.cert_not_after = try allocator.dupe(u8, v);
        if (self.cert_san) |v| out.cert_san = try allocator.dupe(u8, v);
        return out;
    }
};

pub const HttpHeader = struct {
    name: []u8,
    value: []u8,

    pub fn deinit(self: *HttpHeader, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.value);
    }
};

pub const HttpInfo = struct {
    status: u16 = 0,
    headers: std.ArrayListUnmanaged(HttpHeader) = .empty,

    pub const max_captured_headers: usize = 8;
    pub const max_header_value_len: usize = 512;

    pub fn deinit(self: *HttpInfo, allocator: std.mem.Allocator) void {
        for (self.headers.items) |*h| h.deinit(allocator);
        self.headers.deinit(allocator);
        self.* = .{};
    }

    pub fn clone(self: *const HttpInfo, allocator: std.mem.Allocator) !HttpInfo {
        var out: HttpInfo = .{ .status = self.status };
        errdefer out.deinit(allocator);
        try out.headers.ensureTotalCapacity(allocator, self.headers.items.len);
        for (self.headers.items) |h| {
            const name_copy = try allocator.dupe(u8, h.name);
            errdefer allocator.free(name_copy);
            const value_copy = try allocator.dupe(u8, h.value);
            errdefer allocator.free(value_copy);
            out.headers.appendAssumeCapacity(.{ .name = name_copy, .value = value_copy });
        }
        return out;
    }

    pub fn isDiagnosticHeader(name: []const u8) bool {
        return std.ascii.eqlIgnoreCase(name, "content-type") or
            std.ascii.eqlIgnoreCase(name, "cache-control") or
            std.ascii.eqlIgnoreCase(name, "age") or
            std.ascii.eqlIgnoreCase(name, "alt-svc") or
            std.ascii.eqlIgnoreCase(name, "server");
    }

    pub fn recordHeader(self: *HttpInfo, allocator: std.mem.Allocator, name: []const u8, value: []const u8) !void {
        if (!isDiagnosticHeader(name)) return;
        if (self.headers.items.len >= max_captured_headers) return;
        const clamped = value[0..@min(value.len, max_header_value_len)];
        const name_copy = try allocator.dupe(u8, name);
        errdefer allocator.free(name_copy);
        const value_copy = try allocator.dupe(u8, clamped);
        errdefer allocator.free(value_copy);
        try self.headers.append(allocator, .{ .name = name_copy, .value = value_copy });
    }
};

pub const QueryDiagnostics = struct {
    timing: StageTiming = .{},
    tls: ?TlsInfo = null,
    http: ?HttpInfo = null,

    pub fn deinit(self: *QueryDiagnostics, allocator: std.mem.Allocator) void {
        if (self.tls) |*t| t.deinit(allocator);
        if (self.http) |*h| h.deinit(allocator);
        self.* = .{};
    }

    pub fn clone(self: *const QueryDiagnostics, allocator: std.mem.Allocator) !QueryDiagnostics {
        var out: QueryDiagnostics = .{ .timing = self.timing };
        errdefer out.deinit(allocator);
        if (self.tls) |*t| out.tls = try t.clone(allocator);
        if (self.http) |*h| out.http = try h.clone(allocator);
        return out;
    }
};
