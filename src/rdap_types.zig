// Pure RDAP data types shared between query execution and output formatting.
const std = @import("std");

pub const Kind = enum {
    ip,
    autnum,
    domain,

    pub fn text(self: Kind) []const u8 {
        return switch (self) {
            .ip => "ip",
            .autnum => "autnum",
            .domain => "domain",
        };
    }
};

pub const Target = struct {
    kind: Kind,
    value: []u8,

    pub fn deinit(self: Target, allocator: std.mem.Allocator) void {
        allocator.free(self.value);
    }
};

pub const Attempt = struct {
    service: []const u8,
    url: []u8,
    status: u16,
    location: ?[]u8 = null,
    error_name: ?[]const u8 = null,

    pub fn deinit(self: Attempt, allocator: std.mem.Allocator) void {
        allocator.free(self.url);
        if (self.location) |location| allocator.free(location);
    }
};

pub const Result = struct {
    target: Target,
    service: []const u8,
    final_url: []u8,
    status: u16,
    body: []u8,
    elapsed_ms: u64,
    attempts: std.ArrayList(Attempt),

    pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
        self.target.deinit(allocator);
        allocator.free(self.final_url);
        allocator.free(self.body);
        for (self.attempts.items) |attempt| attempt.deinit(allocator);
        self.attempts.deinit(allocator);
    }
};
