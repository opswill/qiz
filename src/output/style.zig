// Semantic ANSI 16-color terminal styling helpers for human-readable output.
const std = @import("std");
const ColorMode = @import("../options.zig").ColorMode;
const dnssec_types = @import("../dnssec_types.zig");

pub const Role = enum {
    plain,
    heading,
    table_header,
    label,
    primary,
    rr_type,
    ok,
    ok_bold,
    warn,
    err,
    err_bold,
    info,
    accent,
    muted,

    pub fn sgr(self: Role) []const u8 {
        return switch (self) {
            .plain => "",
            .heading => "\x1b[1;36m",
            .table_header => "\x1b[2m",
            .label => "\x1b[2m",
            .primary => "\x1b[1m",
            .rr_type => "\x1b[35m",
            .ok => "\x1b[32m",
            .ok_bold => "\x1b[1;32m",
            .warn => "\x1b[33m",
            .err => "\x1b[31m",
            .err_bold => "\x1b[1;31m",
            .info => "\x1b[36m",
            .accent => "\x1b[35m",
            .muted => "\x1b[2m",
        };
    }
};

pub const reset_seq = "\x1b[0m";

pub const Style = struct {
    enabled: bool = false,

    pub fn init(enabled: bool) Style {
        return .{ .enabled = enabled };
    }

    pub fn begin(self: Style, w: *std.Io.Writer, role: Role) !void {
        if (!self.enabled or role == .plain) return;
        try w.writeAll(role.sgr());
    }

    pub fn end(self: Style, w: *std.Io.Writer, role: Role) !void {
        if (!self.enabled or role == .plain) return;
        try w.writeAll(reset_seq);
    }

    pub fn write(self: Style, w: *std.Io.Writer, role: Role, text: []const u8) !void {
        if (!self.enabled or role == .plain or text.len == 0) {
            try w.writeAll(text);
            return;
        }
        try w.writeAll(role.sgr());
        try w.writeAll(text);
        try w.writeAll(reset_seq);
    }

    pub fn print(self: Style, w: *std.Io.Writer, role: Role, comptime fmt: []const u8, args: anytype) !void {
        if (!self.enabled or role == .plain) {
            try w.print(fmt, args);
            return;
        }
        try w.writeAll(role.sgr());
        try w.print(fmt, args);
        try w.writeAll(reset_seq);
    }

    /// Writes `text` styled with `role` and pads with trailing spaces to `width`
    /// based on the visible byte length of `text` (excluding ANSI escape codes).
    pub fn printPadded(self: Style, w: *std.Io.Writer, role: Role, text: []const u8, width: usize) !void {
        try self.write(w, role, text);
        if (text.len >= width) return;
        for (text.len..width) |_| try w.writeByte(' ');
    }

    /// Writes a heading followed by a newline, closing SGR before `\n`.
    pub fn headingLine(self: Style, w: *std.Io.Writer, text: []const u8) !void {
        try self.write(w, .heading, text);
        try w.writeByte('\n');
    }

    /// Writes a formatted heading followed by a newline, closing SGR before `\n`.
    pub fn headingFmt(self: Style, w: *std.Io.Writer, comptime fmt: []const u8, args: anytype) !void {
        try self.print(w, .heading, fmt, args);
        try w.writeByte('\n');
    }

    /// Writes a section heading with a dimmed item count, e.g. `Answers (2)\n`.
    pub fn sectionHeading(self: Style, w: *std.Io.Writer, title: []const u8, count: usize) !void {
        try self.write(w, .heading, title);
        try self.print(w, .muted, " ({d})", .{count});
        try w.writeByte('\n');
    }

    /// Writes a dimmed label followed by a formatted value.
    pub fn labelFmt(self: Style, w: *std.Io.Writer, label: []const u8, comptime fmt: []const u8, args: anytype) !void {
        try self.write(w, .label, label);
        try w.print(fmt, args);
    }
};

/// Returns true for concise record types whose VALUE should be emphasized in Answers tables.
pub fn isPrimaryAnswerRtype(rtype: u16) bool {
    return switch (rtype) {
        1, 2, 5, 12, 15, 28, 33, 39 => true, // A, NS, CNAME, PTR, MX, AAAA, SRV, DNAME
        else => false,
    };
}

/// Pure color policy resolution used by tests and platform adapters.
pub fn resolvePolicy(
    mode: ColorMode,
    no_color: ?[]const u8,
    term: ?[]const u8,
    is_tty: bool,
    ansi_ok: bool,
) bool {
    return switch (mode) {
        .never => false,
        .always => true,
        .auto => blk: {
            if (no_color) |val| {
                if (val.len != 0) break :blk false;
            }
            if (term) |val| {
                if (std.ascii.eqlIgnoreCase(val, "dumb")) break :blk false;
            }
            break :blk is_tty and ansi_ok;
        },
    };
}

pub fn rcodeRole(full_rcode: u16) Role {
    return switch (full_rcode) {
        0 => .ok,
        3 => .warn,
        else => .err,
    };
}

pub fn verifyStatusRole(status: dnssec_types.Status, bold: bool) Role {
    return switch (status) {
        .secure => if (bold) .ok_bold else .ok,
        .insecure => .warn,
        .indeterminate => .accent,
        .bogus, .@"error" => if (bold) .err_bold else .err,
    };
}

pub fn httpStatusRole(status: u16) Role {
    if (status >= 200 and status < 300) return .ok;
    if (status >= 300 and status < 400) return .info;
    return .err;
}
