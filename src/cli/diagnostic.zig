// Stack-backed diagnostic message buffer for CLI parse and validation errors.
const std = @import("std");

pub const Diagnostic = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var w = std.Io.Writer.fixed(&self.buf);
        w.print(fmt, args) catch {};
        self.len = w.end;
    }

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn hasMessage(self: *const Diagnostic) bool {
        return self.len != 0;
    }
};
