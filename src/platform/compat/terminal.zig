// Cross-platform terminal capability helpers.
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const windows = std.os.windows;

pub fn enableStderrAnsi(io: std.Io) void {
    std.Io.File.stderr().enableAnsiEscapeCodes(io) catch {};
}

pub fn stderrWidth(io: std.Io) ?u16 {
    const file = std.Io.File.stderr();
    if (builtin.target.os.tag == .windows) return stderrWidthWindows(io, file);
    if (builtin.target.os.tag == .wasi) return null;
    return stderrWidthPosix(io, file);
}

fn stderrWidthPosix(io: std.Io, file: std.Io.File) ?u16 {
    var winsize: posix.winsize = .{
        .row = 0,
        .col = 0,
        .xpixel = 0,
        .ypixel = 0,
    };
    const result = io.operate(.{ .device_io_control = .{
        .file = file,
        .code = posix.T.IOCGWINSZ,
        .arg = &winsize,
    } }) catch return null;
    if (result.device_io_control < 0 or winsize.col == 0) return null;
    return winsize.col;
}

fn stderrWidthWindows(io: std.Io, file: std.Io.File) ?u16 {
    var get_console_info = windows.CONSOLE.USER_IO.GET_SCREEN_BUFFER_INFO;
    switch (get_console_info.operate(io, file) catch return null) {
        .SUCCESS => {
            const width = get_console_info.Data.dwWindowSize.X;
            if (width <= 0) return null;
            return @intCast(width);
        },
        else => return null,
    }
}
