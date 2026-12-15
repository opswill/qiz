// Cross-platform terminal capability helpers.
const std = @import("std");
const builtin = @import("builtin");
const ColorMode = @import("../../options.zig").ColorMode;
const posix = std.posix;
const windows = std.os.windows;

pub const Stream = enum { stdout, stderr };

fn streamFile(stream: Stream) std.Io.File {
    return switch (stream) {
        .stdout => std.Io.File.stdout(),
        .stderr => std.Io.File.stderr(),
    };
}

pub fn isTty(io: std.Io, stream: Stream) bool {
    return streamFile(stream).isTty(io) catch false;
}

pub fn enableAnsi(io: std.Io, stream: Stream) bool {
    streamFile(stream).enableAnsiEscapeCodes(io) catch return false;
    return true;
}

pub fn enableStderrAnsi(io: std.Io) void {
    _ = enableAnsi(io, .stderr);
}

pub fn resolveColor(
    io: std.Io,
    env: ?*const std.process.Environ.Map,
    mode: ColorMode,
    stream: Stream,
) bool {
    switch (mode) {
        .never => return false,
        .always => {
            if (isTty(io, stream)) _ = enableAnsi(io, stream);
            return true;
        },
        .auto => {
            if (env) |map| {
                if (map.get("NO_COLOR")) |val| {
                    if (val.len != 0) return false;
                }
                if (map.get("TERM")) |term| {
                    if (std.ascii.eqlIgnoreCase(term, "dumb")) return false;
                }
            }
            if (!isTty(io, stream)) return false;
            return enableAnsi(io, stream);
        },
    }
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
