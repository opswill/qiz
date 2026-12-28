// Compare open files before truncation, including hard links and redirected stdin.
const std = @import("std");
const builtin = @import("builtin");

// Windows FileAllInformation requires read attributes on the same handle used for writing.
pub const output_options: std.Io.Dir.CreateFileOptions = .{ .read = builtin.os.tag == .windows, .truncate = false };

pub fn sameFile(io: std.Io, input: std.Io.File, output: std.Io.File, output_stat: std.Io.File.Stat) !bool {
    const input_stat = try input.stat(io);
    if (input_stat.kind != .file or input_stat.inode != output_stat.inode) return false;
    return try volume(input) == try volume(output);
}

fn volume(file: std.Io.File) !u64 {
    switch (builtin.os.tag) {
        .linux => {
            const linux = std.os.linux;
            var st: linux.Statx = undefined;
            while (true) switch (linux.errno(linux.statx(file.handle, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st))) {
                .SUCCESS => return (@as(u64, st.dev_major) << 32) | st.dev_minor,
                .INTR => continue,
                else => return error.FileIdentityUnavailable,
            };
        },
        .windows => {
            var info: FileInformation = undefined;
            if (GetFileInformationByHandle(file.handle, &info) == 0) return error.FileIdentityUnavailable;
            return info.volume_serial;
        },
        else => {
            var st: std.c.Stat = undefined;
            while (true) switch (std.c.errno(std.c.fstat(file.handle, &st))) {
                .SUCCESS => return @intCast(st.dev),
                .INTR => continue,
                else => return error.FileIdentityUnavailable,
            };
        },
    }
}

const FileInformation = extern struct {
    attributes: u32,
    times: [6]u32,
    volume_serial: u32,
    size: [2]u32,
    links: u32,
    index: [2]u32,
};
extern "kernel32" fn GetFileInformationByHandle(handle: std.os.windows.HANDLE, info: *FileInformation) callconv(.winapi) i32;
