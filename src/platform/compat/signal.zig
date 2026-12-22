// Cross-platform Ctrl+C / SIGINT graceful interrupt flag and scoped signal guard.
const std = @import("std");
const builtin = @import("builtin");

var interrupted_flag: std.atomic.Value(bool) = .init(false);

pub fn isInterrupted() bool {
    return interrupted_flag.load(.monotonic);
}

pub fn resetInterrupt() void {
    interrupted_flag.store(false, .release);
}

pub fn requestInterrupt() void {
    interrupted_flag.store(true, .release);
}

pub const InterruptGuard = struct {
    installed: bool = false,
    posix_old_int: if (is_posix) std.posix.Sigaction else void = if (is_posix) undefined else {},
    posix_old_term: if (is_posix) std.posix.Sigaction else void = if (is_posix) undefined else {},

    const is_windows = builtin.target.os.tag == .windows;
    const is_posix = !is_windows and builtin.target.os.tag != .wasi;

    pub fn install() InterruptGuard {
        interrupted_flag.store(false, .release);
        var guard: InterruptGuard = .{};
        if (comptime is_windows) {
            if (SetConsoleCtrlHandler(windowsHandler, 1) != 0) {
                guard.installed = true;
            }
        } else if (comptime is_posix) {
            // SA.RESETHAND gives two-stage Ctrl+C: first interrupt requests graceful stop, second terminates immediately.
            const act: std.posix.Sigaction = .{
                .handler = .{ .handler = posixHandler },
                .mask = std.posix.sigemptyset(),
                .flags = std.posix.SA.RESETHAND,
            };
            std.posix.sigaction(std.posix.SIG.INT, &act, &guard.posix_old_int);
            std.posix.sigaction(std.posix.SIG.TERM, &act, &guard.posix_old_term);
            guard.installed = true;
        }
        return guard;
    }

    pub fn deinit(self: *InterruptGuard) void {
        if (!self.installed) return;
        self.installed = false;
        if (comptime is_windows) {
            _ = SetConsoleCtrlHandler(windowsHandler, 0);
        } else if (comptime is_posix) {
            std.posix.sigaction(std.posix.SIG.INT, &self.posix_old_int, null);
            std.posix.sigaction(std.posix.SIG.TERM, &self.posix_old_term, null);
        }
    }
};

fn posixHandler(_: std.posix.SIG) callconv(.c) void {
    interrupted_flag.store(true, .release);
}

const HandlerRoutine = *const fn (ctrl_type: u32) callconv(.winapi) i32;
extern "kernel32" fn SetConsoleCtrlHandler(handler: ?HandlerRoutine, add: i32) callconv(.winapi) i32;

fn windowsHandler(ctrl_type: u32) callconv(.winapi) i32 {
    // CTRL_C_EVENT (0) and CTRL_BREAK_EVENT (1).
    if (ctrl_type != 0 and ctrl_type != 1) return 0;
    const was_interrupted = interrupted_flag.swap(true, .acq_rel);
    return if (was_interrupted) 0 else 1;
}
