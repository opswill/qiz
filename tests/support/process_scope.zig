// Owns a POSIX process group or Windows job and isolates per-test stderr capture.
const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;

pub const OwnerPipe = struct {
    reader: std.Io.File,
    writer: std.Io.File,

    pub fn init(io: std.Io) !OwnerPipe {
        if (builtin.os.tag == .windows) return error.OperationUnsupported;
        var handles: [2]c_int = undefined;
        const result = if (builtin.os.tag == .linux)
            std.c.pipe2(&handles, .{ .CLOEXEC = true })
        else
            std.c.pipe(&handles);
        if (result != 0) return error.ProcessScopePipeFailed;
        errdefer for (handles) |fd| (std.Io.File{ .handle = fd, .flags = .{ .nonblocking = false } }).close(io);
        if (builtin.os.tag != .linux) {
            for (handles) |fd| try closeOnExec(fd);
        }
        return .{
            .reader = .{ .handle = handles[0], .flags = .{ .nonblocking = false } },
            .writer = .{ .handle = handles[1], .flags = .{ .nonblocking = false } },
        };
    }

    pub fn deinit(self: OwnerPipe, io: std.Io) void {
        self.reader.close(io);
        self.writer.close(io);
    }
};

fn closeOnExec(fd: c_int) !void {
    while (true) {
        switch (std.posix.errno(std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(u32, std.posix.FD_CLOEXEC)))) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.ProcessScopePipeConfigurationFailed,
        }
    }
}

pub fn adoptOwnerReader(value: []const u8) !std.Io.File {
    if (builtin.os.tag == .windows) return error.OperationUnsupported;
    const fd = std.fmt.parseInt(c_int, value, 10) catch return error.InvalidProcessScopeReader;
    if (fd < 3) return error.InvalidProcessScopeReader;
    try closeOnExec(fd);
    return .{ .handle = fd, .flags = .{ .nonblocking = false } };
}

pub fn terminateCurrentGroup() !void {
    if (builtin.os.tag == .windows) return error.OperationUnsupported;
    try std.posix.kill(0, .KILL);
}

const kernel = struct {
    pub const STD_ERROR_HANDLE: i32 = -12;
    pub const HANDLE_FLAG_INHERIT: u32 = 0x00000001;
    pub const FILE_BEGIN: u32 = 0;

    extern "kernel32" fn SetEnvironmentVariableW([*:0]const u16, ?[*:0]const u16) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn CreateJobObjectW(?*const windows.SECURITY_ATTRIBUTES, ?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
    extern "kernel32" fn SetInformationJobObject(windows.HANDLE, c_int, *const anyopaque, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn AssignProcessToJobObject(windows.HANDLE, windows.HANDLE) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn TerminateJobObject(windows.HANDLE, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn ResumeThread(windows.HANDLE) callconv(.winapi) u32;
    extern "kernel32" fn GetStdHandle(i32) callconv(.winapi) ?windows.HANDLE;
    extern "kernel32" fn SetStdHandle(i32, windows.HANDLE) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn SetHandleInformation(windows.HANDLE, u32, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn SetFilePointerEx(windows.HANDLE, i64, ?*i64, u32) callconv(.winapi) windows.BOOL;
};

pub const CaptureFile = struct {
    file: std.Io.File,
    path: ?[]u8,

    pub fn create(io: std.Io, allocator: std.mem.Allocator, dir_path: []const u8) !CaptureFile {
        var nonce: [12]u8 = undefined;
        io.random(&nonce);
        const name = try allocator.print("qiz-runner-stderr-{s}.tmp", .{std.fmt.bytesToHex(nonce, .lower)});
        defer allocator.free(name);
        const path = try std.Io.Dir.path.join(allocator, &.{ dir_path, name });
        errdefer allocator.free(path);
        const file = try std.Io.Dir.cwd().createFile(io, path, .{ .read = true, .truncate = true, .exclusive = true });
        errdefer file.close(io);
        if (builtin.os.tag == .windows) return .{ .file = file, .path = path };
        try std.Io.Dir.cwd().deleteFile(io, path);
        allocator.free(path);
        return .{ .file = file, .path = null };
    }

    pub fn deinit(self: *CaptureFile, io: std.Io, allocator: std.mem.Allocator) void {
        self.file.close(io);
        if (self.path) |path| {
            std.Io.Dir.cwd().deleteFile(io, path) catch {};
            allocator.free(path);
        }
    }

    pub fn handleText(self: CaptureFile, allocator: std.mem.Allocator) ![]u8 {
        return if (builtin.os.tag == .windows)
            allocator.print("{d}", .{@intFromPtr(self.file.handle)})
        else
            allocator.print("{d}", .{self.file.handle});
    }
};

pub const StderrCapture = struct {
    saved: if (builtin.os.tag == .windows) windows.HANDLE else c_int,
    capture: std.Io.File,
    active: bool = false,

    pub fn adopt(io: std.Io, value: []const u8) !StderrCapture {
        if (builtin.os.tag == .windows) {
            const raw = std.fmt.parseInt(usize, value, 10) catch return error.InvalidStderrCapture;
            if (raw == 0) return error.InvalidStderrCapture;
            const handle: windows.HANDLE = @ptrFromInt(raw);
            if (handle == windows.INVALID_HANDLE_VALUE) return error.InvalidStderrCapture;
            const capture: std.Io.File = .{ .handle = handle, .flags = .{ .nonblocking = false } };
            errdefer capture.close(io);
            if (kernel.SetHandleInformation(handle, kernel.HANDLE_FLAG_INHERIT, 0) == .FALSE) return error.StderrCaptureInitFailed;
            const saved = kernel.GetStdHandle(kernel.STD_ERROR_HANDLE) orelse return error.StderrCaptureInitFailed;
            if (saved == windows.INVALID_HANDLE_VALUE) return error.StderrCaptureInitFailed;
            return .{ .saved = saved, .capture = capture };
        }

        const fd = std.fmt.parseInt(c_int, value, 10) catch return error.InvalidStderrCapture;
        if (fd < 3) return error.InvalidStderrCapture;
        const capture: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
        errdefer capture.close(io);
        try closeOnExec(fd);
        const saved = std.c.dup(2);
        if (saved < 0) return error.StderrCaptureInitFailed;
        errdefer (std.Io.File{ .handle = saved, .flags = .{ .nonblocking = false } }).close(io);
        try closeOnExec(saved);
        return .{ .saved = saved, .capture = capture };
    }

    pub fn deinit(self: *StderrCapture, io: std.Io) void {
        self.end();
        self.capture.close(io);
        if (builtin.os.tag != .windows) {
            (std.Io.File{ .handle = self.saved, .flags = .{ .nonblocking = false } }).close(io);
        }
    }

    pub fn begin(self: *StderrCapture, io: std.Io) void {
        self.reset(io);
        if (builtin.os.tag == .windows) {
            if (kernel.SetHandleInformation(self.capture.handle, kernel.HANDLE_FLAG_INHERIT, kernel.HANDLE_FLAG_INHERIT) == .FALSE) {
                @panic("stderr capture inherit enable failed");
            }
            setWindowsStderr(self.capture.handle);
        } else {
            dup2Retry(self.capture.handle, 2);
        }
        self.active = true;
    }

    pub fn end(self: *StderrCapture) void {
        if (!self.active) return;
        if (builtin.os.tag == .windows) {
            setWindowsStderr(self.saved);
            _ = kernel.SetHandleInformation(self.capture.handle, kernel.HANDLE_FLAG_INHERIT, 0);
        } else {
            dup2Retry(self.saved, 2);
        }
        self.active = false;
    }

    pub fn reset(self: *StderrCapture, io: std.Io) void {
        self.capture.setLength(io, 0) catch |err| std.debug.panic("stderr capture reset failed: {t}", .{err});
        if (builtin.os.tag == .windows) {
            if (kernel.SetFilePointerEx(self.capture.handle, 0, null, kernel.FILE_BEGIN) == .FALSE) @panic("stderr capture seek failed");
        } else {
            if (std.c.lseek(self.capture.handle, 0, std.c.SEEK.SET) < 0) @panic("stderr capture seek failed");
        }
    }

    pub fn dumpCaptured(self: *StderrCapture, io: std.Io) void {
        dumpFileTail(io, self.capture, "captured stderr");
    }
};

fn setWindowsStderr(handle: windows.HANDLE) void {
    if (kernel.SetStdHandle(kernel.STD_ERROR_HANDLE, handle) == .FALSE) @panic("stderr redirection failed");
    const stderr = std.debug.lockStderr(&.{});
    defer std.debug.unlockStderr();
    stderr.file_writer.file.handle = handle;
}

pub fn dumpFileTail(io: std.Io, file: std.Io.File, label: []const u8) void {
    const stat = file.stat(io) catch return;
    if (stat.size == 0) return;
    const max_tail: usize = 16 * 1024;
    var buf: [max_tail]u8 = undefined;
    const offset: u64 = if (stat.size > max_tail) stat.size - max_tail else 0;
    const n = file.readPositionalAll(io, &buf, offset) catch return;
    if (n == 0) return;
    const content = buf[0..n];
    const trailing = if (content[content.len - 1] == '\n') "" else "\n";
    if (offset > 0) {
        std.debug.print("  --- {s} (last {d} of {d} bytes) ---\n{s}{s}", .{ label, n, stat.size, content, trailing });
    } else {
        std.debug.print("  --- {s} ({d} bytes) ---\n{s}{s}", .{ label, n, content, trailing });
    }
}

fn dup2Retry(src: c_int, dst: c_int) void {
    while (true) {
        const rc = std.c.dup2(src, dst);
        if (rc >= 0) return;
        if (std.posix.errno(rc) != .INTR) std.debug.panic("stderr redirection failed: {t}", .{std.posix.errno(rc)});
    }
}

pub fn withoutInheritedEnvironmentVariables(
    allocator: std.mem.Allocator,
    environment: std.process.Environ,
    names: []const []const u8,
) !std.process.Environ {
    var values = try environment.createMap(allocator);
    defer values.deinit();
    for (names) |name| {
        if (values.swapRemove(name) and builtin.os.tag == .windows) {
            const wide = try std.unicode.utf8ToUtf16LeAllocZ(allocator, name);
            defer allocator.free(wide);
            if (kernel.SetEnvironmentVariableW(wide.ptr, null) == .FALSE) return error.EnvironmentUpdateFailed;
        }
    }
    return if (builtin.os.tag == .windows) environment else .{ .block = try values.createPosixBlock(allocator, .{}) };
}

const BasicLimits = extern struct {
    process_time: i64 = 0,
    job_time: i64 = 0,
    flags: u32 = 0,
    minimum_working_set: usize = 0,
    maximum_working_set: usize = 0,
    active_processes: u32 = 0,
    affinity: usize = 0,
    priority: u32 = 0,
    scheduling: u32 = 0,
};

const ExtendedLimits = extern struct {
    basic: BasicLimits = .{},
    io_counters: [6]u64 = @splat(0),
    process_memory: usize = 0,
    job_memory: usize = 0,
    peak_process_memory: usize = 0,
    peak_job_memory: usize = 0,
};

pub const ProcessScope = struct {
    child: std.process.Child,
    group: if (builtin.os.tag == .windows) void else std.posix.pid_t,
    job: if (builtin.os.tag == .windows) windows.HANDLE else void,

    pub fn spawn(io: std.Io, options: std.process.SpawnOptions) !ProcessScope {
        var spawn_options = options;
        if (builtin.os.tag == .windows) {
            const job = kernel.CreateJobObjectW(null, null) orelse return error.ProcessScopeCreationFailed;
            errdefer windows.CloseHandle(job);
            const limits: ExtendedLimits = .{ .basic = .{ .flags = 0x2000 } }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if (kernel.SetInformationJobObject(job, 9, &limits, @sizeOf(ExtendedLimits)) == .FALSE) return error.ProcessScopeConfigurationFailed;
            spawn_options.start_suspended = true;
            var child = try std.process.spawn(io, spawn_options);
            errdefer child.kill(io);
            if (kernel.AssignProcessToJobObject(job, child.id.?) == .FALSE) return error.ProcessScopeAssignmentFailed;
            if (kernel.ResumeThread(child.thread_handle) == std.math.maxInt(u32)) return error.ProcessResumeFailed;
            return .{ .child = child, .group = {}, .job = job };
        }
        spawn_options.pgid = 0;
        const child = try std.process.spawn(io, spawn_options);
        return .{ .child = child, .group = child.id.?, .job = {} };
    }

    pub fn terminate(self: *const ProcessScope) !void {
        if (builtin.os.tag == .windows) {
            if (kernel.TerminateJobObject(self.job, 1) == .FALSE) return error.ProcessScopeTerminationFailed;
        } else {
            std.posix.kill(-self.group, .KILL) catch |err| switch (err) {
                error.ProcessNotFound, error.PermissionDenied => {},
                else => return err,
            };
        }
    }

    pub fn deinit(self: *ProcessScope, io: std.Io) !void {
        defer if (builtin.os.tag == .windows) windows.CloseHandle(self.job);
        defer if (self.child.id != null) self.child.kill(io);
        try self.terminate();
    }
};
