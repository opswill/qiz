// Windows IOCP batched completion primitives for UDP benchmark I/O.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");
const windows = std.os.windows;

const Handle = if (builtin.target.os.tag == .windows) windows.HANDLE else usize;
const MAX_WAIT_BATCH: usize = 64;

pub const Overlapped = extern struct {
    internal: usize = 0,
    internal_high: usize = 0,
    offset: u32 = 0,
    offset_high: u32 = 0,
    h_event: ?Handle = null,
};

pub const Completion = struct {
    bytes: u32,
    key: usize,
    overlapped: *Overlapped,
    ok: bool,
};

pub const Port = struct {
    handle: Handle,

    pub fn init(concurrency: u32) !Port {
        if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
        const handle = win.CreateIoCompletionPort(windows.INVALID_HANDLE_VALUE, null, 0, concurrency) orelse return error.IocpInitFailed;
        return .{ .handle = handle };
    }

    pub fn deinit(self: *Port) void {
        if (builtin.target.os.tag == .windows) windows.CloseHandle(self.handle);
        self.* = undefined;
    }

    pub fn associateSocket(self: *Port, socket: net.Socket, key: usize) !void {
        if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
        const socket_handle: windows.HANDLE = @ptrFromInt(socket);
        if (win.CreateIoCompletionPort(socket_handle, self.handle, key, 0) == null) return error.IocpAssociateFailed;
    }

    /// Dequeues up to `min(out.len, 64)` completions in one kernel call.
    /// Returns 0 on timeout.
    pub fn waitBatch(self: *Port, out: []Completion, timeout_ms: u32) !usize {
        if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
        if (out.len == 0) return 0;
        const limit = @min(out.len, MAX_WAIT_BATCH);
        var entries: [MAX_WAIT_BATCH]win.OverlappedEntry = undefined;
        var removed: windows.ULONG = 0;
        const ok = win.GetQueuedCompletionStatusEx(
            self.handle,
            &entries,
            @intCast(limit),
            &removed,
            timeout_ms,
            .FALSE,
        ).toBool();
        if (!ok) {
            return if (win.GetLastError() == WAIT_TIMEOUT) 0 else error.IocpWaitFailed;
        }
        var count: usize = 0;
        for (entries[0..@intCast(removed)]) |entry| {
            const op = entry.overlapped orelse continue;
            const status: i32 = @bitCast(@as(u32, @truncate(op.internal)));
            out[count] = .{
                .bytes = entry.bytes_transferred,
                .key = entry.completion_key,
                .overlapped = op,
                .ok = status >= 0,
            };
            count += 1;
        }
        return count;
    }
};

pub fn cancelSocket(socket: net.Socket) void {
    if (builtin.target.os.tag != .windows) return;
    const handle: windows.HANDLE = @ptrFromInt(socket);
    _ = win.CancelIoEx(handle, null);
}

pub fn disableUdpConnReset(socket: net.Socket) void {
    if (builtin.target.os.tag != .windows) return;
    var enabled: windows.BOOL = .FALSE;
    var bytes_returned: windows.DWORD = 0;
    _ = win.WSAIoctl(
        socket,
        SIO_UDP_CONNRESET,
        &enabled,
        @sizeOf(windows.BOOL),
        null,
        0,
        &bytes_returned,
        null,
        null,
    );
}

pub const Wsabuf = extern struct {
    len: u32,
    buf: [*]u8,
};

pub fn postRecv(socket: net.Socket, buf: []u8, overlapped: *Overlapped) !void {
    if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
    if (buf.len > std.math.maxInt(u32)) return error.RecvFailed;
    overlapped.* = .{};
    var wsabuf: Wsabuf = .{ .len = @intCast(buf.len), .buf = buf.ptr };
    var flags: windows.DWORD = 0;
    // Pass NULL for lpNumberOfBytesRecvd when lpOverlapped is non-NULL per Winsock2 contract.
    const rc = win.WSARecv(socket, &wsabuf, 1, null, &flags, overlapped, null);
    if (rc == 0) return;
    return switch (win.WSAGetLastError()) {
        WSA_IO_PENDING => {},
        WSAECONNRESET => error.ConnectionRefused,
        WSAEMSGSIZE => error.PayloadTooLarge,
        else => error.RecvFailed,
    };
}

pub fn postSend(socket: net.Socket, buf: []const u8, overlapped: *Overlapped) !void {
    if (builtin.target.os.tag != .windows) return error.UnsupportedPlatform;
    if (buf.len > std.math.maxInt(u32)) return error.SendFailed;
    overlapped.* = .{};
    var wsabuf: Wsabuf = .{ .len = @intCast(buf.len), .buf = @constCast(buf.ptr) };
    // Pass NULL for lpNumberOfBytesSent when lpOverlapped is non-NULL per Winsock2 contract.
    const rc = win.WSASend(socket, &wsabuf, 1, null, 0, overlapped, null);
    if (rc == 0) return;
    if (win.WSAGetLastError() == WSA_IO_PENDING) return;
    return error.SendFailed;
}

const WSA_IO_PENDING: c_int = 997;
const WSAEMSGSIZE: c_int = 10040;
const WSAECONNRESET: c_int = 10054;
const WAIT_TIMEOUT: u32 = 258;
const SIO_UDP_CONNRESET: windows.DWORD = 0x9800000C;

const win = struct {
    const OverlappedEntry = extern struct {
        completion_key: windows.ULONG_PTR,
        overlapped: ?*Overlapped,
        internal: windows.ULONG_PTR,
        bytes_transferred: windows.DWORD,
    };

    extern "kernel32" fn CreateIoCompletionPort(
        FileHandle: windows.HANDLE,
        ExistingCompletionPort: ?windows.HANDLE,
        CompletionKey: windows.ULONG_PTR,
        NumberOfConcurrentThreads: windows.DWORD,
    ) callconv(.winapi) ?windows.HANDLE;

    extern "kernel32" fn GetQueuedCompletionStatusEx(
        CompletionPort: windows.HANDLE,
        lpCompletionPortEntries: [*]OverlappedEntry,
        ulCount: windows.ULONG,
        ulNumEntriesRemoved: *windows.ULONG,
        dwMilliseconds: windows.DWORD,
        fAlertable: windows.BOOL,
    ) callconv(.winapi) windows.BOOL;

    extern "kernel32" fn CancelIoEx(
        hFile: windows.HANDLE,
        lpOverlapped: ?*Overlapped,
    ) callconv(.winapi) windows.BOOL;

    extern "kernel32" fn GetLastError() callconv(.winapi) windows.DWORD;

    extern "ws2_32" fn WSARecv(
        s: net.Socket,
        lpBuffers: *Wsabuf,
        dwBufferCount: windows.DWORD,
        lpNumberOfBytesRecvd: ?*windows.DWORD,
        lpFlags: *windows.DWORD,
        lpOverlapped: *Overlapped,
        lpCompletionRoutine: ?*anyopaque,
    ) callconv(.winapi) c_int;

    extern "ws2_32" fn WSASend(
        s: net.Socket,
        lpBuffers: *Wsabuf,
        dwBufferCount: windows.DWORD,
        lpNumberOfBytesSent: ?*windows.DWORD,
        dwFlags: windows.DWORD,
        lpOverlapped: *Overlapped,
        lpCompletionRoutine: ?*anyopaque,
    ) callconv(.winapi) c_int;

    extern "ws2_32" fn WSAIoctl(
        s: net.Socket,
        dwIoControlCode: windows.DWORD,
        lpvInBuffer: ?*const anyopaque,
        cbInBuffer: windows.DWORD,
        lpvOutBuffer: ?*anyopaque,
        cbOutBuffer: windows.DWORD,
        lpcbBytesReturned: *windows.DWORD,
        lpOverlapped: ?*Overlapped,
        lpCompletionRoutine: ?*anyopaque,
    ) callconv(.winapi) c_int;

    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
};
