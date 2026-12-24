// Race-free Windows GNU pthread_rwlock_* override backed by ntdll RtlWaitOnAddress.
//
// Zig 0.17.1 bundles mingw-w64 winpthreads whose rwlock_static_init returns EINVAL
// when two threads concurrently lock a PTHREAD_RWLOCK_INITIALIZER rwlock for the
// first time, causing BoringSSL's BSSL_CHECK(pthread_rwlock_rdlock(...) == 0) to
// abort with 0xC0000409. Exporting these symbols overrides winpthreads' rwlock.o
// on *-windows-gnu targets with a zero-allocation, race-free 32-bit atomic rwlock.
const std = @import("std");
const builtin = @import("builtin");

const enabled = builtin.target.os.tag == .windows and builtin.target.abi == .gnu;
const ntdll = if (enabled) std.os.windows.ntdll else struct {};

const STATIC_INIT: u32 = 0xFFFF_FFFF;
const WRITER_BIT: u32 = 0x8000_0000;
const WAITER_BIT: u32 = 0x4000_0000;
const READER_MASK: u32 = 0x3FFF_FFFF;

const EPERM: c_int = 1;
const EBUSY: c_int = 16;
const EINVAL: c_int = 22;

fn statePtr(rwl: *usize) *u32 {
    return @ptrCast(rwl);
}

fn normalize(cell: *u32) void {
    if (@atomicLoad(u32, cell, .acquire) == STATIC_INIT) {
        _ = @cmpxchgStrong(u32, cell, STATIC_INIT, 0, .acq_rel, .acquire);
    }
}

fn rwlockInit(rwl: ?*usize, _: ?*const anyopaque) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    ptr.* = 0;
    return 0;
}

fn rwlockDestroy(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    ptr.* = 0;
    return 0;
}

fn rwlockRdlock(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    const cell = statePtr(ptr);
    normalize(cell);
    while (true) {
        var state = @atomicLoad(u32, cell, .monotonic);
        if (state == STATIC_INIT) {
            normalize(cell);
            continue;
        }
        if ((state & WRITER_BIT) == 0 and (state & READER_MASK) < READER_MASK) {
            if (@cmpxchgWeak(u32, cell, state, state + 1, .acquire, .monotonic) == null) return 0;
            continue;
        }
        if ((state & WAITER_BIT) == 0) {
            if (@cmpxchgWeak(u32, cell, state, state | WAITER_BIT, .monotonic, .monotonic) != null) continue;
            state |= WAITER_BIT;
        }
        _ = ntdll.RtlWaitOnAddress(cell, &state, @sizeOf(u32), null);
    }
}

fn rwlockTryRdlock(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    const cell = statePtr(ptr);
    normalize(cell);
    while (true) {
        const state = @atomicLoad(u32, cell, .monotonic);
        if (state == STATIC_INIT) {
            normalize(cell);
            continue;
        }
        if ((state & WRITER_BIT) != 0 or (state & READER_MASK) >= READER_MASK) return EBUSY;
        if (@cmpxchgWeak(u32, cell, state, state + 1, .acquire, .monotonic) == null) return 0;
    }
}

fn rwlockWrlock(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    const cell = statePtr(ptr);
    normalize(cell);
    while (true) {
        var state = @atomicLoad(u32, cell, .monotonic);
        if (state == STATIC_INIT) {
            normalize(cell);
            continue;
        }
        if ((state & (WRITER_BIT | READER_MASK)) == 0) {
            const next = WRITER_BIT | (state & WAITER_BIT);
            if (@cmpxchgWeak(u32, cell, state, next, .acquire, .monotonic) == null) return 0;
            continue;
        }
        if ((state & WAITER_BIT) == 0) {
            if (@cmpxchgWeak(u32, cell, state, state | WAITER_BIT, .monotonic, .monotonic) != null) continue;
            state |= WAITER_BIT;
        }
        _ = ntdll.RtlWaitOnAddress(cell, &state, @sizeOf(u32), null);
    }
}

fn rwlockTryWrlock(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    const cell = statePtr(ptr);
    normalize(cell);
    while (true) {
        const state = @atomicLoad(u32, cell, .monotonic);
        if (state == STATIC_INIT) {
            normalize(cell);
            continue;
        }
        if ((state & (WRITER_BIT | READER_MASK)) != 0) return EBUSY;
        const next = WRITER_BIT | (state & WAITER_BIT);
        if (@cmpxchgWeak(u32, cell, state, next, .acquire, .monotonic) == null) return 0;
    }
}

fn rwlockUnlock(rwl: ?*usize) callconv(.c) c_int {
    const ptr = rwl orelse return EINVAL;
    const cell = statePtr(ptr);
    while (true) {
        const state = @atomicLoad(u32, cell, .monotonic);
        if (state == STATIC_INIT) return EPERM;
        if ((state & WRITER_BIT) != 0) {
            if (@cmpxchgWeak(u32, cell, state, 0, .release, .monotonic) == null) {
                if ((state & WAITER_BIT) != 0) ntdll.RtlWakeAddressAll(cell);
                return 0;
            }
            continue;
        }
        const readers = state & READER_MASK;
        if (readers == 0) return EPERM;
        const next: u32 = if (readers == 1) 0 else (state - 1);
        if (@cmpxchgWeak(u32, cell, state, next, .release, .monotonic) == null) {
            if (readers == 1 and (state & WAITER_BIT) != 0) ntdll.RtlWakeAddressAll(cell);
            return 0;
        }
    }
}

comptime {
    if (enabled) {
        @export(&rwlockInit, .{ .name = "pthread_rwlock_init" });
        @export(&rwlockDestroy, .{ .name = "pthread_rwlock_destroy" });
        @export(&rwlockRdlock, .{ .name = "pthread_rwlock_rdlock" });
        @export(&rwlockTryRdlock, .{ .name = "pthread_rwlock_tryrdlock" });
        @export(&rwlockWrlock, .{ .name = "pthread_rwlock_wrlock" });
        @export(&rwlockTryWrlock, .{ .name = "pthread_rwlock_trywrlock" });
        @export(&rwlockUnlock, .{ .name = "pthread_rwlock_unlock" });
    }
}
