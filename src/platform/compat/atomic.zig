// Portable 64-bit atomic counter for targets without native 64-bit atomics.
//
// Zig only accepts `@atomicLoad`/`@atomicRmw` on integers up to the target's
// largest lock-free atomic width. On 32-bit targets (arm-linux-gnueabihf,
// x86-linux-*, x86-windows-gnu with -mcpu=baseline, ...) that is 32 bits, so
// `std.atomic.Value(u64)` fails to compile there. `U64` keeps 64-bit counter
// semantics everywhere: native atomics on 64-bit targets and a short spinlock
// critical section elsewhere.
const std = @import("std");

const AtomicOrder = std.builtin.AtomicOrder;

/// True when the target accepts lock-free atomics on `u64`.
pub const native_u64 = @bitSizeOf(usize) >= 64;

/// 64-bit atomic counter usable on every supported target.
pub const U64 = if (native_u64) NativeU64 else LockedU64;

/// Lock-free implementation backed by `std.atomic.Value(u64)`.
pub const NativeU64 = struct {
    raw: std.atomic.Value(u64),

    pub fn init(value: u64) NativeU64 {
        return .{ .raw = std.atomic.Value(u64).init(value) };
    }

    pub inline fn load(self: *const NativeU64, comptime order: AtomicOrder) u64 {
        return self.raw.load(order);
    }

    pub inline fn store(self: *NativeU64, value: u64, comptime order: AtomicOrder) void {
        self.raw.store(value, order);
    }

    pub inline fn fetchAdd(self: *NativeU64, operand: u64, comptime order: AtomicOrder) u64 {
        return self.raw.fetchAdd(operand, order);
    }
};

/// Spinlock implementation built on a 32-bit atomic; valid on every target.
/// Critical sections are a few instructions, so contention stays negligible.
pub const LockedU64 = struct {
    lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    value: u64,

    pub fn init(value: u64) LockedU64 {
        return .{ .value = value };
    }

    // The lock provides acquire/release semantics, which is at least as strong
    // as any order callers request, so `order` is accepted for API parity only.
    pub fn load(self: *const LockedU64, comptime order: AtomicOrder) u64 {
        _ = order;
        const mutable: *LockedU64 = @constCast(self);
        mutable.acquire();
        defer mutable.release();
        return mutable.value;
    }

    pub fn store(self: *LockedU64, value: u64, comptime order: AtomicOrder) void {
        _ = order;
        self.acquire();
        defer self.release();
        self.value = value;
    }

    pub fn fetchAdd(self: *LockedU64, operand: u64, comptime order: AtomicOrder) u64 {
        _ = order;
        self.acquire();
        defer self.release();
        const previous = self.value;
        self.value +%= operand;
        return previous;
    }

    fn acquire(self: *LockedU64) void {
        while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *LockedU64) void {
        self.lock.store(0, .release);
    }
};
