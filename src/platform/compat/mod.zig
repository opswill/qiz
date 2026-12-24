// Public compatibility module re-exports for cross-platform I/O, DNS resolver, and TLS CA helpers.
pub const atomic = @import("atomic.zig");
pub const datagram_batch = @import("datagram_batch.zig");
pub const dnssec_crypto = @import("dnssec_crypto.zig");
pub const io_events = @import("io_events.zig");
pub const iocp = @import("iocp.zig");
pub const net = @import("net.zig");
pub const random = @import("random.zig");
pub const resolver = @import("resolver.zig");
pub const signal = @import("signal.zig");
pub const terminal = @import("terminal.zig");
pub const tls_ca = @import("tls_ca.zig");
pub const win_rwlock = @import("win_rwlock.zig");
