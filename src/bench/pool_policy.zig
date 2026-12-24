// Benchmark connection sizing, multiplexing eligibility, and packet cacheability policies.
const Options = @import("../options.zig").Options;
const io_events = @import("../platform/compat/io_events.zig");

pub const UDP_MULTIPLEX_MAX_WINDOW: u32 = 1024;
const UDP_MULTIPLEX_TARGET_WINDOW: u32 = 16;
pub const QUIC_MULTIPLEX_STREAMS_PER_CONN: u32 = 200;
pub const H2_MULTIPLEX_STREAMS_PER_CONN: u32 = 16;

pub fn connectionCount(opts: *const Options, active_server_count: usize) u32 {
    if (opts.protocol == .udp) return udpConnectionCount(opts);
    if (opts.bench_connections) |connections| {
        const is_mux = switch (opts.protocol) {
            .udp => unreachable,
            .doh => (opts.http_version == .http3 and quicMultiplexingEligible(opts, active_server_count)) or h2MultiplexingEligible(opts),
            .doq => quicMultiplexingEligible(opts, active_server_count),
            .tcp, .dot => tcpMultiplexingEligible(opts),
        };
        return if (is_mux) @min(connections, opts.bench_concurrency) else connections;
    }
    return switch (opts.protocol) {
        .udp => unreachable,
        .doh => if (opts.http_version == .http3 and quicMultiplexingEligible(opts, active_server_count))
            quicMultiplexConnectionCount(opts)
        else if (h2MultiplexingEligible(opts))
            h2MultiplexConnectionCount(opts)
        else
            opts.bench_concurrency,
        .doq => if (quicMultiplexingEligible(opts, active_server_count))
            quicMultiplexConnectionCount(opts)
        else
            opts.bench_concurrency,
        .tcp, .dot => if (tcpMultiplexingEligible(opts))
            tcpMultiplexConnectionCount(opts)
        else
            opts.bench_concurrency,
    };
}

/// Distributes `concurrency` evenly across `conn_count` connections so the sum of per-connection
/// windows never exceeds `concurrency`, capped per connection at `max_window`.
pub fn windowForIndex(concurrency: usize, conn_count: usize, conn_index: usize, max_window: usize) usize {
    if (conn_count == 0 or max_window == 0) return 0;
    const base = concurrency / conn_count;
    const extra = concurrency % conn_count;
    const raw = base + @intFromBool(conn_index < extra);
    return @max(1, @min(raw, max_window));
}

fn udpConnectionCount(opts: *const Options) u32 {
    if (opts.bench_connections) |connections| return @min(connections, opts.bench_concurrency);
    if (opts.proxy != null) return 0;
    if (udpMultiplexingEligible(opts)) return udpMultiplexSocketCount(opts);
    return opts.bench_concurrency;
}

fn multiplexBaseEligible(opts: *const Options) bool {
    if (opts.bench_concurrency <= 1) return false;
    if (opts.bench_rate != null) return false;
    if (opts.retries != 0) return false;
    if (opts.cookie != null) return false;
    if (opts.bench_random_label_len != 0) return false;
    if (opts.query_file != null) return false;
    if (opts.bench_types.items.len > 1) return false;
    return true;
}

pub fn udpMultiplexingEligible(opts: *const Options) bool {
    return udpReadinessMultiplexingEligible(opts) or udpIocpMultiplexingEligible(opts);
}

pub fn udpReadinessMultiplexingEligible(opts: *const Options) bool {
    return io_events.supportsReadinessPoller() and udpMultiplexOptionsEligible(opts);
}

pub fn udpIocpMultiplexingEligible(opts: *const Options) bool {
    return io_events.preferredBackend() == .iocp and udpMultiplexOptionsEligible(opts);
}

fn udpMultiplexOptionsEligible(opts: *const Options) bool {
    if (opts.proxy != null) return false;
    if (opts.fail_idmismatch) return false;
    return multiplexBaseEligible(opts);
}

pub fn tcpMultiplexingEligible(opts: *const Options) bool {
    if (!io_events.supportsStreamPoller()) return false;
    if (opts.protocol != .tcp and opts.protocol != .dot) return false;
    if (opts.proxy != null) return false;
    if (opts.fail_idmismatch) return false;
    return multiplexBaseEligible(opts);
}

pub fn udpMultiplexSocketCount(opts: *const Options) u32 {
    const count: u32 = @intCast((@as(u64, opts.bench_concurrency) + UDP_MULTIPLEX_TARGET_WINDOW - 1) / UDP_MULTIPLEX_TARGET_WINDOW);
    return @max(1, count);
}

pub fn tcpMultiplexConnectionCount(opts: *const Options) u32 {
    const count: u32 = @intCast((@as(u64, opts.bench_concurrency) + 1) / 2);
    return @max(1, @min(count, 200));
}

pub fn h2MultiplexConnectionCount(opts: *const Options) u32 {
    const count: u32 = @intCast((@as(u64, opts.bench_concurrency) + H2_MULTIPLEX_STREAMS_PER_CONN - 1) / H2_MULTIPLEX_STREAMS_PER_CONN);
    return @max(1, count);
}

pub fn h2MultiplexingEligible(opts: *const Options) bool {
    if (opts.protocol != .doh or opts.http_version != .http2) return false;
    return multiplexBaseEligible(opts);
}

pub fn quicMultiplexingEligible(opts: *const Options, active_server_count: usize) bool {
    if (active_server_count != 1) return false;
    if (opts.protocol != .doq and !(opts.protocol == .doh and opts.http_version == .http3)) return false;
    return multiplexBaseEligible(opts);
}

pub fn quicMultiplexConnectionCount(opts: *const Options) u32 {
    const concurrency = opts.bench_concurrency;
    const count: u32 = @intCast((@as(u64, concurrency) + QUIC_MULTIPLEX_STREAMS_PER_CONN - 1) / QUIC_MULTIPLEX_STREAMS_PER_CONN);
    return @max(1, count);
}

pub fn cacheablePacket(opts: *const Options, has_active_cookies: bool) bool {
    if (opts.bench_random_label_len != 0) return false;
    if (has_active_cookies) return false;
    if (opts.query_file != null) return false;
    if (opts.bench_types.items.len > 1) return false;
    return true;
}
