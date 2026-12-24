// Reusable benchmark transport pool for all supported protocols.
const std = @import("std");
const Options = @import("../options.zig").Options;
const Protocol = @import("../options.zig").Protocol;
const Server = @import("../options.zig").Server;
const bench_job = @import("job.zig");
const pool_policy = @import("pool_policy.zig");
const doh2_compat = @import("../protocol/doh/h2.zig");
const quic_client = @import("../protocol/quic/client.zig");
const doh_compat = @import("../protocol/doh/h1.zig");
const dot_compat = @import("../protocol/dot.zig");
const compat_net = @import("../platform/compat/net.zig");
const request = @import("../query/request.zig");
const execute = @import("../query/execute.zig");
const idn = @import("../dns/idn.zig");
const tcp_compat = @import("../transport/tcp.zig");
const tls = @import("../transport/tls.zig");
const udp_compat = @import("../transport/udp.zig");

pub const UdpSocketRef = struct {
    fd: compat_net.Socket,
    server_index: usize,
};

pub const TcpSocketRef = struct {
    fd: compat_net.Socket,
    ssl: ?*tls.SSL = null,
    server_index: usize,
};

pub const Transport = struct {
    allocator: std.mem.Allocator,
    /// Thread-safe allocator used for pooled connections and shared caches when concurrency > 1.
    conn_allocator: std.mem.Allocator,
    opts: *const Options,
    slots: []Slot = &.{},
    next: []usize = &.{},
    connection_count: usize = 0,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    cookie_bufs: []bench_job.CookieHexBuf = &.{},
    cookie_mutex: std.Io.Mutex = .init,
    packet_cache: ?[]u8 = null,
    packet_cache_ready: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    packet_mutex: std.Io.Mutex = .init,
    ascii_servers: []Server = &.{},
    ascii_server_count: usize = 0,

    const Conn = union(enum) {
        none,
        udp: udp_compat.Connection,
        tcp: tcp_compat.Connection,
        dot: dot_compat.Connection,
        doh: doh_compat.Connection,
        doh2: doh2_compat.Connection,
        doh3: quic_client.Connection,
        doq: quic_client.Connection,
    };

    const Slot = struct {
        conn: Conn = .none,
        busy: bool = false,
    };

    const Lease = struct {
        slot: *Slot,
        shared: bool,
    };

    pub fn init(allocator: std.mem.Allocator, opts: *const Options, server_count: usize) !Transport {
        const conn_allocator = if (opts.bench_concurrency > 1) std.heap.smp_allocator else allocator;
        var self: Transport = .{ .allocator = allocator, .conn_allocator = conn_allocator, .opts = opts };
        errdefer self.deinit();

        const connections = pool_policy.connectionCount(opts, server_count);
        if (connections != 0) {
            const count: usize = @intCast(connections);
            self.slots = try allocator.alloc(Slot, server_count * count);
            @memset(self.slots, .{});
            self.next = try allocator.alloc(usize, server_count);
            @memset(self.next, 0);
            self.connection_count = count;
        }

        if (opts.cookie) |cookie| {
            self.cookie_bufs = try allocator.alloc(bench_job.CookieHexBuf, server_count);
            for (self.cookie_bufs) |*slot| {
                slot.* = .{};
                if (cookie.len == 0) {
                    bench_job.randomCookieHexInto(slot);
                } else {
                    const copy_len = @min(cookie.len, slot.buf.len);
                    @memcpy(slot.buf[0..copy_len], cookie[0..copy_len]);
                    slot.len = @intCast(copy_len);
                }
            }
        }

        self.ascii_servers = try allocator.alloc(Server, server_count);
        for (0..server_count) |server_index| {
            const server = opts.servers.items[server_index];
            const host = try idn.toAscii(allocator, server.host);
            self.ascii_servers[server_index] = server;
            self.ascii_servers[server_index].host = host.text;
            self.ascii_servers[server_index].owned_host = host.owned;
            self.ascii_server_count += 1;
        }

        return self;
    }

    pub fn deinit(self: *Transport) void {
        for (self.slots) |*slot| self.close(slot);
        self.allocator.free(self.slots);
        self.allocator.free(self.next);
        self.allocator.free(self.cookie_bufs);
        if (self.packet_cache) |cached| self.conn_allocator.free(cached);
        for (self.ascii_servers[0..self.ascii_server_count]) |server| {
            if (server.owned_host) self.allocator.free(server.host);
        }
        self.allocator.free(self.ascii_servers);
    }

    pub fn preconnect(self: *Transport) !void {
        if (self.slots.len == 0) return;
        const count = serverCount(self.opts);
        for (0..count) |server_index| {
            for (0..self.connection_count) |connection_index| {
                const slot = &self.slots[server_index * self.connection_count + connection_index];
                // Stop on non-OOM failure and leave remaining slots empty so measured runs surface real errors.
                self.preconnectSlot(server_index, slot) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {
                        self.close(slot);
                        break;
                    },
                };
            }
        }
    }

    /// Reopens pooled mux sockets after warmup so Windows IOCP handles,
    /// UDP receive queues, and closed/dirty TCP/DoT streams start cleanly in the measured phase.
    pub fn resetForMeasuredRun(self: *Transport) !void {
        if (self.slots.len == 0) return;
        const needs_reset = pool_policy.udpMultiplexingEligible(self.opts) or pool_policy.tcpMultiplexingEligible(self.opts);
        if (!needs_reset) return;
        for (self.slots) |*slot| self.close(slot);
        try self.preconnect();
    }

    pub fn prepare(self: *Transport, io: std.Io, allocator: std.mem.Allocator) !void {
        if (!pool_policy.cacheablePacket(self.opts, self.cookie_bufs.len != 0)) return;
        var local = self.opts.*;
        if (self.opts.bench_types.items.len == 1) local.qtype = self.opts.bench_types.items[0];
        var owned = true;
        var dummy_txid: u16 = 0;
        const packet = try self.packetForJob(io, allocator, &local, &dummy_txid, &owned);
        defer if (owned) allocator.free(packet);
        try self.prepareQuicStreams(allocator, packet);
    }

    fn prepareQuicStreams(self: *Transport, allocator: std.mem.Allocator, packet: []const u8) !void {
        if (self.slots.len == 0) return;
        if (self.opts.protocol != .doq and !(self.opts.protocol == .doh and self.opts.http_version == .http3)) return;

        const batch_size: usize = @intCast(@max(1, (@as(u64, self.opts.bench_concurrency) + self.connection_count - 1) / self.connection_count));
        const packets = try allocator.alloc([]const u8, batch_size);
        defer allocator.free(packets);
        @memset(packets, packet);

        for (self.slots, 0..) |*slot, index| {
            const server = self.serverAt(index / self.connection_count);
            switch (slot.conn) {
                .doq => |*conn| conn.prepareDoqMany(packets) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => self.close(slot),
                },
                .doh3 => |*conn| conn.prepareDoh3Many(self.opts, server, packets) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => self.close(slot),
                },
                else => {},
            }
        }
    }

    fn preconnectSlot(self: *Transport, server_index: usize, slot: *Slot) !void {
        const ascii_server = self.serverAt(server_index);
        if (slot.conn != .none) return;

        switch (self.opts.protocol) {
            .udp => {
                const conn = if (pool_policy.udpIocpMultiplexingEligible(self.opts))
                    try udp_compat.Connection.initOverlapped(ascii_server.host, ascii_server.port, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port)
                else
                    try udp_compat.Connection.init(ascii_server.host, ascii_server.port, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port);
                slot.conn = .{ .udp = conn };
            },
            .tcp => {
                const conn = try tcp_compat.Connection.init(ascii_server.host, ascii_server.port, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port, self.opts.proxy);
                slot.conn = .{ .tcp = conn };
            },
            .dot => {
                const conn = try dot_compat.Connection.init(self.conn_allocator, self.opts, ascii_server.host, ascii_server.port);
                slot.conn = .{ .dot = conn };
            },
            .doh => try self.preconnectDoh(ascii_server, slot),
            .doq => {
                const conn = try quic_client.Connection.initDoq(self.conn_allocator, self.opts, ascii_server);
                slot.conn = .{ .doq = conn };
            },
        }
    }

    fn preconnectDoh(self: *Transport, server: Server, slot: *Slot) !void {
        if (self.opts.http_version == .http2) {
            slot.conn = .{ .doh2 = .{} };
            errdefer self.close(slot);
            return slot.conn.doh2.connect(self.conn_allocator, self.opts, server);
        }
        if (self.opts.http_version == .http3) {
            const conn = try quic_client.Connection.initDoh3(self.conn_allocator, self.opts, server);
            slot.conn = .{ .doh3 = conn };
            return;
        }
        slot.conn = .{ .doh = .{} };
        errdefer self.close(slot);
        return slot.conn.doh.connect(self.conn_allocator, self.opts, server);
    }

    fn close(self: *Transport, slot: *Slot) void {
        _ = self;
        switch (slot.conn) {
            .none => {},
            .udp => |*c| c.deinit(),
            .tcp => |*c| c.deinit(),
            .dot => |*c| c.deinit(),
            .doh => |*c| c.deinit(),
            .doh2 => |*c| c.deinit(),
            .doh3 => |*c| c.deinit(),
            .doq => |*c| c.deinit(),
        }
        slot.conn = .none;
    }

    pub fn udpSocketRefs(self: *Transport, allocator: std.mem.Allocator) ![]UdpSocketRef {
        if (self.slots.len == 0) return allocator.alloc(UdpSocketRef, 0);
        const refs = try allocator.alloc(UdpSocketRef, self.slots.len);
        errdefer allocator.free(refs);
        var valid: usize = 0;
        for (self.slots, 0..) |*slot, i| {
            if (slot.conn == .udp) {
                refs[valid] = .{ .fd = slot.conn.udp.fd, .server_index = i / self.connection_count };
                valid += 1;
            }
        }
        return allocator.realloc(refs, valid);
    }

    pub fn tcpSocketRefs(self: *Transport, allocator: std.mem.Allocator) ![]TcpSocketRef {
        if (self.slots.len == 0) return allocator.alloc(TcpSocketRef, 0);
        const refs = try allocator.alloc(TcpSocketRef, self.slots.len);
        errdefer allocator.free(refs);
        var valid: usize = 0;
        for (self.slots, 0..) |*slot, i| {
            switch (slot.conn) {
                .tcp => |*conn| {
                    refs[valid] = .{ .fd = conn.fd, .server_index = i / self.connection_count };
                    valid += 1;
                },
                .dot => |*conn| {
                    refs[valid] = .{ .fd = conn.fd.?, .ssl = conn.ssl, .server_index = i / self.connection_count };
                    valid += 1;
                },
                else => {},
            }
        }
        return allocator.realloc(refs, valid);
    }

    fn acquire(self: *Transport, io: std.Io, server_index: usize, worker_index: ?usize, dedicated: bool) !Lease {
        if (worker_index) |index| {
            if (index < self.connection_count and (dedicated or self.connection_count == self.opts.bench_concurrency)) {
                const base = server_index * self.connection_count;
                return .{ .slot = &self.slots[base + index], .shared = false };
            }
        }

        try self.mutex.lock(io);
        defer self.mutex.unlock(io);

        const base = server_index * self.connection_count;
        while (true) {
            for (0..self.connection_count) |n| {
                const rel = (self.next[server_index] + n) % self.connection_count;
                const slot = &self.slots[base + rel];
                if (slot.busy) continue;
                slot.busy = true;
                self.next[server_index] = (rel + 1) % self.connection_count;
                return .{ .slot = slot, .shared = true };
            }
            try self.cond.wait(io, &self.mutex);
        }
    }

    fn release(self: *Transport, io: std.Io, lease: Lease) void {
        if (!lease.shared) return;
        self.mutex.lockUncancelable(io);
        lease.slot.busy = false;
        self.cond.signal(io);
        self.mutex.unlock(io);
    }

    pub fn queryUdp(self: *Transport, io: std.Io, allocator: std.mem.Allocator, job: *const bench_job.Job, out_protocol: *Protocol) ![]u8 {
        out_protocol.* = .udp;
        const server = self.serverAt(job.server_index);
        const response = blk: {
            const lease = try self.acquire(io, job.server_index, job.worker_index, false);
            defer self.release(io, lease);
            const slot = lease.slot;

            if (slot.conn == .none) {
                const conn = try udp_compat.Connection.init(server.host, server.port, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port);
                slot.conn = .{ .udp = conn };
            }
            break :blk slot.conn.udp.query(allocator, job.packet, self.opts.timeout_ms, @max(@as(usize, 512), self.opts.udp_size)) catch |err| {
                self.close(slot);
                return err;
            };
        };

        // UDP slot lease is already released before any slow TCP fallback handshake.
        if (self.opts.tcp_fallback and response.len >= 4 and (response[2] & 0x02) != 0) {
            defer allocator.free(response);
            try execute.validateResponseMatchesQuery(allocator, job.packet, response);
            const tcp_response = try tcp_compat.query(allocator, server.host, server.port, job.packet, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port, self.opts.proxy);
            out_protocol.* = .tcp;
            return tcp_response;
        }
        return response;
    }

    pub fn queryTcp(self: *Transport, io: std.Io, allocator: std.mem.Allocator, job: *const bench_job.Job) ![]u8 {
        const lease = try self.acquire(io, job.server_index, job.worker_index, false);
        defer self.release(io, lease);
        const slot = lease.slot;

        if (slot.conn == .none) {
            const server = self.serverAt(job.server_index);
            const conn = try tcp_compat.Connection.init(server.host, server.port, self.opts.timeout_ms, self.opts.address_family, self.opts.bind_addr, self.opts.bind_port, self.opts.proxy);
            slot.conn = .{ .tcp = conn };
        }
        return slot.conn.tcp.query(allocator, job.packet, self.opts.timeout_ms) catch |err| {
            self.close(slot);
            return err;
        };
    }

    pub fn queryDot(self: *Transport, io: std.Io, allocator: std.mem.Allocator, job: *const bench_job.Job) ![]u8 {
        const lease = try self.acquire(io, job.server_index, job.worker_index, false);
        defer self.release(io, lease);
        const slot = lease.slot;

        if (slot.conn == .none) {
            const server = self.serverAt(job.server_index);
            const conn = try dot_compat.Connection.init(self.conn_allocator, self.opts, server.host, server.port);
            slot.conn = .{ .dot = conn };
        }
        return slot.conn.dot.query(allocator, job.packet) catch |err| {
            self.close(slot);
            return err;
        };
    }

    pub fn queryDoh(self: *Transport, io: std.Io, allocator: std.mem.Allocator, job: *const bench_job.Job) ![]u8 {
        const lease = try self.acquire(io, job.server_index, job.worker_index, false);
        defer self.release(io, lease);
        const slot = lease.slot;
        const ascii_server = self.serverAt(job.server_index);

        if (self.opts.http_version == .http2) {
            if (slot.conn == .none) slot.conn = .{ .doh2 = .{} };
            return slot.conn.doh2.query(allocator, self.opts, ascii_server, job.packet) catch |err| {
                self.close(slot);
                return err;
            };
        }
        if (self.opts.http_version == .http3) {
            if (slot.conn == .none) {
                const conn = try quic_client.Connection.initDoh3(self.conn_allocator, self.opts, ascii_server);
                slot.conn = .{ .doh3 = conn };
            }
            return slot.conn.doh3.queryDoh3(allocator, self.opts, ascii_server, job.packet) catch |err| {
                self.close(slot);
                return err;
            };
        }

        if (slot.conn == .none) slot.conn = .{ .doh = .{} };
        return slot.conn.doh.query(allocator, self.opts, ascii_server, job.packet) catch |err| {
            self.close(slot);
            return err;
        };
    }

    pub fn queryDoq(self: *Transport, io: std.Io, allocator: std.mem.Allocator, job: *const bench_job.Job) ![]u8 {
        const ascii_server = self.serverAt(job.server_index);
        if (self.slots.len != 0) {
            const lease = try self.acquire(io, job.server_index, job.worker_index, false);
            defer self.release(io, lease);
            const slot = lease.slot;
            if (slot.conn == .none) {
                const conn = try quic_client.Connection.initDoq(self.conn_allocator, self.opts, ascii_server);
                slot.conn = .{ .doq = conn };
            }
            return slot.conn.doq.queryDoq(allocator, self.opts, job.packet) catch |err| {
                self.close(slot);
                return err;
            };
        }
        return quic_client.queryDoq(allocator, self.opts, ascii_server, job.packet);
    }

    pub fn queryManyPackets(
        self: *Transport,
        io: std.Io,
        allocator: std.mem.Allocator,
        server_index: usize,
        worker_index: ?usize,
        dedicated_connection: bool,
        packets: []const []const u8,
        window_size: ?usize,
        out_elapsed_ns: ?*?[]u64,
    ) ![][]u8 {
        if (packets.len == 0) return allocator.alloc([]u8, 0);
        const lease = try self.acquire(io, server_index, worker_index, dedicated_connection);
        defer self.release(io, lease);
        const slot = lease.slot;

        const ascii_server = self.serverAt(server_index);
        if (self.opts.protocol == .doq) {
            if (slot.conn == .none) {
                const conn = try quic_client.Connection.initDoq(self.conn_allocator, self.opts, ascii_server);
                slot.conn = .{ .doq = conn };
            }
            const conn = &slot.conn.doq;
            const responses = if (window_size) |window|
                conn.queryDoqManyWindowed(allocator, self.opts, packets, window) catch |err| {
                    self.close(slot);
                    return err;
                }
            else
                conn.queryDoqMany(allocator, self.opts, packets) catch |err| {
                    self.close(slot);
                    return err;
                };
            errdefer {
                for (responses) |response| allocator.free(response);
                allocator.free(responses);
            }
            if (out_elapsed_ns) |out| out.* = try conn.streamElapsedNs(allocator);
            return responses;
        }
        if (self.opts.protocol == .doh and self.opts.http_version == .http3) {
            if (slot.conn == .none) {
                const conn = try quic_client.Connection.initDoh3(self.conn_allocator, self.opts, ascii_server);
                slot.conn = .{ .doh3 = conn };
            }
            const conn = &slot.conn.doh3;
            const responses = if (window_size) |window|
                conn.queryDoh3ManyWindowed(allocator, self.opts, ascii_server, packets, window) catch |err| {
                    self.close(slot);
                    return err;
                }
            else
                conn.queryDoh3Many(allocator, self.opts, ascii_server, packets) catch |err| {
                    self.close(slot);
                    return err;
                };
            errdefer {
                for (responses) |response| allocator.free(response);
                allocator.free(responses);
            }
            if (out_elapsed_ns) |out| out.* = try conn.streamElapsedNs(allocator);
            return responses;
        }
        if (self.opts.protocol == .doh and self.opts.http_version == .http2) {
            if (slot.conn == .none) slot.conn = .{ .doh2 = .{} };
            const conn = &slot.conn.doh2;
            const responses = conn.queryManyWindowed(allocator, self.opts, ascii_server, packets, window_size) catch |err| {
                self.close(slot);
                return err;
            };
            errdefer {
                for (responses) |response| allocator.free(response);
                allocator.free(responses);
            }
            if (out_elapsed_ns) |out| out.* = try conn.streamElapsedNs(allocator);
            return responses;
        }
        unreachable;
    }

    pub fn cookieForJob(self: *Transport, io: std.Io, allocator: std.mem.Allocator, server_index: usize) !?[]u8 {
        if (self.cookie_bufs.len == 0) return null;
        try self.cookie_mutex.lock(io);
        defer self.cookie_mutex.unlock(io);
        return try allocator.dupe(u8, self.cookie_bufs[server_index].slice());
    }

    pub fn updateCookie(self: *Transport, io: std.Io, server_index: usize, response: []const u8) !void {
        if (self.cookie_bufs.len == 0) return;
        var next_cookie: bench_job.CookieHexBuf = .{};
        if (!bench_job.responseCookieHexInto(response, &next_cookie)) return;

        try self.cookie_mutex.lock(io);
        defer self.cookie_mutex.unlock(io);
        self.cookie_bufs[server_index] = next_cookie;
    }

    pub fn packetForJob(self: *Transport, io: std.Io, allocator: std.mem.Allocator, local_opts: *const Options, txid_counter: *u16, owned: *bool) ![]u8 {
        owned.* = true;
        if (!pool_policy.cacheablePacket(local_opts, self.cookie_bufs.len != 0)) return request.build(allocator, local_opts);
        if (self.packet_cache_ready.load(.acquire)) return self.packetFromCache(allocator, local_opts, txid_counter, owned);

        try self.packet_mutex.lock(io);
        defer self.packet_mutex.unlock(io);
        if (self.packet_cache_ready.load(.monotonic)) return self.packetFromCache(allocator, local_opts, txid_counter, owned);

        self.packet_cache = try request.build(self.conn_allocator, local_opts);
        self.packet_cache_ready.store(true, .release);
        return self.packetFromCache(allocator, local_opts, txid_counter, owned);
    }

    pub fn packetScratchLen(self: *const Transport) usize {
        if (!self.packet_cache_ready.load(.acquire)) return 0;
        if (self.opts.protocol == .doh or self.opts.protocol == .doq) return 0;
        return self.packet_cache.?.len;
    }

    pub fn packetForJobScratch(self: *Transport, local_opts: *const Options, scratch: []u8, txid_counter: *u16, owned: *bool) ?[]u8 {
        if (!pool_policy.cacheablePacket(local_opts, self.cookie_bufs.len != 0)) return null;
        if (!self.packet_cache_ready.load(.acquire)) return null;
        if (local_opts.protocol == .doh or local_opts.protocol == .doq) {
            owned.* = false;
            return self.packet_cache.?;
        }
        const template = self.packet_cache.?;
        if (scratch.len < template.len) return null;
        @memcpy(scratch[0..template.len], template);
        const id = nextTxid(txid_counter);
        scratch[0] = @intCast(id >> 8);
        scratch[1] = @intCast(id & 0xFF);
        owned.* = false;
        return scratch[0..template.len];
    }

    fn serverAt(self: *const Transport, server_index: usize) Server {
        if (self.ascii_servers.len != 0) return self.ascii_servers[server_index];
        return self.opts.servers.items[server_index];
    }

    fn packetFromCache(self: *Transport, allocator: std.mem.Allocator, local_opts: *const Options, txid_counter: *u16, owned: *bool) ![]u8 {
        if (local_opts.protocol == .doh or local_opts.protocol == .doq) {
            owned.* = false;
            return self.packet_cache.?;
        }
        return clonePacket(allocator, self.packet_cache.?, txid_counter);
    }
};

fn nextTxid(counter: *u16) u16 {
    counter.* +%= 1;
    return counter.*;
}

fn serverCount(opts: *const Options) usize {
    return if (opts.servers.items.len == 0) 0 else 1;
}

fn clonePacket(allocator: std.mem.Allocator, template: []const u8, txid_counter: *u16) ![]u8 {
    var packet = try allocator.dupe(u8, template);
    const id = nextTxid(txid_counter);
    packet[0] = @intCast(id >> 8);
    packet[1] = @intCast(id & 0xFF);
    return packet;
}
