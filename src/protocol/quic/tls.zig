// QUIC TLS handshake setup and bounded LRU SSL_CTX cache using BoringSSL and ngtcp2.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const Server = @import("../../options.zig").Server;
const bssl = @import("../../platform/bindings/boringssl_quic.zig");
const quic = @import("../../platform/bindings/quic.zig");
const tls = @import("../../transport/tls.zig");

const c = quic.raw;

pub const SSL_CTX = bssl.SSL_CTX;
pub const SSL = bssl.SSL;

const CacheEntry = struct {
    ctx: ?*SSL_CTX = null,
    insecure: bool = false,
    ca_file: ?[]u8 = null,
    last_used: u64 = 0,

    fn matches(self: *const CacheEntry, opts: *const Options) bool {
        if (self.ctx == null) return false;
        if (self.insecure != opts.insecure) return false;
        return optSliceEql(self.ca_file, opts.tls_ca_file);
    }

    fn clear(self: *CacheEntry) void {
        // Active SSL handles hold internal references to their SSL_CTX.
        if (self.ctx) |old| bssl.SSL_CTX_free(old);
        if (self.ca_file) |value| cache_allocator.free(value);
        self.* = .{};
    }
};

const cache_capacity = 4;
var ctx_cache: [cache_capacity]CacheEntry = @splat(.{});
var ctx_cache_tick: u64 = 0;
var cached_mutex: std.Io.Mutex = .init;
const cache_allocator = std.heap.smp_allocator;

fn optSliceEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a) |av| {
        if (b) |bv| return std.mem.eql(u8, av, bv);
        return false;
    }
    return b == null;
}

fn findCachedCtx(opts: *const Options) ?*SSL_CTX {
    for (&ctx_cache) |*entry| {
        if (entry.matches(opts)) {
            ctx_cache_tick +%= 1;
            entry.last_used = ctx_cache_tick;
            return entry.ctx.?;
        }
    }
    return null;
}

fn insertCachedCtx(ctx: *SSL_CTX, opts: *const Options) !void {
    const ca_file = if (opts.tls_ca_file) |value| try cache_allocator.dupe(u8, value) else null;
    errdefer if (ca_file) |value| cache_allocator.free(value);

    var victim: usize = 0;
    for (&ctx_cache, 0..) |*entry, i| {
        if (entry.ctx == null) {
            victim = i;
            break;
        }
        if (entry.last_used < ctx_cache[victim].last_used) victim = i;
    }
    ctx_cache[victim].clear();
    ctx_cache_tick +%= 1;
    ctx_cache[victim] = .{
        .ctx = ctx,
        .insecure = opts.insecure,
        .ca_file = ca_file,
        .last_used = ctx_cache_tick,
    };
}

fn createCtx(allocator: std.mem.Allocator, opts: *const Options) !*SSL_CTX {
    _ = bssl.OPENSSL_init_ssl(0, null);
    const ctx = bssl.SSL_CTX_new(bssl.TLS_client_method()) orelse return error.TlsHandshakeFailed;
    errdefer bssl.SSL_CTX_free(ctx);
    if (c.ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0) return error.TlsHandshakeFailed;
    try tls.configureVerify(bssl, allocator, ctx, opts);
    return ctx;
}

pub fn init(allocator: std.mem.Allocator, opts: *const Options, server: Server, alpn: []const u8, conn_ref: *c.ngtcp2_crypto_conn_ref) !*SSL {
    var new_ctx: ?*SSL_CTX = null;
    errdefer if (new_ctx) |ctx| bssl.SSL_CTX_free(ctx);

    const ssl = ssl: {
        cached_mutex.lockUncancelable(std.Options.debug_io);
        var locked = true;
        defer if (locked) cached_mutex.unlock(std.Options.debug_io);

        var active_ctx = findCachedCtx(opts);
        if (active_ctx == null) {
            locked = false;
            cached_mutex.unlock(std.Options.debug_io);
            new_ctx = try createCtx(allocator, opts);
            cached_mutex.lockUncancelable(std.Options.debug_io);
            locked = true;
            active_ctx = findCachedCtx(opts);
            if (active_ctx == null) {
                try insertCachedCtx(new_ctx.?, opts);
                active_ctx = new_ctx.?;
                new_ctx = null;
            }
        }
        if (new_ctx) |ctx| {
            bssl.SSL_CTX_free(ctx);
            new_ctx = null;
        }
        break :ssl bssl.SSL_new(active_ctx.?) orelse return error.TlsHandshakeFailed;
    };
    errdefer bssl.SSL_free(ssl);
    bssl.SSL_set_connect_state(ssl);
    if (bssl.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len) != 0) return error.TlsHandshakeFailed;
    try tls.configurePeer(bssl, allocator, ssl, opts.tls_server_name orelse server.host, opts.insecure);
    _ = bssl.SSL_set_app_data(ssl, conn_ref);
    return ssl;
}

pub fn requireSelectedAlpn(ssl: *SSL, expected: []const u8) !void {
    var data: ?[*]const u8 = null;
    var len: c_uint = 0;
    bssl.SSL_get0_alpn_selected(ssl, &data, &len);
    if (data == null or !std.mem.eql(u8, data.?[0..len], expected)) return error.AlpnNotNegotiated;
}
