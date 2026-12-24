// BoringSSL TLS transport setup and stream I/O helpers.
const std = @import("std");
const Options = @import("../options.zig").Options;
const bssl = @import("../platform/bindings/boringssl.zig");
const net = @import("../platform/compat/net.zig");
const tls_ca = @import("../platform/compat/tls_ca.zig");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const diag_types = @import("../query_diagnostics.zig");

pub const SSL = bssl.SSL;
const SSL_CTX = bssl.SSL_CTX;

/// A shareable TLS client context. Create once per (insecure, ca_file, alpn) combination
/// and reuse across connections to avoid redundant CA loading and SSL_CTX construction.
pub const Ctx = struct {
    ctx: *SSL_CTX,

    pub fn init(allocator: std.mem.Allocator, opts: *const Options, alpn: ?[]const u8) !Ctx {
        const ctx = bssl.SSL_CTX_new(bssl.TLS_method()) orelse return error.TlsHandshakeFailed;
        errdefer bssl.SSL_CTX_free(ctx);

        if (alpn) |wire| {
            if (bssl.SSL_CTX_set_alpn_protos(ctx, wire.ptr, wire.len) != 0) return error.TlsHandshakeFailed;
        }
        try configureVerify(bssl, allocator, ctx, opts);
        return .{ .ctx = ctx };
    }

    pub fn deinit(self: *Ctx) void {
        bssl.SSL_CTX_free(self.ctx);
        self.ctx = undefined;
    }
};

/// Configures peer verification and CA trust store for either TCP TLS or QUIC BoringSSL contexts.
pub fn configureVerify(comptime api: type, allocator: std.mem.Allocator, ctx: *api.SSL_CTX, opts: *const Options) !void {
    if (opts.insecure) {
        api.SSL_CTX_set_verify(ctx, api.SSL_VERIFY_NONE, null);
        return;
    }
    api.SSL_CTX_set_verify(ctx, api.SSL_VERIFY_PEER, null);
    if (opts.tls_ca_file) |ca_file| {
        const ca_file_z = try allocator.dupeSentinel(u8, ca_file, 0);
        defer allocator.free(ca_file_z);
        if (api.SSL_CTX_load_verify_locations(ctx, ca_file_z.ptr, null) != 1) {
            api.ERR_clear_error();
            return error.CertificateBundleLoadFailure;
        }
        return;
    }
    const Adapters = struct {
        fn loadLocations(raw_ctx: ?*anyopaque, ca_file: ?[*:0]const u8, ca_path: ?[*:0]const u8) callconv(.c) c_int {
            const typed: ?*api.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
            return api.SSL_CTX_load_verify_locations(typed, ca_file, ca_path);
        }

        fn addDer(raw_ctx: ?*anyopaque, der: []const u8) !void {
            const typed: ?*api.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
            const store = api.SSL_CTX_get_cert_store(typed) orelse return error.CertificateBundleLoadFailure;
            var input: ?[*]const u8 = der.ptr;
            const cert = api.d2i_X509(null, &input, @intCast(der.len)) orelse return error.CertificateBundleLoadFailure;
            defer api.X509_free(cert);
            if (api.X509_STORE_add_cert(store, cert) != 1) return error.CertificateBundleLoadFailure;
        }
    };
    try tls_ca.loadSystem(ctx, .{
        .load_locations = Adapters.loadLocations,
        .add_der_certificate = Adapters.addDer,
    });
}

/// Fixed-size LRU cache of SSL_CTX instances keyed by (insecure, ca_file, alpn)
/// so concurrent DoT, DoH1, DoH2, and RDAP connections never thrash CA bundle loads.
const CacheEntry = struct {
    ctx: ?*SSL_CTX = null,
    insecure: bool = false,
    ca_file: ?[]u8 = null,
    alpn: ?[]u8 = null,
    last_used: u64 = 0,

    fn matches(self: *const CacheEntry, opts: *const Options, alpn: ?[]const u8) bool {
        if (self.ctx == null) return false;
        if (self.insecure != opts.insecure) return false;
        if (!optSliceEql(self.ca_file, opts.tls_ca_file)) return false;
        return optSliceEql(self.alpn, alpn);
    }

    fn clear(self: *CacheEntry) void {
        // SSL objects hold internal references to their SSL_CTX, so freeing an evicted
        // context is safe even while active handshakes/streams use it.
        if (self.ctx) |old| bssl.SSL_CTX_free(old);
        if (self.ca_file) |value| cache_allocator.free(value);
        if (self.alpn) |value| cache_allocator.free(value);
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

fn findCachedCtx(opts: *const Options, alpn: ?[]const u8) ?*SSL_CTX {
    for (&ctx_cache) |*entry| {
        if (entry.matches(opts, alpn)) {
            ctx_cache_tick +%= 1;
            entry.last_used = ctx_cache_tick;
            return entry.ctx.?;
        }
    }
    return null;
}

fn insertCachedCtx(ctx: *SSL_CTX, opts: *const Options, alpn: ?[]const u8) !void {
    const ca_file = if (opts.tls_ca_file) |value| try cache_allocator.dupe(u8, value) else null;
    errdefer if (ca_file) |value| cache_allocator.free(value);
    const alpn_copy = if (alpn) |value| try cache_allocator.dupe(u8, value) else null;
    errdefer if (alpn_copy) |value| cache_allocator.free(value);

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
        .alpn = alpn_copy,
        .last_used = ctx_cache_tick,
    };
}

/// Connect with SSL_CTX caching. The first call with a given (insecure, ca_file, alpn)
/// combination creates the SSL_CTX; subsequent calls with the same configuration reuse it.
pub fn connectDeadline(allocator: std.mem.Allocator, opts: *const Options, host: []const u8, fd: net.Socket, alpn: ?[]const u8, deadline: net.Deadline) !*SSL {
    var new_ctx: ?*SSL_CTX = null;
    errdefer if (new_ctx) |ctx| bssl.SSL_CTX_free(ctx);

    const ssl = ssl: {
        cached_mutex.lockUncancelable(std.Options.debug_io);
        var locked = true;
        defer if (locked) cached_mutex.unlock(std.Options.debug_io);

        var active_ctx = findCachedCtx(opts, alpn);
        if (active_ctx == null) {
            locked = false;
            cached_mutex.unlock(std.Options.debug_io);
            const ctx = try Ctx.init(allocator, opts, alpn);
            new_ctx = ctx.ctx;
            cached_mutex.lockUncancelable(std.Options.debug_io);
            locked = true;
            active_ctx = findCachedCtx(opts, alpn);
            if (active_ctx == null) {
                try insertCachedCtx(new_ctx.?, opts, alpn);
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
    try net.setNonblocking(fd);
    bssl.SSL_set_connect_state(ssl);
    try setFd(ssl, fd);
    try configurePeer(bssl, allocator, ssl, opts.tls_server_name orelse host, opts.insecure);

    while (true) {
        const rc = bssl.SSL_connect(ssl);
        if (rc == 1) return ssl;
        switch (bssl.SSL_get_error(ssl, rc)) {
            bssl.SSL_ERROR_WANT_READ => try net.waitReadableDeadline(fd, deadline),
            bssl.SSL_ERROR_WANT_WRITE => try net.waitWritableDeadline(fd, deadline),
            else => return error.TlsHandshakeFailed,
        }
    }
}

pub fn configurePeer(comptime api: type, allocator: std.mem.Allocator, ssl: *api.SSL, raw_name: []const u8, insecure: bool) !void {
    const ip = dns.ip_literal.parse(raw_name) catch null;
    if (ip != null) {
        if (!insecure) {
            const name_z = try allocator.dupeSentinel(u8, raw_name, 0);
            defer allocator.free(name_z);
            const param = api.SSL_get0_param(ssl) orelse return error.TlsHandshakeFailed;
            if (api.X509_VERIFY_PARAM_set1_ip_asc(param, name_z.ptr) != 1) return error.TlsHandshakeFailed;
        }
        return;
    }
    // RFC 6066 §3 forbids trailing root dots and requires ASCII (Punycode) in TLS SNI hostnames.
    const ascii = try idn.toAscii(allocator, raw_name);
    defer ascii.deinit(allocator);
    const name = if (ascii.text.len > 1 and ascii.text[ascii.text.len - 1] == '.') ascii.text[0 .. ascii.text.len - 1] else ascii.text;
    const name_z = try allocator.dupeSentinel(u8, name, 0);
    defer allocator.free(name_z);
    if (api.SSL_set_tlsext_host_name(ssl, name_z.ptr) != 1) return error.TlsHandshakeFailed;
    if (!insecure) {
        api.SSL_set_hostflags(ssl, api.X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (api.SSL_set1_host(ssl, name_z.ptr) != 1) return error.TlsHandshakeFailed;
    }
}

pub fn close(ssl: *SSL) void {
    // Best-effort non-blocking close_notify before releasing the SSL handle.
    _ = bssl.SSL_shutdown(ssl);
    bssl.SSL_free(ssl);
}

pub fn requireSelectedAlpn(ssl: *SSL, expected: []const u8) !void {
    const selected = getSelectedAlpn(ssl) orelse return error.AlpnNotNegotiated;
    if (!std.mem.eql(u8, selected, expected)) return error.AlpnNotNegotiated;
}

pub fn getSelectedAlpn(ssl: *SSL) ?[]const u8 {
    var data: ?[*]const u8 = null;
    var len: c_uint = 0;
    bssl.SSL_get0_alpn_selected(ssl, &data, &len);
    if (data) |d| return d[0..len];
    return null;
}

pub fn inspect(allocator: std.mem.Allocator, ssl: *SSL) !diag_types.TlsInfo {
    return inspectConnection(bssl, allocator, ssl);
}

pub fn inspectConnection(comptime api: type, allocator: std.mem.Allocator, ssl: *api.SSL) !diag_types.TlsInfo {
    var info: diag_types.TlsInfo = .{};
    errdefer info.deinit(allocator);

    if (tlsVersionName(api.SSL_version(ssl))) |ver| {
        info.version = try allocator.dupe(u8, ver);
    }
    if (api.SSL_get_current_cipher(ssl)) |cipher| {
        if (api.SSL_CIPHER_standard_name(cipher)) |name_z| {
            const name = std.mem.span(name_z);
            if (name.len != 0) info.cipher = try allocator.dupe(u8, name);
        }
    }
    var alpn_ptr: ?[*]const u8 = null;
    var alpn_len: c_uint = 0;
    api.SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
    if (alpn_ptr) |ptr| {
        if (alpn_len != 0) info.alpn = try allocator.dupe(u8, ptr[0..alpn_len]);
    }

    if (api.SSL_get_peer_certificate(ssl)) |cert| {
        defer api.X509_free(cert);
        if (api.X509_get_subject_name(cert)) |subject| {
            info.cert_subject = try dupeX509Name(api, allocator, subject);
        }
        if (api.X509_get_issuer_name(cert)) |issuer| {
            info.cert_issuer = try dupeX509Name(api, allocator, issuer);
        }
        if (api.X509_get0_notAfter(cert)) |not_after| {
            info.cert_not_after = try printAsn1Time(api, allocator, not_after);
        }
        const san_idx = api.X509_get_ext_by_NID(cert, api.NID_subject_alt_name, -1);
        if (san_idx >= 0) {
            if (api.X509_get_ext(cert, san_idx)) |ext| {
                info.cert_san = try printX509Ext(api, allocator, ext);
            }
        }
    }
    return info;
}

fn tlsVersionName(ver: c_int) ?[]const u8 {
    return switch (ver) {
        bssl.TLS1_VERSION => "TLSv1",
        bssl.TLS1_1_VERSION => "TLSv1.1",
        bssl.TLS1_2_VERSION => "TLSv1.2",
        bssl.TLS1_3_VERSION => "TLSv1.3",
        else => null,
    };
}

fn dupeX509Name(comptime api: type, allocator: std.mem.Allocator, name: *api.X509_NAME) !?[]u8 {
    const bio = api.BIO_new(api.BIO_s_mem()) orelse return null;
    defer _ = api.BIO_free(bio);
    if (api.X509_NAME_print_ex(bio, name, 0, api.XN_FLAG_READABLE_UTF8) < 0) return null;
    return dupeBioTrimmed(api, allocator, bio);
}

fn printAsn1Time(comptime api: type, allocator: std.mem.Allocator, time: *const api.ASN1_TIME) !?[]u8 {
    const bio = api.BIO_new(api.BIO_s_mem()) orelse return null;
    defer _ = api.BIO_free(bio);
    if (api.ASN1_TIME_print(bio, time) != 1) return null;
    var ptr: ?[*]const u8 = null;
    var len: usize = 0;
    if (api.BIO_mem_contents(bio, &ptr, &len) != 1 or ptr == null or len == 0) return null;
    const raw = std.mem.trim(u8, ptr.?[0..len], " \t\r\n");
    if (raw.len == 0) return null;
    return try formatReadableCertTime(allocator, raw);
}

/// Converts OpenSSL/BoringSSL `ASN1_TIME_print` output (`Jan  2 12:41:15 2027 GMT`)
/// into `2027-01-02 12:41:15 UTC`, falling back to the raw string if unexpected.
fn formatReadableCertTime(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var tokens = std.mem.tokenizeScalar(u8, raw, ' ');
    const mon_str = tokens.next() orelse return allocator.dupe(u8, raw);
    const day_str = tokens.next() orelse return allocator.dupe(u8, raw);
    const hms_str = tokens.next() orelse return allocator.dupe(u8, raw);
    const year_str = tokens.next() orelse return allocator.dupe(u8, raw);
    const tz_str = tokens.next() orelse return allocator.dupe(u8, raw);
    if (tokens.next() != null) return allocator.dupe(u8, raw);

    const month = parseMonthAbbrev(mon_str) orelse return allocator.dupe(u8, raw);
    const day = std.fmt.parseInt(u8, day_str, 10) catch return allocator.dupe(u8, raw);
    if (day == 0 or day > 31 or hms_str.len != 8 or year_str.len != 4) return allocator.dupe(u8, raw);
    const tz = if (std.mem.eql(u8, tz_str, "GMT")) "UTC" else tz_str;
    return allocator.print("{s}-{d:0>2}-{d:0>2} {s} {s}", .{ year_str, month, day, hms_str, tz });
}

fn parseMonthAbbrev(mon: []const u8) ?u8 {
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    for (months, 1..) |name, idx| {
        if (std.mem.eql(u8, mon, name)) return @intCast(idx);
    }
    return null;
}

fn printX509Ext(comptime api: type, allocator: std.mem.Allocator, ext: *const api.X509_EXTENSION) !?[]u8 {
    const bio = api.BIO_new(api.BIO_s_mem()) orelse return null;
    defer _ = api.BIO_free(bio);
    if (api.X509V3_EXT_print(bio, ext, 0, 0) != 1) return null;
    return dupeBioTrimmed(api, allocator, bio);
}

fn dupeBioTrimmed(comptime api: type, allocator: std.mem.Allocator, bio: *api.BIO) !?[]u8 {
    var ptr: ?[*]const u8 = null;
    var len: usize = 0;
    if (api.BIO_mem_contents(bio, &ptr, &len) != 1 or ptr == null or len == 0) return null;
    const text = std.mem.trim(u8, ptr.?[0..len], " \t\r\n");
    if (text.len == 0) return null;
    return try allocator.dupe(u8, text);
}

/// Retrying WantRead/WantWrite requires the same plaintext and length.
pub fn writeNonblocking(ssl: *SSL, buf: []const u8) !usize {
    if (buf.len == 0) return 0;
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    const rc = bssl.SSL_write(ssl, buf.ptr, chunk);
    if (rc > 0) return @intCast(rc);
    switch (bssl.SSL_get_error(ssl, rc)) {
        bssl.SSL_ERROR_WANT_READ => return error.WantRead,
        bssl.SSL_ERROR_WANT_WRITE => return error.WantWrite,
        else => return error.SendFailed,
    }
}

/// Returns plaintext, clean EOF, or the readiness direction needed to continue.
pub fn readNonblocking(ssl: *SSL, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    const rc = bssl.SSL_read(ssl, buf.ptr, chunk);
    if (rc > 0) return @intCast(rc);
    switch (bssl.SSL_get_error(ssl, rc)) {
        bssl.SSL_ERROR_ZERO_RETURN => return 0,
        bssl.SSL_ERROR_WANT_READ => return error.WantRead,
        bssl.SSL_ERROR_WANT_WRITE => return error.WantWrite,
        else => return error.RecvFailed,
    }
}

pub fn readWaitDeadline(fd: net.Socket, ssl: *SSL, deadline: net.Deadline, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    const chunk: c_int = @intCast(@min(buf.len, @as(usize, std.math.maxInt(c_int))));
    while (true) {
        const rc = bssl.SSL_read(ssl, buf.ptr, chunk);
        if (rc > 0) return @intCast(rc);
        switch (bssl.SSL_get_error(ssl, rc)) {
            bssl.SSL_ERROR_ZERO_RETURN => return 0,
            bssl.SSL_ERROR_WANT_READ => try net.waitReadableDeadline(fd, deadline),
            bssl.SSL_ERROR_WANT_WRITE => try net.waitWritableDeadline(fd, deadline),
            else => return error.RecvFailed,
        }
    }
}

pub fn writeAllDeadline(fd: net.Socket, ssl: *SSL, deadline: net.Deadline, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const chunk: c_int = @intCast(@min(bytes.len - off, @as(usize, std.math.maxInt(c_int))));
        const rc = bssl.SSL_write(ssl, bytes[off..].ptr, chunk);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        switch (bssl.SSL_get_error(ssl, rc)) {
            bssl.SSL_ERROR_WANT_READ => try net.waitReadableDeadline(fd, deadline),
            bssl.SSL_ERROR_WANT_WRITE => try net.waitWritableDeadline(fd, deadline),
            else => return error.SendFailed,
        }
    }
}

pub fn readExactDeadline(fd: net.Socket, ssl: *SSL, deadline: net.Deadline, out: []u8) !void {
    var off: usize = 0;
    while (off < out.len) {
        const n = try readWaitDeadline(fd, ssl, deadline, out[off..]);
        if (n == 0) return error.ConnectionClosed;
        off += n;
    }
}

fn setFd(ssl: *SSL, fd: net.Socket) !void {
    if (bssl.SSL_set_fd(ssl, try net.toCInt(fd)) != 1) return error.TlsHandshakeFailed;
}
