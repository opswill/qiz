// BoringSSL memory-BIO TLS server fixture and ephemeral certificate generator for integration tests.
const std = @import("std");
pub const c = @import("c_tls");
const net = @import("test_net");
const win_rwlock = @import("win_rwlock");
const io = std.testing.io;

comptime {
    _ = win_rwlock;
}

pub const AlpnMode = enum {
    h1_or_dot,
    h2,
    doq,
    h3,
};

pub const Fixture = struct {
    tmp: std.testing.TmpDir,
    ctx: *c.SSL_CTX,
    cert_path: [:0]u8,

    pub fn init(mode: AlpnMode) !Fixture {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const key = c.EVP_RSA_gen(2048) orelse return error.KeyGenerationFailed;
        defer c.EVP_PKEY_free(key);
        const cert = c.X509_new() orelse return error.CertificateFailed;
        defer c.X509_free(cert);
        try check(c.X509_set_version(cert, 2));
        try check(c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1));
        if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60) == null or
            c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 86400) == null) return error.CertificateFailed;
        try check(c.X509_set_pubkey(cert, key));
        const name = c.X509_get_subject_name(cert);
        try check(c.X509_NAME_add_entry_by_txt(name, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0));
        try check(c.X509_set_issuer_name(cert, name));
        const san = c.X509V3_EXT_nconf_nid(null, null, c.NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost") orelse return error.CertificateFailed;
        defer c.X509_EXTENSION_free(san);
        try check(c.X509_add_ext(cert, san, -1));
        if (c.X509_sign(cert, key, c.EVP_sha256()) <= 0) return error.CertificateFailed;
        const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.CertificateFailed;
        defer _ = c.BIO_free(bio);
        try check(c.PEM_write_bio_X509(bio, cert));
        var pem: [4096]u8 = undefined;
        const n = c.BIO_read(bio, &pem, pem.len);
        if (n <= 0) return error.CertificateFailed;
        try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = pem[0..@intCast(n)] });
        const cert_path = try tmp.dir.realPathFileAlloc(io, "cert.pem", std.testing.allocator);
        errdefer std.testing.allocator.free(cert_path);
        const ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.TlsContextFailed;
        errdefer c.SSL_CTX_free(ctx);
        try check(c.SSL_CTX_use_certificate(ctx, cert));
        try check(c.SSL_CTX_use_PrivateKey(ctx, key));
        if (mode == .doq or mode == .h3) {
            if (c.ngtcp2_crypto_boringssl_configure_server_context(ctx) != 0) return error.TlsContextFailed;
        }
        c.SSL_CTX_set_alpn_select_cb(ctx, switch (mode) {
            .h1_or_dot => selectAlpnH1OrDot,
            .h2 => selectAlpnH2,
            .doq => selectAlpnDoq,
            .h3 => selectAlpnH3,
        }, null);
        return .{ .tmp = tmp, .ctx = ctx, .cert_path = cert_path };
    }

    pub fn deinit(self: *Fixture) void {
        c.SSL_CTX_free(self.ctx);
        std.testing.allocator.free(self.cert_path);
        self.tmp.cleanup();
    }
};

fn selectAlpnH1OrDot(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, input: [*c]const u8, input_len: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    return selectFromList(out, out_len, input, input_len, &.{ "http/1.1", "dot" });
}

fn selectAlpnH2(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, input: [*c]const u8, input_len: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    return selectFromList(out, out_len, input, input_len, &.{"h2"});
}

fn selectAlpnDoq(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, input: [*c]const u8, input_len: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    return selectFromList(out, out_len, input, input_len, &.{"doq"});
}

fn selectAlpnH3(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, input: [*c]const u8, input_len: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    return selectFromList(out, out_len, input, input_len, &.{"h3"});
}

fn selectFromList(out: [*c][*c]const u8, out_len: [*c]u8, input: [*c]const u8, input_len: c_uint, allowed: []const []const u8) c_int {
    var pos: usize = 0;
    while (pos < input_len) {
        const len = input[pos];
        pos += 1;
        if (len == 0 or len > input_len - pos) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        const protocol = input[pos..][0..len];
        for (allowed) |candidate| {
            if (std.mem.eql(u8, protocol, candidate)) {
                out.* = protocol.ptr;
                out_len.* = len;
                return c.SSL_TLSEXT_ERR_OK;
            }
        }
        pos += len;
    }
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn check(result: c_int) !void {
    if (result != 1) return error.TlsFixtureFailed;
}

pub const Connection = struct {
    stream: std.Io.net.Stream,
    ssl: *c.SSL,
    deadline: std.Io.Timeout,

    pub fn accept(server: *std.Io.net.Server, ctx: *c.SSL_CTX) !Connection {
        const stream = try net.accept(server, 5000);
        errdefer stream.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.TlsContextFailed;
        errdefer c.SSL_free(ssl);
        // std.Io uses AFD handles on Windows, not Winsock descriptors.
        // Memory BIOs keep TLS independent of the platform socket representation.
        const input = c.BIO_new(c.BIO_s_mem()) orelse return error.TlsContextFailed;
        const output = c.BIO_new(c.BIO_s_mem()) orelse {
            _ = c.BIO_free(input);
            return error.TlsContextFailed;
        };
        c.SSL_set_bio(ssl, input, output);
        try check(c.BIO_set_mem_eof_return(input, -1));
        return .{ .stream = stream, .ssl = ssl, .deadline = net.timeout(5000).toDeadline(io) };
    }

    pub fn deinit(self: *Connection) void {
        c.SSL_free(self.ssl);
        self.stream.close(io);
    }

    pub fn handshake(self: *Connection) !void {
        while (true) {
            const rc = c.SSL_accept(self.ssl);
            if (rc == 1) return self.flush();
            try self.retry(rc);
        }
    }

    fn retry(self: *Connection, rc: c_int) !void {
        const err = c.SSL_get_error(self.ssl, rc);
        try self.flush();
        switch (err) {
            c.SSL_ERROR_WANT_READ => {
                var buffer: [16384]u8 = undefined;
                const n = try net.read(self.stream, &buffer, self.deadline);
                if (n == 0) return error.TlsIoFailed;
                if (c.BIO_write(c.SSL_get_rbio(self.ssl), &buffer, @intCast(n)) != n) return error.TlsIoFailed;
            },
            c.SSL_ERROR_WANT_WRITE => {},
            else => return error.TlsIoFailed,
        }
    }

    fn flush(self: *Connection) !void {
        const output = c.SSL_get_wbio(self.ssl);
        var buffer: [16384]u8 = undefined;
        while (c.BIO_ctrl_pending(output) != 0) {
            const n = c.BIO_read(output, &buffer, buffer.len);
            if (n <= 0) return error.TlsIoFailed;
            try net.writeAll(self.stream, buffer[0..@intCast(n)]);
        }
    }

    pub fn readSome(self: *Connection, buffer: []u8) !usize {
        while (true) {
            const rc = c.SSL_read(self.ssl, buffer.ptr, @intCast(buffer.len));
            if (rc > 0) return @intCast(rc);
            const err = c.SSL_get_error(self.ssl, rc);
            try self.flush();
            switch (err) {
                c.SSL_ERROR_ZERO_RETURN => return 0,
                c.SSL_ERROR_WANT_READ => {
                    var wire: [16384]u8 = undefined;
                    const n = try net.read(self.stream, &wire, self.deadline);
                    if (n == 0) return 0;
                    if (c.BIO_write(c.SSL_get_rbio(self.ssl), &wire, @intCast(n)) != n) return error.TlsIoFailed;
                },
                c.SSL_ERROR_WANT_WRITE => {},
                else => return error.TlsIoFailed,
            }
        }
    }

    pub fn readAll(self: *Connection, buffer: []u8) !void {
        var pos: usize = 0;
        while (pos < buffer.len) {
            const rc = c.SSL_read(self.ssl, buffer[pos..].ptr, @intCast(buffer.len - pos));
            if (rc > 0) pos += @intCast(rc) else try self.retry(rc);
        }
    }

    pub fn writeAll(self: *Connection, buffer: []const u8) !void {
        var pos: usize = 0;
        while (pos < buffer.len) {
            const rc = c.SSL_write(self.ssl, buffer[pos..].ptr, @intCast(buffer.len - pos));
            if (rc > 0) pos += @intCast(rc) else try self.retry(rc);
            try self.flush();
        }
    }

    pub fn closeNotify(self: *Connection) !void {
        while (true) {
            const rc = c.SSL_shutdown(self.ssl);
            // Zero means our close_notify was sent; the peer need not reply.
            if (rc >= 0) return self.flush();
            try self.retry(rc);
        }
    }
};
