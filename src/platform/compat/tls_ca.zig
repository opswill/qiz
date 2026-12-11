// Platform-specific TLS CA bundle and certificate store discovery.
const std = @import("std");
const builtin = @import("builtin");
const bssl = @import("../bindings/boringssl.zig");

pub const DefaultVerifyPathsFn = *const fn (?*anyopaque) callconv(.c) c_int;
pub const LoadVerifyLocationsFn = *const fn (?*anyopaque, ?[*:0]const u8, ?[*:0]const u8) callconv(.c) c_int;
pub const AddDerCertificateFn = *const fn (?*anyopaque, []const u8) anyerror!void;

pub const Loader = struct {
    default_paths: ?DefaultVerifyPathsFn = null,
    load_locations: LoadVerifyLocationsFn,
    add_der_certificate: ?AddDerCertificateFn = null,
};

pub fn loadSystem(ctx: ?*anyopaque, loader: Loader) !void {
    // Respect explicit OpenSSL/BoringSSL environment overrides on all platforms.
    // Pass paths explicitly to load_locations so invalid overrides fail fast
    // rather than silently succeeding via BoringSSL's always-1 default_paths.
    const env_file = nonEmptyEnv("SSL_CERT_FILE");
    const env_dir = nonEmptyEnv("SSL_CERT_DIR");
    if (env_file != null or env_dir != null) {
        if (loader.load_locations(ctx, env_file, env_dir) == 1) return;
        bssl.ERR_clear_error();
        return error.CertificateBundleLoadFailure;
    }

    if (builtin.target.os.tag == .windows) {
        if (loader.add_der_certificate) |add| {
            if (loadWindowsRootStore(ctx, add)) return else |_| {}
        }
        return error.CertificateBundleLoadFailure;
    }

    // BoringSSL's SSL_CTX_set_default_verify_paths always returns 1 even when
    // the compiled-in OPENSSLDIR has no certificates. Probe real platform
    // bundles and non-empty directories directly and fail if none load.
    for (bundlePaths()) |path| {
        if (loader.load_locations(ctx, path.ptr, null) == 1) return;
        bssl.ERR_clear_error();
    }
    for (directoryPaths()) |path| {
        if (!dirHasEntries(path)) continue;
        if (loader.load_locations(ctx, null, path.ptr) == 1) return;
        bssl.ERR_clear_error();
    }
    return error.CertificateBundleLoadFailure;
}

fn nonEmptyEnv(name: [:0]const u8) ?[*:0]const u8 {
    if (std.c.getenv(name.ptr)) |val| {
        if (val[0] != 0) return val;
    }
    return null;
}

fn dirHasEntries(path: [:0]const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(std.Options.debug_io, path, .{ .iterate = true }) catch return false;
    defer dir.close(std.Options.debug_io);
    var it = dir.iterate();
    const first = it.next(std.Options.debug_io) catch return false;
    return first != null;
}

fn bundlePaths() []const [:0]const u8 {
    return switch (builtin.target.os.tag) {
        .linux => &linux_bundles,
        .macos => &macos_bundles,
        .freebsd, .openbsd, .netbsd, .dragonfly => &bsd_bundles,
        else => &empty_paths,
    };
}

fn directoryPaths() []const [:0]const u8 {
    return switch (builtin.target.os.tag) {
        .linux => &linux_dirs,
        .freebsd, .openbsd, .netbsd, .dragonfly => &bsd_dirs,
        else => &empty_paths,
    };
}

const empty_paths = [_][:0]const u8{};

const linux_bundles = [_][:0]const u8{
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
};

const linux_dirs = [_][:0]const u8{
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
};

const macos_bundles = [_][:0]const u8{
    "/etc/ssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/usr/local/etc/openssl@3/cert.pem",
};

const bsd_bundles = [_][:0]const u8{
    "/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
};

const bsd_dirs = [_][:0]const u8{
    "/etc/ssl/certs",
};

fn loadWindowsRootStore(ctx: ?*anyopaque, add: AddDerCertificateFn) !void {
    const store = win.CertOpenSystemStoreA(0, "ROOT") orelse return error.CertificateBundleLoadFailure;
    defer _ = win.CertCloseStore(store, 0);

    var loaded: usize = 0;
    var cert: ?*const win.CERT_CONTEXT = null;
    while (true) {
        cert = win.CertEnumCertificatesInStore(store, cert);
        const current = cert orelse break;
        if ((current.dwCertEncodingType & win.X509_ASN_ENCODING) == 0 or current.cbCertEncoded == 0) continue;
        add(ctx, current.pbCertEncoded[0..current.cbCertEncoded]) catch {
            bssl.ERR_clear_error();
            continue;
        };
        loaded += 1;
    }
    if (loaded == 0) return error.CertificateBundleLoadFailure;
}

const win = struct {
    const HCERTSTORE = ?*opaque {};
    const X509_ASN_ENCODING: u32 = 0x00000001;

    const CERT_CONTEXT = extern struct {
        dwCertEncodingType: u32,
        pbCertEncoded: [*]const u8,
        cbCertEncoded: u32,
        pCertInfo: ?*anyopaque,
        hCertStore: HCERTSTORE,
    };

    extern "crypt32" fn CertOpenSystemStoreA(hProv: usize, szSubsystemProtocol: [*:0]const u8) callconv(.winapi) HCERTSTORE;
    extern "crypt32" fn CertEnumCertificatesInStore(hCertStore: HCERTSTORE, pPrevCertContext: ?*const CERT_CONTEXT) callconv(.winapi) ?*const CERT_CONTEXT;
    extern "crypt32" fn CertCloseStore(hCertStore: HCERTSTORE, dwFlags: u32) callconv(.winapi) c_int;
};
