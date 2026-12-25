// Single-handshake ALPN negotiation for DoH (selecting HTTP/2 or HTTP/1.1).
const std = @import("std");
const options = @import("../../options.zig");
const tcp = @import("../../transport/tcp.zig");
const tls = @import("../../transport/tls.zig");
const net = @import("../../platform/compat/net.zig");
const doh1 = @import("h1.zig");
const doh2 = @import("h2.zig");
const doh_request = @import("request.zig");
const diag_types = @import("../../query_diagnostics.zig");

const Options = options.Options;
const Server = options.Server;
const HttpVersion = options.HttpVersion;

pub const NegotiatedResponse = struct {
    response: []u8,
    http_version: HttpVersion,
    peer_ip: ?[]u8,
    diagnostics: diag_types.QueryDiagnostics,
};

/// Performs a lightweight TLS handshake advertising `h2,http/1.1` ALPN to detect
/// whether the DoH server negotiates HTTP/2 or HTTP/1.1.
pub fn probeAlpn(allocator: std.mem.Allocator, opts: *const Options, server: Server) !HttpVersion {
    const deadline = net.Deadline.init(opts.timeout_ms);
    const fd = try tcp.connectQuerySocketDeadline(
        server.host,
        server.port,
        opts.address_family,
        opts.bind_addr,
        0,
        opts.proxy,
        deadline,
    );
    defer net.close(fd);

    const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x02h2\x08http/1.1", deadline);
    defer tls.close(ssl);

    const alpn = tls.getSelectedAlpn(ssl);
    const is_h2 = if (alpn) |proto| std.mem.eql(u8, proto, "h2") else false;
    return if (is_h2) .http2 else .http1;
}

/// Performs a single TLS handshake advertising `h2,http/1.1` ALPN and executes
/// the DoH query over the negotiated HTTP version.
pub fn queryWithPeer(allocator: std.mem.Allocator, opts: *const Options, server: Server, packet: []const u8) !NegotiatedResponse {
    const deadline = net.Deadline.init(opts.timeout_ms);
    const t0 = net.monotonicNs();
    const fd = try tcp.connectQuerySocketDeadline(
        server.host,
        server.port,
        opts.address_family,
        opts.bind_addr,
        0,
        opts.proxy,
        deadline,
    );
    defer net.close(fd);
    const t1 = net.monotonicNs();
    const peer_ip = if (opts.proxy == null) net.peerAddr(allocator, fd) catch null else null;
    errdefer if (peer_ip) |ip| allocator.free(ip);

    const ssl = try tls.connectDeadline(allocator, opts, server.host, fd, "\x02h2\x08http/1.1", deadline);
    defer tls.close(ssl);
    const t2 = net.monotonicNs();

    const authority = try doh_request.authorityValue(allocator, opts, server);
    defer allocator.free(authority);

    var diagnostics: diag_types.QueryDiagnostics = .{};
    errdefer diagnostics.deinit(allocator);
    if (opts.verbose) diagnostics.tls = try tls.inspect(allocator, ssl);

    var http_info: diag_types.HttpInfo = .{};
    errdefer http_info.deinit(allocator);

    const alpn = tls.getSelectedAlpn(ssl);
    const is_h2 = if (alpn) |proto| std.mem.eql(u8, proto, "h2") else false;
    const response = if (is_h2)
        try doh2.requestOverTlsDeadline(allocator, opts, server, packet, fd, ssl, authority, deadline, if (opts.verbose) &http_info else null)
    else
        try doh1.requestOverTlsDeadline(allocator, opts, server, packet, fd, ssl, authority, deadline, if (opts.verbose) &http_info else null);
    const t3 = net.monotonicNs();
    if (opts.verbose) diagnostics.http = http_info;
    diagnostics.timing = .{
        .connect_ms = (t1 -| t0) / std.time.ns_per_ms,
        .tls_ms = (t2 -| t1) / std.time.ns_per_ms,
        .query_ms = (t3 -| t2) / std.time.ns_per_ms,
    };

    return .{
        .response = response,
        .http_version = if (is_h2) .http2 else .http1,
        .peer_ip = peer_ip,
        .diagnostics = diagnostics,
    };
}
