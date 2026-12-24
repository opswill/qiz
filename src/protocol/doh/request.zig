// Shared authority and request-path helpers for HTTPS and DoH protocol clients.
const std = @import("std");
const idn = @import("../../dns/idn.zig");
const Options = @import("../../options.zig").Options;
const Server = @import("../../options.zig").Server;

/// Builds the HTTP Host / :authority value for `host` and `port`, omitting the default HTTPS port 443.
pub fn authorityForHost(allocator: std.mem.Allocator, host: []const u8, port: u16) ![]u8 {
    if (std.mem.findScalar(u8, host, ':') != null) {
        if (port == 443) return allocator.print("[{s}]", .{host});
        return allocator.print("[{s}]:{d}", .{ host, port });
    }
    if (port == 443) return allocator.dupe(u8, host);
    return allocator.print("{s}:{d}", .{ host, port });
}

/// Builds the DoH Host / :authority value, honoring `--tls-server-name` consistently across H1/H2/H3.
pub fn authorityValue(allocator: std.mem.Allocator, opts: *const Options, server: Server) ![]u8 {
    const raw_host = opts.tls_server_name orelse server.host;
    const ascii = try idn.toAscii(allocator, raw_host);
    defer ascii.deinit(allocator);
    return authorityForHost(allocator, ascii.text, server.port);
}

/// Builds the :path header for a DoH request. When `get_packet` is non-null the
/// DNS query is base64url-encoded into a GET `dns=` query parameter.
pub fn requestPath(allocator: std.mem.Allocator, server: Server, get_packet: ?[]const u8) ![]u8 {
    const path = if (server.doh_path.len == 0) "/dns-query" else server.doh_path;
    if (get_packet) |packet| {
        const encoded_len = std.base64.url_safe_no_pad.Encoder.calcSize(packet.len);
        const encoded = try allocator.alloc(u8, encoded_len);
        defer allocator.free(encoded);
        _ = std.base64.url_safe_no_pad.Encoder.encode(encoded, packet);
        const sep: u8 = if (std.mem.findScalar(u8, path, '?') == null) '?' else '&';
        return allocator.print("{s}{c}dns={s}", .{ path, sep, encoded });
    }
    return allocator.dupe(u8, path);
}
