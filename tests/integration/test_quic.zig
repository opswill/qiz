// Offline DoQ and DoH3 QUIC integration tests against the compiled qiz binary.
const std = @import("std");
const quic_fixture = @import("quic_fixture.zig");
const tls = @import("tls_fixture.zig");
const process = @import("host_io");
const binary = @import("test_paths").binary;

const io = std.testing.io;
const a = std.testing.allocator;

const QuicScenario = struct {
    client_mode: quic_fixture.Mode,
    bench: bool = false,
    get_method: bool = false,
    doh_headers: []const []const u8 = &.{},
    expected_headers: []const quic_fixture.ExpectedHeader = &.{},
    server_name: ?[]const u8 = null,
    expect_error: ?[]const u8 = null,
    count: usize = 1,
    concurrency: usize = 1,
    connections: usize = 1,
};

fn runQuic(fixture: *tls.Fixture, server_mode: quic_fixture.Mode, s: QuicScenario) !void {
    var server = try quic_fixture.Server.init(fixture, server_mode);
    defer server.deinit();
    server.expected_headers = s.expected_headers;

    const endpoint = switch (s.client_mode) {
        .doq => try a.print("@quic://127.0.0.1:{d}", .{server.port}),
        .h3 => try a.print("@https://127.0.0.1:{d}/dns-query", .{server.port}),
    };
    defer a.free(endpoint);
    const count_arg = try a.print("--count={d}", .{s.count});
    defer a.free(count_arg);
    const concurrency_arg = try a.print("--concurrency={d}", .{s.concurrency});
    defer a.free(concurrency_arg);
    const connections_arg = try a.print("--connections={d}", .{s.connections});
    defer a.free(connections_arg);

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(a);
    try args.append(a, binary);
    if (s.bench) try args.append(a, "bench");
    try args.appendSlice(a, &.{ endpoint, "example.com", "--tls-ca-file", fixture.cert_path, "--retries=0", "--timeout=3000ms" });
    if (s.client_mode == .h3) try args.append(a, "--http3");
    if (s.get_method) try args.appendSlice(a, &.{ "--doh-method", "get" });
    for (s.doh_headers) |hdr| try args.appendSlice(a, &.{ "--doh-header", hdr });
    if (s.server_name) |name| try args.appendSlice(a, &.{ "--tls-server-name", name });
    if (s.bench) {
        try args.appendSlice(a, &.{ count_arg, concurrency_arg, connections_arg, "--json" });
    } else {
        try args.append(a, "--verbose");
    }

    const thread = try std.Thread.spawn(.{}, quic_fixture.Server.run, .{&server});
    var joined = false;
    defer if (!joined) {
        server.stop.store(true, .release);
        thread.join();
    };

    const result = try process.capture(a, io, .{
        .argv = args.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);

    server.stop.store(true, .release);
    thread.join();
    joined = true;

    if (server.failure) |err| {
        std.debug.print("QUIC fixture: {s}\n{s}{s}\n", .{ @errorName(err), result.stdout, result.stderr });
        return err;
    }

    if (s.expect_error) |expected| {
        try std.testing.expect(!process.succeeded(result.term));
        const combined_match = std.mem.find(u8, result.stdout, expected) != null or std.mem.find(u8, result.stderr, expected) != null;
        if (!combined_match) {
            std.debug.print("expected error `{s}` in:\nSTDOUT:\n{s}\nSTDERR:\n{s}\n", .{ expected, result.stdout, result.stderr });
        }
        try std.testing.expect(combined_match);
        return;
    }

    if (!process.succeeded(result.term)) std.debug.print("{s}{s}\n", .{ result.stdout, result.stderr });
    try process.check(result.term, args.items);
    if (s.bench) {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, result.stdout, .{});
        defer parsed.deinit();
        const stats = parsed.value.object.get("bench").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(s.count)), stats.get("total").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(s.count)), stats.get("success").?.integer);
        try std.testing.expectEqual(@as(i64, 0), stats.get("failed").?.integer);
        try std.testing.expectEqual(s.count, server.served.load(.acquire));
        try std.testing.expectEqual(s.connections, server.connections.load(.acquire));
    } else {
        try std.testing.expect(std.mem.find(u8, result.stdout, "Resolved IP: 127.0.0.1") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS version: TLSv1.3") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cipher: ") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cert subject: ") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "QUIC/TLS handshake: ") != null);
        if (s.client_mode == .doq) {
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS ALPN: doq") != null);
        } else {
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS ALPN: h3") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "HTTP status: 200") != null);
        }
        if (s.client_mode == .doq) {
            try std.testing.expect(std.mem.find(u8, result.stdout, "Protocol: DoQ") != null);
        } else {
            try std.testing.expect(std.mem.find(u8, result.stdout, "HTTP version: DoH3") != null);
            if (s.doh_headers.len != 0) {
                const expected_hdr_count = try a.print("DoH custom headers: {d}\n", .{s.doh_headers.len});
                defer a.free(expected_hdr_count);
                try std.testing.expect(std.mem.find(u8, result.stdout, expected_hdr_count) != null);
                try std.testing.expect(std.mem.find(u8, result.stdout, "Bearer tok-") == null);
            }
        }
        try std.testing.expectEqual(@as(usize, 1), server.served.load(.acquire));
    }
}

test "DoQ single queries, cert identities, ALPN mismatch, and multiplexed bench" {
    var doq_fixture = try tls.Fixture.init(.doq);
    defer doq_fixture.deinit();

    // Direct IP SAN verification and explicit SNI verification.
    try runQuic(&doq_fixture, .doq, .{ .client_mode = .doq });
    try runQuic(&doq_fixture, .doq, .{ .client_mode = .doq, .server_name = "localhost" });
    try runQuic(&doq_fixture, .doq, .{ .client_mode = .doq, .server_name = "wrong.example", .expect_error = "TlsHandshakeFailed" });

    // Single-connection and multi-connection sliding-window DoQ bench.
    try runQuic(&doq_fixture, .doq, .{ .client_mode = .doq, .bench = true, .count = 48, .concurrency = 16, .connections = 1 });
    try runQuic(&doq_fixture, .doq, .{ .client_mode = .doq, .bench = true, .count = 64, .concurrency = 24, .connections = 2 });

    // DoQ client connecting to an H3-only server must report AlpnNotNegotiated via RFC 9001 CRYPTO_ERROR alert 120.
    var h3_fixture = try tls.Fixture.init(.h3);
    defer h3_fixture.deinit();
    try runQuic(&h3_fixture, .h3, .{ .client_mode = .doq, .expect_error = "AlpnNotNegotiated" });
}

test "DoH3 POST/GET queries, cert identity rejection, and multiplexed bench" {
    var h3_fixture = try tls.Fixture.init(.h3);
    defer h3_fixture.deinit();

    try runQuic(&h3_fixture, .h3, .{
        .client_mode = .h3,
        .get_method = false,
        .doh_headers = &.{ "Authorization: Bearer tok-h3-post", "X-Trace-H3: 7" },
        .expected_headers = &.{
            .{ .name = "authorization", .value = "Bearer tok-h3-post" },
            .{ .name = "x-trace-h3", .value = "7" },
        },
    });
    try runQuic(&h3_fixture, .h3, .{
        .client_mode = .h3,
        .get_method = true,
        .doh_headers = &.{ "X-Custom-H3-Get: ok", "X-Empty:" },
        .expected_headers = &.{
            .{ .name = "x-custom-h3-get", .value = "ok" },
            .{ .name = "x-empty", .value = "" },
        },
    });
    try runQuic(&h3_fixture, .h3, .{ .client_mode = .h3, .server_name = "wrong.example", .expect_error = "TlsHandshakeFailed" });

    // Single-connection POST/GET and multi-connection sliding-window DoH3 bench.
    try runQuic(&h3_fixture, .h3, .{
        .client_mode = .h3,
        .bench = true,
        .count = 48,
        .concurrency = 16,
        .connections = 1,
        .doh_headers = &.{"X-Bench-H3: yes"},
        .expected_headers = &.{.{ .name = "x-bench-h3", .value = "yes" }},
    });
    try runQuic(&h3_fixture, .h3, .{ .client_mode = .h3, .bench = true, .get_method = true, .count = 32, .concurrency = 16, .connections = 1 });
    try runQuic(&h3_fixture, .h3, .{ .client_mode = .h3, .bench = true, .count = 64, .concurrency = 24, .connections = 2 });
}
