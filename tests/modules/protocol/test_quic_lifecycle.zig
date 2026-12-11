// QUIC initialization error-path and allocation-failure regression tests.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

test "QUIC windowed queries time out while waiting for initial stream credit" {
    var server: fake_dns.FakeUdpBenchDns = .{ .drop_every_n = 1 };
    try server.init();
    defer server.deinit();
    for ([_]qiz.options.Protocol{ .doq, .doh }) |protocol| {
        var opts: qiz.options.Options = .{
            .name = "example.com",
            .protocol = protocol,
            .http_version = .http3,
            .http_version_set = true,
            .insecure = true,
            .retries = 0,
            .timeout_ms = 40,
        };
        defer opts.deinit(std.testing.allocator);
        const target: qiz.options.Server = .{ .original = "localhost", .host = "127.0.0.1", .port = server.port };
        const packet = try qiz.query.build(std.testing.allocator, &opts);
        defer std.testing.allocator.free(packet);
        var conn = if (protocol == .doq)
            try qiz.quic.Connection.initDoq(std.testing.allocator, &opts, target)
        else
            try qiz.quic.Connection.initDoh3(std.testing.allocator, &opts, target);
        defer conn.deinit();
        const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
        const result = if (protocol == .doq)
            conn.queryDoqManyWindowed(std.testing.allocator, &opts, &.{ packet, packet }, 1)
        else
            conn.queryDoh3ManyWindowed(std.testing.allocator, &opts, target, &.{ packet, packet }, 1);
        try std.testing.expectError(error.Timeout, result);
        const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
        try std.testing.expect(elapsed_ms >= 40);
        try std.testing.expect(elapsed_ms < 500);
    }
}

test "QUIC initialization failure cleans up each resource once" {
    for ([_]qiz.options.Protocol{ .doq, .doh }) |protocol| {
        var opts: qiz.options.Options = .{
            .protocol = protocol,
            .http_version = .http3,
            .http_version_set = true,
            .tls_ca_file = "/qiz-nonexistent-ca-bundle.pem",
            .retries = 0,
        };
        defer opts.deinit(std.testing.allocator);
        try opts.servers.append(std.testing.allocator, .{ .original = "localhost", .host = "127.0.0.1", .port = 853 });
        try std.testing.checkAllAllocationFailures(std.testing.allocator, failInitialization, .{&opts});
    }
}

fn failInitialization(allocator: std.mem.Allocator, opts: *const qiz.options.Options) !void {
    var result = qiz.execute.query(std.testing.io, allocator, opts, &.{}) catch |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expectEqual(error.CertificateBundleLoadFailure, err);
        return;
    };
    result.deinit(allocator);
    return error.ExpectedInitializationFailure;
}
