// Cross-platform compatibility tests for io_events, net nonblocking/polling, and tls_ca probing.
const std = @import("std");
const builtin = @import("builtin");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const io_events = qiz.platform.io_events;
const net = qiz.platform.net;
const tls_ca = qiz.platform.tls_ca;

test "io_events poller tracks readiness transitions across Linux epoll, macOS kqueue, and Windows WSAPoll" {
    if (comptime !io_events.supportsStreamPoller()) {
        try std.testing.expectError(error.EventLoopUnsupportedPlatform, io_events.Poller.init(std.testing.allocator));
        return;
    }

    var listener = try fake_dns.net.listen(0);
    defer listener.deinit(std.testing.io);
    const port = listener.socket.address.getPort();

    const client_fd = try net.connectStream("127.0.0.1", port, .ipv4, null, 0, 2000);
    defer net.close(client_fd);
    const server_stream = try fake_dns.net.accept(&listener, 2000);
    defer server_stream.close(std.testing.io);

    // Linux epoll must not heap-allocate for add/mod/wait/del.
    const alloc = if (builtin.target.os.tag == .linux) std.testing.failing_allocator else std.testing.allocator;
    var poller = try io_events.Poller.init(alloc);
    defer poller.deinit();

    // Waiting on an empty poller must return 0 cleanly on all platforms (including Windows WSAPoll).
    var events: [8]io_events.Event = undefined;
    try std.testing.expectEqual(@as(usize, 0), try poller.wait(&events, 1));

    try poller.add(client_fd, 42, true, false);
    // Re-adding an already registered fd must succeed cleanly.
    try poller.add(client_fd, 42, true, false);

    try std.testing.expectEqual(@as(usize, 0), try poller.wait(&events, 5));

    // Enabling write interest must immediately report writable on an idle TCP connection.
    try poller.mod(client_fd, 42, true, true);
    const writable_n = try poller.wait(&events, 100);
    try std.testing.expect(writable_n >= 1);
    var saw_write = false;
    for (events[0..writable_n]) |ev| {
        if (ev.token == 42 and ev.writable) saw_write = true;
    }
    try std.testing.expect(saw_write);

    // Disable write interest, send from peer, and verify read readiness.
    try poller.mod(client_fd, 42, true, false);
    try fake_dns.net.writeAll(server_stream, "ping");
    const readable_n = try poller.wait(&events, 100);
    try std.testing.expect(readable_n >= 1);
    var saw_read = false;
    for (events[0..readable_n]) |ev| {
        if (ev.token == 42 and ev.readable) saw_read = true;
    }
    try std.testing.expect(saw_read);

    var buf: [16]u8 = undefined;
    const got = (try net.recvNonblocking(client_fd, &buf)).?;
    try std.testing.expectEqualStrings("ping", buf[0..got]);
    try std.testing.expectEqual(@as(?usize, null), try net.recvNonblocking(client_fd, &buf));

    poller.del(client_fd);
}

test "io_events poller wake interrupts a blocked wait across threads" {
    if (comptime !io_events.supportsStreamPoller()) return error.SkipZigTest;

    const alloc = if (builtin.target.os.tag == .linux) std.testing.failing_allocator else std.testing.allocator;
    var poller = try io_events.Poller.init(alloc);
    defer poller.deinit();

    switch (builtin.target.os.tag) {
        .linux => try std.testing.expectEqual(io_events.StreamPollerKind.epoll, poller.kind()),
        .macos, .freebsd, .netbsd, .openbsd, .dragonfly => try std.testing.expectEqual(io_events.StreamPollerKind.kqueue, poller.kind()),
        .windows => try std.testing.expect(poller.kind() == .iocp_notify or poller.kind() == .wsapoll),
        else => {},
    }

    const Waker = struct {
        fn run(p: *io_events.Poller) void {
            std.Io.sleep(std.testing.io, .fromMilliseconds(20), .awake) catch {};
            p.wake() catch {};
        }
    };

    const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
    const thread = try std.Thread.spawn(.{}, Waker.run, .{&poller});
    defer thread.join();

    var events: [8]io_events.Event = undefined;
    const count = try poller.wait(&events, 5000);
    const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
    try std.testing.expect(count >= 1);
    var saw_wake = false;
    for (events[0..count]) |ev| {
        if (ev.wake) saw_wake = true;
    }
    try std.testing.expect(saw_wake);
    try std.testing.expect(elapsed_ms < 2000);
}

test "net connectStream reports ConnectionRefused on a closed local port" {
    var listener = try fake_dns.net.listen(0);
    const port = listener.socket.address.getPort();
    listener.deinit(std.testing.io);

    // Windows TCP retries SYN after loopback RST for ~2s before reporting WSAECONNREFUSED.
    try std.testing.expectError(error.ConnectionRefused, net.connectStream("127.0.0.1", port, .ipv4, null, 0, 5000));
}

test "net toCInt rejects out-of-range 64-bit socket values without panicking" {
    if (builtin.target.os.tag == .windows) {
        const overflow: net.Socket = @as(net.Socket, std.math.maxInt(c_int)) + 1;
        try std.testing.expectError(error.InvalidSocket, net.toCInt(overflow));
    } else {
        try std.testing.expectEqual(@as(c_int, 7), try net.toCInt(7));
    }
}

test "net pollReadableIndex wakes when a connected peer closes" {
    var listener = try fake_dns.net.listen(0);
    defer listener.deinit(std.testing.io);
    const port = listener.socket.address.getPort();

    const fd = try net.connectStream("127.0.0.1", port, .ipv4, null, 0, 2000);
    defer net.close(fd);
    const accepted = try fake_dns.net.accept(&listener, 2000);
    accepted.close(std.testing.io);

    const ready_index = try net.pollReadableIndex(std.testing.allocator, &.{fd}, 2000);
    try std.testing.expectEqual(@as(usize, 0), ready_index);
}

test "tls_ca probes real platform bundles before falling back to BoringSSL default_paths" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;

    const has_env_file = if (std.c.getenv("SSL_CERT_FILE")) |v| v[0] != 0 else false;
    const has_env_dir = if (std.c.getenv("SSL_CERT_DIR")) |v| v[0] != 0 else false;
    const has_env_override = has_env_file or has_env_dir;

    const ProbeState = struct {
        bundle_probes: usize = 0,
        default_calls: usize = 0,
        succeed_on_probe: usize = 2,
    };

    const Callbacks = struct {
        fn defaultPaths(raw: ?*anyopaque) callconv(.c) c_int {
            const st: *ProbeState = @ptrCast(@alignCast(raw));
            st.default_calls += 1;
            return 1; // Mirrors BoringSSL X509_STORE_set_default_paths always returning 1.
        }
        fn loadLocations(raw: ?*anyopaque, file: ?[*:0]const u8, dir: ?[*:0]const u8) callconv(.c) c_int {
            const st: *ProbeState = @ptrCast(@alignCast(raw));
            if (file != null or dir != null) {
                st.bundle_probes += 1;
                if (st.bundle_probes == st.succeed_on_probe) return 1;
            }
            return 0;
        }
    };

    var state: ProbeState = .{ .succeed_on_probe = if (has_env_override) 1 else 2 };
    try tls_ca.loadSystem(&state, .{
        .default_paths = Callbacks.defaultPaths,
        .load_locations = Callbacks.loadLocations,
    });
    // Unless SSL_CERT_FILE/SSL_CERT_DIR is explicitly set and non-empty, real bundles must be probed first.
    if (has_env_override) {
        try std.testing.expectEqual(@as(usize, 1), state.bundle_probes);
    } else {
        try std.testing.expectEqual(@as(usize, 2), state.bundle_probes);
    }
    try std.testing.expectEqual(@as(usize, 0), state.default_calls);
}
