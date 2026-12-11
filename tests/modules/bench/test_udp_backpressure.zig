// UDP mux backpressure tests using saturated local datagram socket pairs.
const std = @import("std");
const qiz = @import("qiz");
const Config = qiz.bench_udp.Config;
const Stats = @typeInfo(@typeInfo(@FieldType(Config, "stats")).optional.child).pointer.child;

const Peer = struct {
    fd: std.posix.socket_t,
    delay_ms: u32,
    reply: bool,
    stop: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,

    fn run(self: *Peer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *Peer) !void {
        var slept: u32 = 0;
        while (slept < self.delay_ms and !self.stop.load(.acquire)) {
            const step = @min(@as(u32, 20), self.delay_ms - slept);
            try std.Io.sleep(std.testing.io, .fromMilliseconds(step), .awake);
            slept += step;
        }
        var buf: [512]u8 = undefined;
        while (!self.stop.load(.acquire)) {
            var fds = [_]std.posix.pollfd{.{ .fd = self.fd, .events = std.posix.POLL.IN, .revents = 0 }};
            if (try std.posix.poll(&fds, 20) == 0) continue;
            const got = std.posix.system.recv(self.fd, &buf, buf.len, 0);
            if (got < 0) return error.ReceiveFailed;
            if (!self.reply or got < 12) continue;
            buf[2] |= 0x80;
            if (std.posix.system.send(self.fd, &buf, @intCast(got), 0) != got) return error.SendFailed;
        }
    }
};

fn runBackpressure(count: u32, timeout_ms: u32, delay_ms: u32, reply: bool) !struct { elapsed_ms: i64, stats: Stats } {
    if (comptime !qiz.platform.io_events.supportsReadinessPoller()) return error.SkipZigTest;
    var sockets: [2]std.posix.socket_t = undefined;
    if (std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.DGRAM, 0, &sockets) != 0) return error.SocketFailed;
    defer for (sockets) |fd| {
        _ = std.posix.system.close(fd);
    };
    try qiz.platform.net.setNonblocking(sockets[0]);
    while (true) {
        const sent = std.posix.system.send(sockets[0], "x", 1, 0);
        if (sent == 1) continue;
        // Linux returns EAGAIN; macOS/BSD return ENOBUFS when the datagram queue fills.
        const err = std.posix.errno(sent);
        if (err != .AGAIN and err != .NOBUFS) return error.SendFailed;
        break;
    }

    var opts: qiz.options.Options = .{ .name = "example.com", .edns = false, .timeout_ms = timeout_ms, .bench_concurrency = 4 };
    defer opts.deinit(std.testing.allocator);
    const packet = try qiz.query.build(std.testing.allocator, &opts);
    defer std.testing.allocator.free(packet);
    var peer: Peer = .{ .fd = sockets[1], .delay_ms = delay_ms, .reply = reply };
    const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
    const thread = try std.Thread.spawn(.{}, Peer.run, .{&peer});
    var joined = false;
    defer if (!joined) {
        peer.stop.store(true, .release);
        thread.join();
    };
    var stats: Stats = .{};
    _ = try qiz.bench_udp.run(std.testing.allocator, .{
        .io = std.testing.io,
        .opts = &opts,
        .refs = &.{.{ .fd = sockets[0], .server_index = 0 }},
        .template = packet,
        .count_per_server = count,
        .duration_ms = null,
        .server_count = 1,
        .stats = &stats,
        .server_stats = &.{},
        .jsonl = null,
    });
    const elapsed_ms = started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.toMilliseconds();
    peer.stop.store(true, .release);
    thread.join();
    joined = true;
    if (peer.failure) |err| return err;
    return .{ .elapsed_ms = @intCast(elapsed_ms), .stats = stats };
}

test "blocked datagram sends expire before the peer drains its queue" {
    for ([_]u32{ 1, 4 }) |count| {
        const result = try runBackpressure(count, 100, 1000, false);
        try std.testing.expect(result.elapsed_ms >= 100);
        try std.testing.expect(result.elapsed_ms < 750);
        try std.testing.expectEqual(@as(u64, count), result.stats.timeout_failed);
        try std.testing.expectEqual(@as(u64, count), result.stats.failed);
        try std.testing.expectEqual(@as(u64, 0), result.stats.network_failed);
    }
}

test "blocked datagram sends resume on writability without losing requests" {
    for ([_]u32{ 1, 4 }) |count| {
        const result = try runBackpressure(count, 1000, 50, true);
        try std.testing.expect(result.elapsed_ms >= 50);
        try std.testing.expectEqual(@as(u64, count), result.stats.success);
        try std.testing.expectEqual(@as(u64, 0), result.stats.failed);
    }
}
