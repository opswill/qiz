// Offline DoH1, DoH2, and DoT TLS integration tests against the compiled qiz binary.
const std = @import("std");
const h2_fixture = @import("h2_fixture.zig");
const net = @import("test_net");
const tls = @import("tls_fixture.zig");
const process = @import("host_io");
const binary = @import("test_paths").binary;
const io = std.testing.io;
const a = std.testing.allocator;

const Scenario = struct {
    framing: enum { length, chunked, eof, dot } = .length,
    http10: bool = false,
    bench: bool = false,
    get_method: bool = false,
    doh_headers: []const []const u8 = &.{},
    name: ?[:0]const u8 = null,
    reject: bool = false,
    abrupt: bool = false,
    count: usize = 1,
    concurrency: usize = 1,
    fragment: bool = false,
    pause: bool = false,
};

const Server = struct {
    listener: std.Io.net.Server,
    fixture: *tls.Fixture,
    scenario: Scenario,
    stage: []const u8 = "init",
    failure: ?anyerror = null,

    fn run(self: *Server) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *Server) !void {
        const s = self.scenario;
        const dot = s.framing == .dot;
        const accepts = if (dot) 1 else s.count;
        for (0..accepts) |_| {
            self.stage = "accept";
            var conn = try tls.Connection.accept(&self.listener, self.fixture.ctx);
            defer conn.deinit();
            self.stage = "handshake";
            conn.handshake() catch |err| {
                if (s.reject and (err == error.TlsIoFailed or net.isPeerGone(err))) return;
                return err;
            };
            if (s.reject) return error.ExpectedHandshakeRejection;
            const sni = tls.c.SSL_get_servername(conn.ssl, tls.c.TLSEXT_NAMETYPE_host_name);
            if (s.name) |name| {
                try std.testing.expect(sni != null);
                try std.testing.expectEqualStrings(name, std.mem.span(sni));
            } else try std.testing.expect(sni == null);
            if (dot) {
                self.stage = "dot";
                if (s.pause) try std.Io.sleep(io, .fromMilliseconds(200), .awake);
                for (0..s.count) |_| {
                    var frame: [65537]u8 = undefined;
                    try conn.readAll(frame[0..2]);
                    try std.testing.expectEqual(@as(u16, 65535), std.mem.readInt(u16, frame[0..2], .big));
                    try conn.readAll(frame[2..]);
                    frame[4] |= 0x80;
                    if (s.fragment) {
                        try conn.writeAll(frame[0 .. frame.len - 1]);
                        try std.Io.sleep(io, .fromMilliseconds(50), .awake);
                        try conn.writeAll(frame[frame.len - 1 ..]);
                    } else try conn.writeAll(&frame);
                }
            } else {
                self.stage = "read_header";
                var header: [8192]u8 = undefined;
                var used: usize = 0;
                while (used < header.len) {
                    try conn.readAll(header[used..][0..1]);
                    used += 1;
                    if (std.mem.endsWith(u8, header[0..used], "\r\n\r\n")) break;
                }
                if (used == header.len) return error.HeaderTooLong;
                const req_head = header[0..used];
                for (s.doh_headers) |expected_hdr| {
                    const needle = try a.print("\r\n{s}\r\n", .{expected_hdr});
                    defer a.free(needle);
                    if (std.mem.find(u8, req_head, needle) == null) return error.MissingExpectedHeader;
                }
                const body: []u8 = if (s.get_method) blk: {
                    try std.testing.expect(std.mem.startsWith(u8, req_head, "GET "));
                    const line_end = std.mem.find(u8, req_head, "\r\n") orelse return error.InvalidRequestLine;
                    const req_line = req_head[0..line_end];
                    const marker = "dns=";
                    const pos = std.mem.find(u8, req_line, marker) orelse return error.MissingDnsQueryParam;
                    const rest = req_line[pos + marker.len ..];
                    const end = std.mem.findAny(u8, rest, " &") orelse rest.len;
                    const encoded = rest[0..end];
                    const decoded_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded);
                    const decoded = try a.alloc(u8, decoded_len);
                    errdefer a.free(decoded);
                    try std.base64.url_safe_no_pad.Decoder.decode(decoded, encoded);
                    break :blk decoded;
                } else blk: {
                    try std.testing.expect(std.mem.startsWith(u8, req_head, "POST "));
                    var lines = std.mem.tokenizeSequence(u8, req_head, "\r\n");
                    var length: ?usize = null;
                    while (lines.next()) |line| {
                        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
                        if (std.ascii.eqlIgnoreCase(line[0..colon], "content-length"))
                            length = try std.fmt.parseInt(usize, std.mem.trim(u8, line[colon + 1 ..], " "), 10);
                    }
                    const n = length orelse return error.MissingContentLength;
                    if (n < 12 or n > 65535) return error.InvalidDnsLength;
                    const buf_body = try a.alloc(u8, n);
                    errdefer a.free(buf_body);
                    try conn.readAll(buf_body);
                    break :blk buf_body;
                };
                defer a.free(body);
                const n = body.len;
                body[2] |= 0x80;
                self.stage = "write_response";
                try conn.writeAll(if (s.http10) "HTTP/1.0" else "HTTP/1.1");
                try conn.writeAll(" 200 OK\r\nContent-Type: application/dns-message\r\n");
                var buf: [128]u8 = undefined;
                switch (s.framing) {
                    .length => try conn.writeAll(try std.fmt.bufPrint(&buf, "Content-Length: {d}\r\n", .{n})),
                    .chunked => try conn.writeAll("Transfer-Encoding: chunked\r\n"),
                    .eof => {},
                    .dot => unreachable,
                }
                try conn.writeAll("Connection: close\r\n\r\n");
                if (s.framing == .chunked) try conn.writeAll(try std.fmt.bufPrint(&buf, "{x}\r\n", .{n}));
                try conn.writeAll(body);
                if (s.framing == .chunked) try conn.writeAll("\r\n0\r\nX-Test: done\r\n\r\n");
                if (!s.abrupt) {
                    conn.closeNotify() catch |err| {
                        // In Content-Length / chunked modes, the client may close as soon as
                        // the framed body completes; Windows loopback can report RST on write.
                        if (s.framing == .eof or !net.isPeerGone(err)) return err;
                    };
                }
            }
        }
    }
};

fn run(fixture: *tls.Fixture, s: Scenario) !void {
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server: Server = .{ .listener = try address.listen(io, .{}), .fixture = fixture, .scenario = s };
    defer server.listener.deinit(io);
    const port = server.listener.socket.address.getPort();
    const endpoint = try a.print("@{s}://127.0.0.1:{d}{s}", .{
        if (s.framing == .dot) "tls" else "https", port, if (s.framing == .dot) "" else "/dns-query",
    });
    defer a.free(endpoint);
    const count = try a.print("--count={d}", .{s.count});
    defer a.free(count);
    const concurrency = try a.print("--concurrency={d}", .{s.concurrency});
    defer a.free(concurrency);
    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(a);
    try args.append(a, binary);
    if (s.bench) try args.append(a, "bench");
    try args.appendSlice(a, &.{ endpoint, "example.com", "--tls-ca-file", fixture.cert_path, "--retries=0", "--timeout=3000ms" });
    if (s.framing == .dot) try args.appendSlice(a, &.{ "--padding=65491", "--bufsize=65535" }) else try args.append(a, "--http1");
    if (s.get_method) try args.appendSlice(a, &.{ "--doh-method", "get" });
    for (s.doh_headers) |hdr| try args.appendSlice(a, &.{ "--doh-header", hdr });
    if (s.bench) try args.appendSlice(a, &.{ count, concurrency, "--connections=1", "--json" }) else try args.append(a, "--verbose");
    if (s.name) |name| try args.appendSlice(a, &.{ "--tls-server-name", name });
    const thread = try std.Thread.spawn(.{}, Server.run, .{&server});
    var joined = false;
    defer if (!joined) thread.join();
    const result = try process.capture(a, io, .{
        .argv = args.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    thread.join();
    joined = true;
    if (server.failure) |err| {
        std.debug.print("TLS fixture: {s}\n{s}{s}\n", .{ @errorName(err), result.stdout, result.stderr });
        return err;
    }
    if (s.reject or s.abrupt) {
        try std.testing.expect(!process.succeeded(result.term));
        try std.testing.expect(std.mem.find(u8, result.stdout, if (s.abrupt) "RecvFailed" else "TlsHandshakeFailed") != null);
    } else {
        if (!process.succeeded(result.term)) std.debug.print("{s}{s}\n", .{ result.stdout, result.stderr });
        try process.check(result.term, args.items);
        if (s.bench) {
            const parsed = try std.json.parseFromSlice(std.json.Value, a, result.stdout, .{});
            defer parsed.deinit();
            const stats = parsed.value.object.get("bench").?.object;
            try std.testing.expectEqual(@as(i64, @intCast(s.count)), stats.get("total").?.integer);
            try std.testing.expectEqual(@as(i64, @intCast(s.count)), stats.get("success").?.integer);
            try std.testing.expectEqual(@as(i64, 0), stats.get("failed").?.integer);
            const srv_obj = stats.get("server").?.object;
            if (s.framing == .dot) {
                try std.testing.expect(srv_obj.get("http_version") == null);
                try std.testing.expectEqual(@as(i64, 65535), stats.get("response_max_bytes").?.integer);
            } else {
                try std.testing.expectEqualStrings("1.1", srv_obj.get("http_version").?.string);
            }
        } else {
            try std.testing.expect(std.mem.find(u8, result.stdout, "Resolved IP: 127.0.0.1") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS version: TLSv1.") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cipher: ") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cert subject: ") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cert valid until: ") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cert SAN: ") != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "TLS handshake: ") != null);
            if (s.framing != .dot) {
                try std.testing.expect(std.mem.find(u8, result.stdout, "HTTP status: 200") != null);
                try std.testing.expect(std.mem.find(u8, result.stdout, "content-type: application/dns-message") != null or
                    std.mem.find(u8, result.stdout, "Content-Type: application/dns-message") != null);
                if (s.doh_headers.len != 0) {
                    const expected_hdr_count = try a.print("DoH custom headers: {d}\n", .{s.doh_headers.len});
                    defer a.free(expected_hdr_count);
                    try std.testing.expect(std.mem.find(u8, result.stdout, expected_hdr_count) != null);
                    try std.testing.expect(std.mem.find(u8, result.stdout, "Bearer tok-") == null);
                }
            }
        }
    }
}

test "DoH1 framing, peer metadata, reconnect and certificate identities" {
    var fixture = try tls.Fixture.init(.h1_or_dot);
    defer fixture.deinit();
    for ([_]Scenario{
        .{},                                                                        .{ .framing = .chunked },                                                                     .{ .framing = .eof },                                                .{ .http10 = true },
        .{ .doh_headers = &.{ "Authorization: Bearer tok-h1", "X-Trace-Id: 42" } }, .{ .get_method = true, .doh_headers = &.{ "Authorization: Bearer tok-h1-get", "X-Empty:" } }, .{ .bench = true, .count = 2, .doh_headers = &.{"X-Bench-H1: ok"} }, .{ .name = "localhost" },
        .{ .name = "wrong.example", .reject = true },                               .{ .name = "127.0.0.2", .reject = true },                                                     .{ .framing = .eof, .abrupt = true },
    }) |scenario| try run(&fixture, scenario);
}

test "DoT maximum frames, fragmentation and pipelined backpressure" {
    var fixture = try tls.Fixture.init(.h1_or_dot);
    defer fixture.deinit();
    try run(&fixture, .{ .framing = .dot, .bench = true, .count = 2, .concurrency = 2, .fragment = true });
    try run(&fixture, .{ .framing = .dot, .bench = true, .count = 128, .concurrency = 128, .pause = true });
}

const H2Server = struct {
    listener: std.Io.net.Server,
    fixture: *tls.Fixture,
    accepts: usize,
    expected_headers: []const h2_fixture.ExpectedHeader = &.{},
    served: std.atomic.Value(usize) = .init(0),
    failure: ?anyerror = null,

    fn run(self: *H2Server) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *H2Server) !void {
        if (self.accepts == 1) {
            try self.serveOne();
            return;
        }
        const workers = try std.heap.smp_allocator.alloc(std.Thread, self.accepts);
        defer std.heap.smp_allocator.free(workers);
        const failures = try std.heap.smp_allocator.alloc(?anyerror, self.accepts);
        defer std.heap.smp_allocator.free(failures);
        @memset(failures, null);

        var spawned: usize = 0;
        defer for (workers[0..spawned]) |t| t.join();
        for (0..self.accepts) |i| {
            workers[i] = try std.Thread.spawn(.{}, serveWorker, .{ self, &failures[i] });
            spawned += 1;
        }
        for (workers[0..spawned]) |t| t.join();
        spawned = 0;
        for (failures) |maybe_err| {
            if (maybe_err) |err| return err;
        }
    }

    fn serveWorker(self: *H2Server, out_err: *?anyerror) void {
        self.serveOne() catch |err| {
            out_err.* = err;
        };
    }

    fn serveOne(self: *H2Server) !void {
        var conn = try tls.Connection.accept(&self.listener, self.fixture.ctx);
        defer conn.deinit();
        try conn.handshake();
        const served = try h2_fixture.serveConnection(std.heap.smp_allocator, &conn, self.expected_headers);
        _ = self.served.fetchAdd(served, .monotonic);
    }
};

fn runH2(fixture: *tls.Fixture, opts: struct {
    bench: bool = false,
    explicit_h2: bool = true,
    get_method: bool = false,
    doh_headers: []const []const u8 = &.{},
    expected_headers: []const h2_fixture.ExpectedHeader = &.{},
    count: usize = 1,
    concurrency: usize = 1,
    connections: usize = 1,
}) !void {
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server: H2Server = .{
        .listener = try address.listen(io, .{}),
        .fixture = fixture,
        .accepts = opts.connections + @as(usize, if (opts.bench and !opts.explicit_h2) 1 else 0),
        .expected_headers = opts.expected_headers,
    };
    defer server.listener.deinit(io);
    const port = server.listener.socket.address.getPort();
    const endpoint = try a.print("@https://127.0.0.1:{d}/dns-query", .{port});
    defer a.free(endpoint);
    const count_arg = try a.print("--count={d}", .{opts.count});
    defer a.free(count_arg);
    const concurrency_arg = try a.print("--concurrency={d}", .{opts.concurrency});
    defer a.free(concurrency_arg);
    const connections_arg = try a.print("--connections={d}", .{opts.connections});
    defer a.free(connections_arg);

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(a);
    try args.append(a, binary);
    if (opts.bench) try args.append(a, "bench");
    try args.appendSlice(a, &.{ endpoint, "example.com", "--tls-ca-file", fixture.cert_path, "--retries=0", "--timeout=3000ms" });
    if (opts.explicit_h2) try args.append(a, "--http2");
    if (opts.get_method) try args.appendSlice(a, &.{ "--doh-method", "get" });
    for (opts.doh_headers) |hdr| try args.appendSlice(a, &.{ "--doh-header", hdr });
    if (opts.bench) {
        try args.appendSlice(a, &.{ count_arg, concurrency_arg, connections_arg, "--json" });
    } else {
        try args.append(a, "--verbose");
    }

    const thread = try std.Thread.spawn(.{}, H2Server.run, .{&server});
    var joined = false;
    defer if (!joined) thread.join();
    const result = try process.capture(a, io, .{
        .argv = args.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    thread.join();
    joined = true;

    if (server.failure) |err| {
        std.debug.print("DoH2 fixture: {s}\n{s}{s}\n", .{ @errorName(err), result.stdout, result.stderr });
        return err;
    }
    if (!process.succeeded(result.term)) std.debug.print("{s}{s}\n", .{ result.stdout, result.stderr });
    try process.check(result.term, args.items);
    if (opts.bench) {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, result.stdout, .{});
        defer parsed.deinit();
        const stats = parsed.value.object.get("bench").?.object;
        try std.testing.expectEqual(@as(i64, @intCast(opts.count)), stats.get("total").?.integer);
        try std.testing.expectEqual(@as(i64, @intCast(opts.count)), stats.get("success").?.integer);
        try std.testing.expectEqual(@as(i64, 0), stats.get("failed").?.integer);
        try std.testing.expectEqualStrings("2", stats.get("server").?.object.get("http_version").?.string);
        try std.testing.expectEqual(opts.count, server.served.load(.acquire));
    } else {
        try std.testing.expect(std.mem.find(u8, result.stdout, "HTTP version: DoH2") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "Resolved IP: 127.0.0.1") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS version: TLSv1.") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS ALPN: h2") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS cert subject: ") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "HTTP status: 200") != null);
        try std.testing.expect(std.mem.find(u8, result.stdout, "TLS handshake: ") != null);
        if (opts.doh_headers.len != 0) {
            const expected_hdr_count = try a.print("DoH custom headers: {d}\n", .{opts.doh_headers.len});
            defer a.free(expected_hdr_count);
            try std.testing.expect(std.mem.find(u8, result.stdout, expected_hdr_count) != null);
            try std.testing.expect(std.mem.find(u8, result.stdout, "Bearer tok-") == null);
        }
        try std.testing.expectEqual(@as(usize, 1), server.served.load(.acquire));
    }
}

test "DoH2 ALPN negotiation, POST/GET queries, and multiplexed sliding-window bench" {
    var fixture = try tls.Fixture.init(.h2);
    defer fixture.deinit();

    // Auto-negotiate HTTP/2 via ALPN when --http2 is omitted, forwarding custom headers.
    try runH2(&fixture, .{
        .explicit_h2 = false,
        .doh_headers = &.{ "Authorization: Bearer tok-h2-auto", "X-Client-Id: qiz" },
        .expected_headers = &.{
            .{ .name = "authorization", .value = "Bearer tok-h2-auto" },
            .{ .name = "x-client-id", .value = "qiz" },
        },
    });
    // Explicit --http2 POST and GET queries with custom headers.
    try runH2(&fixture, .{
        .explicit_h2 = true,
        .get_method = false,
        .doh_headers = &.{"X-Custom-Post: alpha"},
        .expected_headers = &.{.{ .name = "x-custom-post", .value = "alpha" }},
    });
    try runH2(&fixture, .{
        .explicit_h2 = true,
        .get_method = true,
        .doh_headers = &.{"X-Custom-Get: beta"},
        .expected_headers = &.{.{ .name = "x-custom-get", .value = "beta" }},
    });
    // Auto-negotiate HTTP/2 via ALPN for DoH bench when --http2 is omitted.
    try runH2(&fixture, .{
        .bench = true,
        .explicit_h2 = false,
        .count = 8,
        .concurrency = 4,
        .connections = 1,
    });
    // Single-connection and multi-connection multiplexed DoH2 bench (POST and GET).
    try runH2(&fixture, .{
        .bench = true,
        .count = 48,
        .concurrency = 16,
        .connections = 1,
        .doh_headers = &.{"X-Bench-H2: ok"},
        .expected_headers = &.{.{ .name = "x-bench-h2", .value = "ok" }},
    });
    try runH2(&fixture, .{ .bench = true, .count = 64, .concurrency = 24, .connections = 2 });
    try runH2(&fixture, .{ .bench = true, .get_method = true, .count = 32, .concurrency = 16, .connections = 1 });
}

test "diff applies per-server URI #fragment TLS and DoH overrides across DoH1 and DoH2" {
    var h1_tls = try tls.Fixture.init(.h1_or_dot);
    defer h1_tls.deinit();
    var h2_tls = try tls.Fixture.init(.h2);
    defer h2_tls.deinit();

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var h1_server: Server = .{
        .listener = try address.listen(io, .{}),
        .fixture = &h1_tls,
        .scenario = .{
            .framing = .length,
            .get_method = true,
            .doh_headers = &.{ "Authorization: Bearer tok-h1", "X-Shared: global" },
        },
    };
    defer h1_server.listener.deinit(io);
    const h1_port = h1_server.listener.socket.address.getPort();
    const h1_thread = try std.Thread.spawn(.{}, Server.run, .{&h1_server});
    var h1_joined = false;
    defer if (!h1_joined) h1_thread.join();

    var h2_server: H2Server = .{
        .listener = try address.listen(io, .{}),
        .fixture = &h2_tls,
        .accepts = 1,
        .expected_headers = &.{
            .{ .name = "authorization", .value = "Bearer tok-h2+plus=" },
            .{ .name = "x-shared", .value = "override&val" },
        },
    };
    defer h2_server.listener.deinit(io);
    const h2_port = h2_server.listener.socket.address.getPort();
    const h2_thread = try std.Thread.spawn(.{}, H2Server.run, .{&h2_server});
    var h2_joined = false;
    defer if (!h2_joined) h2_thread.join();

    const s1 = try a.print("@https://127.0.0.1:{d}/dns-query#http1&doh-method=get&doh-header=Authorization: Bearer tok-h1&doh-header=X-Shared: global&tls-ca-file={s}", .{ h1_port, h1_tls.cert_path });
    defer a.free(s1);
    const s2 = try a.print("@https://127.0.0.1:{d}/dns-query#http2&doh-header=Authorization: Bearer tok-h2+plus=&doh-header=X-Shared: override%26val&insecure", .{h2_port});
    defer a.free(s2);

    const args = [_][]const u8{
        binary,
        "diff",
        s1,
        s2,
        "example.com",
        "A",
        "--retries=0",
        "--timeout=5000ms",
        "--json",
    };
    const result = try process.capture(a, io, .{
        .argv = &args,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);

    h1_thread.join();
    h1_joined = true;
    h2_thread.join();
    h2_joined = true;
    if (h1_server.failure) |err| {
        std.debug.print(
            "DoH1 fixture ({s}): {s}, term={any}, h2_served={d}, h2_err={?s}, stdout_len={d}, stderr_len={d}\n{s}{s}\n",
            .{
                h1_server.stage,
                @errorName(err),
                result.term,
                h2_server.served.load(.acquire),
                if (h2_server.failure) |h2_err| @errorName(h2_err) else null,
                result.stdout.len,
                result.stderr.len,
                result.stdout,
                result.stderr,
            },
        );
        return err;
    }
    if (h2_server.failure) |err| {
        std.debug.print("DoH2 fixture: {s}, term={any}\n{s}{s}\n", .{ @errorName(err), result.term, result.stdout, result.stderr });
        return err;
    }

    if (!process.succeeded(result.term)) std.debug.print("{s}{s}\n", .{ result.stdout, result.stderr });
    try process.check(result.term, &args);
    try std.testing.expect(std.mem.find(u8, result.stdout, "tok-h1") == null);
    try std.testing.expect(std.mem.find(u8, result.stdout, "tok-h2") == null);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, result.stdout, .{});
    defer parsed.deinit();
    const diff_obj = parsed.value.object.get("diff").?.object;
    try std.testing.expect(diff_obj.get("equal").?.bool);
    try std.testing.expect(diff_obj.get("all_succeeded").?.bool);
    const servers = diff_obj.get("servers").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), servers.len);
    try std.testing.expectEqualStrings("1.1", servers[0].object.get("server").?.object.get("http_version").?.string);
    try std.testing.expectEqualStrings("2", servers[1].object.get("server").?.object.get("http_version").?.string);
}
