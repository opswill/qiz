// Local CLI contract and end-to-end binary integration tests against loopback fake DNS servers.
const std = @import("std");
const host = @import("host_io");
const net = @import("test_net");
const paths = @import("test_paths");

const io = std.testing.io;
const a = std.testing.allocator;

fn runQiz(args: []const []const u8) !std.process.RunResult {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(a);
    try argv.append(a, paths.binary);
    try argv.appendSlice(a, args);
    return host.capture(a, io, .{
        .argv = argv.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
        .stdout_limit = .limited(1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
}

fn freeResult(result: std.process.RunResult) void {
    a.free(result.stdout);
    a.free(result.stderr);
}

test "qiz --version reports configured build version" {
    const result = try runQiz(&.{"--version"});
    defer freeResult(result);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, result.term);
    const expected = try a.print("qiz {s}\n", .{paths.version});
    defer a.free(expected);
    try std.testing.expectEqualStrings(expected, result.stdout);
}

test "qiz help commands exit 0 with scoped sections" {
    const cases = [_]struct { args: []const []const u8, needle: []const u8 }{
        .{ .args = &.{"--help"}, .needle = "qiz [@server] <name> [type] [class]" },
        .{ .args = &.{ "verify", "-h" }, .needle = "qiz verify [@server] <name>" },
        .{ .args = &.{ "trace", "-h" }, .needle = "qiz trace <name>" },
        .{ .args = &.{ "whois", "-h" }, .needle = "qiz whois <ip|cidr|asn|domain>" },
        .{ .args = &.{ "bench", "-h" }, .needle = "qiz bench [@server]" },
    };
    for (cases) |tc| {
        const result = try runQiz(tc.args);
        defer freeResult(result);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, result.term);
        try std.testing.expect(std.mem.find(u8, result.stdout, tc.needle) != null);
    }
}

test "qiz rejects invalid CLI options with exit code 2" {
    const cases = [_][]const []const u8{
        &.{"--not-a-real-flag"},
        &.{ "@127.0.0.1", "example.com", "--udp", "--insecure" },
        &.{ "trace", "example.com", "--no-rd" },
        &.{ "trace", "example.com", "--root", "udp://127.0.0.1" },
        &.{ "@https://127.0.0.1/dns-query", "example.com", "--doh-header", "Host: evil.example" },
        &.{ "@127.0.0.1", "example.com", "--udp", "--doh-header", "X-Test: 1" },
        &.{ "whois", "8.8.8.8", "-4", "--bind", "::1" },
        &.{ "whois", "8.8.8.8", "--rdap-base", "https://rdap.example?foo=1" },
        &.{ "whois", "8.8.8.8", "--http2" },
        &.{ "whois", "üüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüü.example", "--json" },
    };
    for (cases) |args| {
        const result = try runQiz(args);
        defer freeResult(result);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, result.term);
        try std.testing.expect(result.stderr.len > 0);
    }
}

fn buildAResponse(buf: []u8, query: []const u8, ip: [4]u8) ![]const u8 {
    if (query.len < 12) return error.PacketTooShort;
    var pos: usize = 12;
    while (true) {
        if (pos >= query.len) return error.PacketTooShort;
        const len = query[pos];
        pos += 1;
        if (len == 0) break;
        pos += len;
    }
    if (pos + 4 > query.len or pos + 4 + 16 > buf.len) return error.PacketTooShort;
    pos += 4;
    @memcpy(buf[0..pos], query[0..pos]);
    buf[2] = 0x81;
    buf[3] = 0x80;
    @memset(buf[6..12], 0);
    buf[7] = 1; // ANCOUNT = 1
    const rr = [_]u8{
        0xc0, 0x0c, // pointer to QNAME
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3c, // TTL 60
        0x00,  0x04, // RDLENGTH 4
        ip[0], ip[1],
        ip[2], ip[3],
    };
    @memcpy(buf[pos .. pos + rr.len], &rr);
    return buf[0 .. pos + rr.len];
}

test "qiz executes UDP query and bench JSON against a local fake DNS server" {
    var sock = try net.bindUdp(0);
    defer sock.close(io);
    const port = sock.address.getPort();
    const server_arg = try a.print("@127.0.0.1:{d}", .{port});
    defer a.free(server_arg);

    const State = struct {
        sock: *std.Io.net.Socket,
        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                var resp: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const payload = try buildAResponse(&resp, msg.data, .{ 198, 51, 100, 42 });
                self.sock.send(io, &msg.from, payload) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };
    var state: State = .{ .sock = &sock };
    var task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&state});
    defer net.stop(&task);

    const short_res = try runQiz(&.{ server_arg, "example.test", "A", "--short", "--retries=0", "--timeout=2000ms" });
    defer freeResult(short_res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, short_res.term);
    try std.testing.expectEqualStrings("198.51.100.42\n", short_res.stdout);

    const bench_res = try runQiz(&.{ "bench", server_arg, "example.test", "A", "--count=8", "--concurrency=4", "--timeout=2000ms", "--json" });
    defer freeResult(bench_res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, bench_res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, bench_res.stdout, .{});
    defer parsed.deinit();
    const stats = parsed.value.object.get("bench").?.object;
    try std.testing.expectEqual(@as(i64, 8), stats.get("total").?.integer);
    try std.testing.expectEqual(@as(i64, 8), stats.get("success").?.integer);
    try std.testing.expectEqual(@as(i64, 0), stats.get("failed").?.integer);
}

test "qiz trace --root executes against a local authoritative UDP server" {
    var sock = try net.bindUdp(0);
    defer sock.close(io);
    const port = sock.address.getPort();
    const root_arg = try a.print("127.0.0.1:{d}", .{port});
    defer a.free(root_arg);

    const State = struct {
        sock: *std.Io.net.Socket,
        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                var resp: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const payload = try buildAResponse(&resp, msg.data, .{ 198, 51, 100, 99 });
                resp[2] = 0x84; // QR=1, AA=1, RD=0
                resp[3] = 0x00;
                self.sock.send(io, &msg.from, payload) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };
    var state: State = .{ .sock = &sock };
    var task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&state});
    defer net.stop(&task);

    const trace_res = try runQiz(&.{ "trace", "internal.test", "A", "--root", root_arg, "--retries=0", "--timeout=2000ms" });
    defer freeResult(trace_res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, trace_res.term);
    const expected_bootstrap = try a.print("Bootstrap: custom root {s}\n", .{root_arg});
    defer a.free(expected_bootstrap);
    try std.testing.expect(std.mem.find(u8, trace_res.stdout, expected_bootstrap) != null);
    try std.testing.expect(std.mem.find(u8, trace_res.stdout, "authoritative answer (AA)") != null);
    try std.testing.expect(std.mem.find(u8, trace_res.stdout, "198.51.100.99") != null);

    const trace_json_res = try runQiz(&.{ "trace", "internal.test", "A", "--root", root_arg, "--retries=0", "--timeout=2000ms", "--json" });
    defer freeResult(trace_json_res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, trace_json_res.term);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, trace_json_res.stdout, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqual(true, obj.get("complete").?.bool);
    try std.testing.expectEqualStrings("authoritative_answer", obj.get("outcome").?.string);
    const hops = obj.get("hops").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), hops.len);
    const hop0 = hops[0].object;
    try std.testing.expectEqualStrings(".", hop0.get("zone").?.string);
    const answers = hop0.get("response").?.object.get("sections").?.object.get("answer").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqualStrings("198.51.100.99", answers[0].object.get("address").?.string);
}

test "qiz trace exits 1 when custom root returns SERVFAIL" {
    var sock = try net.bindUdp(0);
    defer sock.close(io);
    const port = sock.address.getPort();
    const root_arg = try a.print("127.0.0.1:{d}", .{port});
    defer a.free(root_arg);

    const State = struct {
        sock: *std.Io.net.Socket,
        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                var resp: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const payload = try buildAResponse(&resp, msg.data, .{ 0, 0, 0, 0 });
                resp[2] = 0x80; // QR=1, AA=0, RD=0
                resp[3] = 0x02; // SERVFAIL
                @memset(resp[6..12], 0);
                self.sock.send(io, &msg.from, payload[0 .. payload.len - 16]) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };
    var state: State = .{ .sock = &sock };
    var task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&state});
    defer net.stop(&task);

    const trace_res = try runQiz(&.{ "trace", "internal.test", "A", "--root", root_arg, "--retries=0", "--timeout=2000ms" });
    defer freeResult(trace_res);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, trace_res.term);
    try std.testing.expect(std.mem.find(u8, trace_res.stdout, "Trace stopped: status SERVFAIL (1 queries)\n") != null);
}

test "qiz --color controls ANSI output for help, query, short, json, and errors" {
    // Invalid --color exits 2.
    const bad = try runQiz(&.{ "example.com", "--color=invalid" });
    defer freeResult(bad);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, bad.term);
    try std.testing.expect(std.mem.find(u8, bad.stderr, "InvalidColor") != null);

    // Non-TTY default (auto) emits no ANSI on help.
    const help_auto = try runQiz(&.{"--help"});
    defer freeResult(help_auto);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, help_auto.term);
    try std.testing.expect(std.mem.find(u8, help_auto.stdout, "\x1b[") == null);

    // --color=always enables light ANSI styling on help (even if --json is also passed); --color=never disables it.
    const help_always = try runQiz(&.{ "--color=always", "--help" });
    defer freeResult(help_always);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, help_always.term);
    try std.testing.expect(std.mem.find(u8, help_always.stdout, "\x1b[1;36mUsage:\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, help_always.stdout, "\x1b[36mqiz @https://dns.google example.com\x1b[0m   Query A over DoH") != null);
    try std.testing.expect(std.mem.find(u8, help_always.stdout, "\x1b[2m  and bench") != null);

    const help_json_always = try runQiz(&.{ "--json", "--color=always", "--help" });
    defer freeResult(help_json_always);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, help_json_always.term);
    try std.testing.expect(std.mem.find(u8, help_json_always.stdout, "\x1b[1;36mUsage:\x1b[0m") != null);

    // Compact shared option groups in bench/verify help are colorized uniformly.
    const bench_help_color = try runQiz(&.{ "bench", "--color=always", "-h" });
    defer freeResult(bench_help_color);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, bench_help_color.term);
    try std.testing.expect(std.mem.find(u8, bench_help_color.stdout, "\x1b[36m-P/--protocol <udp|tcp|dot|doh|doq>, --udp/--tcp/--dot/--doh/--doq, --no-tcp-fallback\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, bench_help_color.stdout, "\x1b[33m130\x1b[0m  Interrupted") != null);
    try std.testing.expect(std.mem.find(u8, bench_help_color.stdout, "\x1b[36m--ecs, --cookie[=hex], --nsid, --padding\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, bench_help_color.stdout, "Select DNS transport") == null);

    // Multi-line Note blocks in diff help stay uniformly muted across wrapped lines.
    const diff_help_color = try runQiz(&.{ "diff", "--color=always", "-h" });
    defer freeResult(diff_help_color);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, diff_help_color.term);
    try std.testing.expect(std.mem.find(u8, diff_help_color.stdout, "\x1b[2m  Note: Either all servers omit URI schemes") != null);
    try std.testing.expect(std.mem.find(u8, diff_help_color.stdout, "\x1b[2m  URI fragments accept #<opt>") != null);

    const help_never = try runQiz(&.{ "--color=never", "--help" });
    defer freeResult(help_never);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, help_never.term);
    try std.testing.expect(std.mem.find(u8, help_never.stdout, "\x1b[") == null);

    // --color=always colors CLI errors on stderr too.
    const err_always = try runQiz(&.{ "--color=always", "--not-a-real-flag" });
    defer freeResult(err_always);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, err_always.term);
    try std.testing.expect(std.mem.find(u8, err_always.stderr, "\x1b[1;31mqiz:\x1b[0m") != null);

    // End-to-end query against loopback fake DNS server.
    var sock = try net.bindUdp(0);
    defer sock.close(io);
    const port = sock.address.getPort();
    const server_arg = try a.print("@127.0.0.1:{d}", .{port});
    defer a.free(server_arg);

    const State = struct {
        sock: *std.Io.net.Socket,
        fn serve(self: *@This()) anyerror!void {
            while (true) {
                var req: [512]u8 = undefined;
                var resp: [512]u8 = undefined;
                const msg = self.sock.receive(io, &req) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const payload = try buildAResponse(&resp, msg.data, .{ 198, 51, 100, 77 });
                self.sock.send(io, &msg.from, payload) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
            }
        }
    };
    var state: State = .{ .sock = &sock };
    var task: ?net.Task = try std.Io.concurrent(io, State.serve, .{&state});
    defer net.stop(&task);

    // Human query with --color=always includes ANSI.
    const q_color = try runQiz(&.{ server_arg, "example.com", "A", "--color=always", "--timeout=2000ms", "--retries=0" });
    defer freeResult(q_color);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, q_color.term);
    try std.testing.expect(std.mem.find(u8, q_color.stdout, "\x1b[32mNOERROR\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, q_color.stdout, "198.51.100.77") != null);

    // --short never emits ANSI even with --color=always.
    const q_short = try runQiz(&.{ server_arg, "example.com", "A", "--short", "--color=always", "--timeout=2000ms", "--retries=0" });
    defer freeResult(q_short);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, q_short.term);
    try std.testing.expect(std.mem.find(u8, q_short.stdout, "\x1b[") == null);
    try std.testing.expectEqualStrings("198.51.100.77\n", q_short.stdout);

    // --json never emits ANSI even with --color=always and remains valid JSON.
    const q_json = try runQiz(&.{ server_arg, "example.com", "A", "--json", "--color=always", "--timeout=2000ms", "--retries=0" });
    defer freeResult(q_json);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, q_json.term);
    try std.testing.expect(std.mem.find(u8, q_json.stdout, "\x1b[") == null);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, q_json.stdout, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);

    // Multi-type query returns responses array in JSON.
    const q_multi = try runQiz(&.{ server_arg, "example.com", "-t", "A,AAAA", "--json", "--timeout=2000ms", "--retries=0" });
    defer freeResult(q_multi);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, q_multi.term);
    const multi_parsed = try std.json.parseFromSlice(std.json.Value, a, q_multi.stdout, .{});
    defer multi_parsed.deinit();
    const responses = multi_parsed.value.object.get("responses").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), responses.len);
    try std.testing.expectEqualStrings("A", responses[0].object.get("query").?.object.get("type").?.string);
    try std.testing.expectEqualStrings("AAAA", responses[1].object.get("query").?.object.get("type").?.string);

    // --file - reads queries from stdin.
    const argv = [_][]const u8{ paths.binary, server_arg, "--file", "-", "--short", "--timeout=2000ms", "--retries=0" };
    var child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    var stdin_buf: [64]u8 = undefined;
    var stdin_writer = child.stdin.?.writer(io, &stdin_buf);
    try stdin_writer.interface.writeAll("example.com A\n");
    try stdin_writer.interface.flush();
    child.stdin.?.close(io);
    child.stdin = null;

    var out_buf: [1024]u8 = undefined;
    var stdout_reader = child.stdout.?.reader(io, &out_buf);
    const stdin_stdout = try stdout_reader.interface.allocRemaining(a, .limited(64 * 1024));
    defer a.free(stdin_stdout);
    const stdin_term = try child.wait(io);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, stdin_term);
    try std.testing.expectEqualStrings("198.51.100.77\n", stdin_stdout);
}

test "cli contract: query, verify, and bench reject multiple servers and removed --server-strategy" {
    const cases = [_]struct { args: []const []const u8, needle: []const u8 }{
        .{ .args = &.{ "@192.0.2.1", "@192.0.2.2", "example.com" }, .needle = "MultipleServersUnsupported" },
        .{ .args = &.{ "verify", "@192.0.2.1", "@192.0.2.2", "example.com" }, .needle = "MultipleServersUnsupported" },
        .{ .args = &.{ "bench", "@192.0.2.1", "@192.0.2.2", "example.com", "--count=1" }, .needle = "MultipleServersUnsupported" },
        .{ .args = &.{ "@192.0.2.1", "example.com", "--server-strategy=all" }, .needle = "UnknownOption" },
        .{ .args = &.{ "bench", "@192.0.2.1", "example.com", "--server-strategy=first" }, .needle = "UnknownOption" },
    };
    for (cases) |tc| {
        const res = try runQiz(tc.args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stderr, tc.needle) != null);
    }
}

test "cli contract: qiz diff and qiz check help and argument validation" {
    const help_cases = [_]struct { args: []const []const u8, needle: []const u8 }{
        .{ .args = &.{ "diff", "-h" }, .needle = "qiz diff @server1 @server2" },
        .{ .args = &.{ "check", "-h" }, .needle = "qiz check <zone>" },
    };
    for (help_cases) |tc| {
        const res = try runQiz(tc.args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stdout, tc.needle) != null);
    }

    const err_cases = [_]struct { args: []const []const u8, needle: []const u8 }{
        .{ .args = &.{ "diff", "@192.0.2.1", "example.com" }, .needle = "MissingServer" },
        .{ .args = &.{ "diff", "@192.0.2.1", "@https://192.0.2.2/dns-query", "--tcp", "example.com" }, .needle = "OptionConflict" },
        .{ .args = &.{ "diff", "@udp://192.0.2.1", "@https://192.0.2.2/dns-query", "--tcp", "example.com" }, .needle = "OptionConflict" },
        .{ .args = &.{ "check", "@192.0.2.1", "example.com" }, .needle = "UnsupportedFeature" },
        .{ .args = &.{ "check", "example.com", "--tcp" }, .needle = "ProtocolConflict" },
        .{ .args = &.{ "-46", "example.com" }, .needle = "OptionConflict: conflicting options '-4' and '-6'" },
        .{ .args = &.{ "-vv", "example.com" }, .needle = "DuplicateOption: duplicate option '-v'" },
        .{ .args = &.{ "-T", "1s", "--timeout", "2s", "example.com" }, .needle = "DuplicateOption: duplicate option '--timeout' (already specified as '-T')" },
    };
    for (err_cases) |tc| {
        const res = try runQiz(tc.args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, res.term);
        try std.testing.expect(std.mem.find(u8, res.stderr, tc.needle) != null);
    }
}

test "query and bench enforce the inclusive one MiB limit on stdin" {
    const data = try a.alloc(u8, 1024 * 1024 + 1);
    defer a.free(data);
    @memset(data, '#');
    for ([_][]const []const u8{ &.{ paths.binary, "@127.0.0.1", "-f", "-" }, &.{ paths.binary, "bench", "@127.0.0.1", "-f", "-" } }) |args| {
        for ([_]usize{ data.len - 1, data.len }) |len| {
            var child = try std.process.spawn(io, .{ .argv = args, .stdin = .pipe, .stderr = .pipe, .stdout = .ignore });
            defer child.kill(io);
            try child.stdin.?.writeStreamingAll(io, data[0..len]);
            child.stdin.?.close(io);
            child.stdin = null;
            var buf: [512]u8 = undefined;
            var reader = child.stderr.?.readerStreaming(io, &buf);
            const msg = try reader.interface.allocRemaining(a, .limited(4096));
            defer a.free(msg);
            try std.testing.expectEqual(std.process.Child.Term{ .exited = 1 }, try child.wait(io));
            try std.testing.expect(std.mem.find(u8, msg, if (len == data.len) "FileTooBig" else "EmptyQueryFile") != null);
        }
    }
}

test "invalid single and shared query packets exit 2 without partial JSON" {
    for ([_][]const []const u8{
        &.{ "@127.0.0.1", "x", "--bufsize=40", "--padding=10", "-j" },
        &.{ "diff", "@127.0.0.1", "@127.0.0.2", "x", "--bufsize=40", "--padding=10", "-j" },
        &.{ "diff", "@udp://127.0.0.1", "@tcp://127.0.0.1", "bad..test", "-j" },
        &.{ "@127.0.0.1", "bad..test", "-j" },
    }) |args| {
        const res = try runQiz(args);
        defer freeResult(res);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 2 }, res.term);
        if (std.mem.eql(u8, args[0], "diff")) {
            try std.testing.expectEqualStrings("", res.stdout);
            try std.testing.expect(std.mem.find(u8, res.stderr, "InvalidDnsName") != null or std.mem.find(u8, res.stderr, "PaddingTooLarge") != null);
        } else {
            const parsed = try std.json.parseFromSlice(std.json.Value, a, res.stdout, .{});
            defer parsed.deinit();
            const code = parsed.value.object.get("error").?.object.get("code").?.string;
            try std.testing.expectEqualStrings(if (args[1].len == 1) "PaddingTooLarge" else "InvalidDnsName", code);
        }
    }
}
