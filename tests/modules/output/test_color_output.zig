// Unit tests for --color CLI parsing, NO_COLOR policy, and ANSI styled output formatting.
const std = @import("std");
const qiz = @import("qiz");

const a = std.testing.allocator;

fn stripAnsi(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == 0x1b and i + 1 < input.len and input[i + 1] == '[') {
            i += 2;
            while (i < input.len and input[i] != 'm') : (i += 1) {}
            if (i < input.len) i += 1;
            continue;
        }
        try out.append(allocator, input[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn expectBalancedAnsi(output: []const u8) !void {
    var open_count: usize = 0;
    var i: usize = 0;
    while (i < output.len) : (i += 1) {
        if (output[i] == '\n') {
            try std.testing.expectEqual(@as(usize, 0), open_count);
            continue;
        }
        if (output[i] == 0x1b and i + 1 < output.len and output[i + 1] == '[') {
            const start = i + 2;
            var end = start;
            while (end < output.len and output[end] != 'm') : (end += 1) {}
            try std.testing.expect(end < output.len);
            const code = output[start..end];
            if (std.mem.eql(u8, code, "0")) {
                try std.testing.expect(open_count > 0);
                open_count -= 1;
            } else {
                open_count += 1;
            }
            i = end;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), open_count);
}

test "color policy respects mode, NO_COLOR, TERM=dumb, TTY, and ANSI capability" {
    try std.testing.expect(!qiz.style.resolvePolicy(.never, null, "xterm-256color", true, true));
    try std.testing.expect(qiz.style.resolvePolicy(.always, "1", "dumb", false, false));

    // auto mode on capable TTY
    try std.testing.expect(qiz.style.resolvePolicy(.auto, null, "xterm-256color", true, true));
    // empty NO_COLOR does NOT disable color per no-color.org
    try std.testing.expect(qiz.style.resolvePolicy(.auto, "", "xterm-256color", true, true));
    // non-empty NO_COLOR disables color
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, "1", "xterm-256color", true, true));
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, "true", "xterm-256color", true, true));
    // TERM=dumb disables color (case-insensitive)
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, null, "dumb", true, true));
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, null, "DUMB", true, true));
    // non-TTY or unsupported ANSI disables color
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, null, "xterm-256color", false, true));
    try std.testing.expect(!qiz.style.resolvePolicy(.auto, null, "xterm-256color", true, false));
}

test "cli parses --color across all commands and rejects invalid values" {
    const cmds = [_][]const []const u8{
        &.{ "example.com", "--color=always" },
        &.{ "verify", "example.com", "--color", "never" },
        &.{ "trace", "example.com", "--color=AUTO" },
        &.{ "whois", "example.com", "--color", "always" },
        &.{ "bench", "example.com", "--color=never" },
    };
    const expected = [_]qiz.options.ColorMode{ .always, .never, .auto, .always, .never };

    for (cmds, expected) |argv, exp| {
        var opts = try qiz.cli.parse(a, argv);
        defer opts.deinit(a);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(exp, opts.color);
    }

    var diag: qiz.cli.Diagnostic = .{};
    try std.testing.expectError(error.InvalidColor, qiz.cli.parseWithDiagnostic(a, &.{ "example.com", "--color=rainbow" }, &diag));
    try std.testing.expect(std.mem.find(u8, diag.message(), "expected auto, always, or never") != null);
}

test "Style.printPadded preserves visible column alignment when color is enabled" {
    var plain_buf: std.Io.Writer.Allocating = .init(a);
    defer plain_buf.deinit();
    var color_buf: std.Io.Writer.Allocating = .init(a);
    defer color_buf.deinit();

    const plain = qiz.style.Style.init(false);
    const color = qiz.style.Style.init(true);
    try plain.printPadded(&plain_buf.writer, .info, "AAAA", 8);
    try plain.write(&plain_buf.writer, .plain, "2001:db8::1");
    try color.printPadded(&color_buf.writer, .info, "AAAA", 8);
    try color.write(&color_buf.writer, .plain, "2001:db8::1");

    try expectBalancedAnsi(color_buf.written());
    try std.testing.expect(std.mem.find(u8, color_buf.written(), "\x1b[36mAAAA\x1b[0m    2001:db8::1") != null);

    const stripped = try stripAnsi(a, color_buf.written());
    defer a.free(stripped);
    try std.testing.expectEqualStrings(plain_buf.written(), stripped);
}

test "colored DNS response strips identically to plain output and keeps balanced SGR" {
    var opts = try qiz.cli.parse(a, &.{ "@1.1.1.1", "example.com", "A" });
    defer opts.deinit(a);

    const query_pkt = try qiz.query.build(a, &opts);
    defer a.free(query_pkt);

    var resp_buf: [512]u8 = undefined;
    var pos: usize = 12;
    while (query_pkt[pos] != 0) : (pos += query_pkt[pos] + 1) {}
    pos += 5; // zero label + qtype + qclass
    @memcpy(resp_buf[0..pos], query_pkt[0..pos]);
    resp_buf[2] = 0x81;
    resp_buf[3] = 0xa0; // RA + AD
    @memset(resp_buf[6..12], 0);
    resp_buf[7] = 1; // ANCOUNT=1
    const rr = [_]u8{
        0xc0, 0x0c,
        0x00, 0x01,
        0x00, 0x01,
        0x00, 0x00,
        0x01, 0x2c,
        0x00, 0x04,
        93,   184,
        216,  34,
    };
    @memcpy(resp_buf[pos .. pos + rr.len], &rr);
    const resp_pkt = resp_buf[0 .. pos + rr.len];

    var plain_out: std.Io.Writer.Allocating = .init(a);
    defer plain_out.deinit();
    opts.color_enabled = false;
    try qiz.output.printResponse(&plain_out.writer, a, &opts, .udp, 0, query_pkt, resp_pkt, 12, 0, .http1, null);

    var color_out: std.Io.Writer.Allocating = .init(a);
    defer color_out.deinit();
    opts.color_enabled = true;
    try qiz.output.printResponse(&color_out.writer, a, &opts, .udp, 0, query_pkt, resp_pkt, 12, 0, .http1, null);

    try std.testing.expect(std.mem.find(u8, plain_out.written(), "\x1b[") == null);
    try std.testing.expect(std.mem.find(u8, color_out.written(), "\x1b[32mNOERROR\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, color_out.written(), "\x1b[35mA\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, color_out.written(), "\x1b[1;36mAnswers\x1b[0m\x1b[2m (1)\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, color_out.written(), "\x1b[1m93.184.216.34\x1b[0m") != null);
    try expectBalancedAnsi(color_out.written());

    const stripped = try stripAnsi(a, color_out.written());
    defer a.free(stripped);
    try std.testing.expectEqualStrings(plain_out.written(), stripped);

    opts.verbose = true;
    var v_plain_out: std.Io.Writer.Allocating = .init(a);
    defer v_plain_out.deinit();
    opts.color_enabled = false;
    try qiz.output.printResponse(&v_plain_out.writer, a, &opts, .udp, 0, query_pkt, resp_pkt, 12, 0, .http1, null);

    var v_color_out: std.Io.Writer.Allocating = .init(a);
    defer v_color_out.deinit();
    opts.color_enabled = true;
    try qiz.output.printResponse(&v_color_out.writer, a, &opts, .udp, 0, query_pkt, resp_pkt, 12, 0, .http1, null);

    try expectBalancedAnsi(v_color_out.written());
    const v_stripped = try stripAnsi(a, v_color_out.written());
    defer a.free(v_stripped);
    try std.testing.expectEqualStrings(v_plain_out.written(), v_stripped);
}

test "colored verify and rdap outputs strip identically to plain outputs" {
    var opts = try qiz.cli.parse(a, &.{ "verify", "@1.1.1.1", "example.com", "A" });
    defer opts.deinit(a);

    var vr: qiz.dnssec_types.VerifyResult = .{
        .status = .secure,
        .query_name = try a.dupe(u8, "example.com."),
        .query_type = 1,
        .server_host = try a.dupe(u8, "1.1.1.1"),
        .server_port = 53,
        .protocol = .udp,
        .response_rcode = 0,
        .total_queries = 4,
        .elapsed_ms = 25,
    };
    defer vr.deinit(a);
    try vr.addChainStepUnique(a, ".", .secure);
    try vr.addChainStepUnique(a, "com.", .secure);
    try vr.addChainStepUnique(a, "example.com.", .secure);

    var v_plain: std.Io.Writer.Allocating = .init(a);
    defer v_plain.deinit();
    opts.color_enabled = false;
    try qiz.verify_output.print(&v_plain.writer, a, &opts, &vr);

    var v_color: std.Io.Writer.Allocating = .init(a);
    defer v_color.deinit();
    opts.color_enabled = true;
    try qiz.verify_output.print(&v_color.writer, a, &opts, &vr);

    try std.testing.expect(std.mem.find(u8, v_color.written(), "\x1b[1;32mSECURE\x1b[0m") != null);
    try expectBalancedAnsi(v_color.written());
    const v_stripped = try stripAnsi(a, v_color.written());
    defer a.free(v_stripped);
    try std.testing.expectEqualStrings(v_plain.written(), v_stripped);

    // RDAP output
    var rdap_opts = try qiz.cli.parse(a, &.{ "whois", "example.com" });
    defer rdap_opts.deinit(a);
    const rdap_res: qiz.rdap.Result = .{
        .target = .{ .kind = .domain, .value = try a.dupe(u8, "example.com") },
        .status = 200,
        .service = "RDAP.org",
        .final_url = try a.dupe(u8, "https://rdap.example/domain/example.com"),
        .body = try a.dupe(u8, "{\"objectClassName\":\"domain\",\"ldhName\":\"example.com\",\"secureDNS\":{\"delegationSigned\":true}}"),
        .elapsed_ms = 42,
        .attempts = .empty,
    };
    defer {
        a.free(rdap_res.target.value);
        a.free(rdap_res.final_url);
        a.free(rdap_res.body);
    }

    var r_plain: std.Io.Writer.Allocating = .init(a);
    defer r_plain.deinit();
    rdap_opts.color_enabled = false;
    try qiz.rdap_output.print(&r_plain.writer, a, &rdap_opts, &rdap_res);

    var r_color: std.Io.Writer.Allocating = .init(a);
    defer r_color.deinit();
    rdap_opts.color_enabled = true;
    try qiz.rdap_output.print(&r_color.writer, a, &rdap_opts, &rdap_res);

    try std.testing.expect(std.mem.find(u8, r_color.written(), "\x1b[32mHTTP 200\x1b[0m") != null);
    try std.testing.expect(std.mem.find(u8, r_color.written(), "\x1b[32msigned\x1b[0m") != null);
    try expectBalancedAnsi(r_color.written());
    const r_stripped = try stripAnsi(a, r_color.written());
    defer a.free(r_stripped);
    try std.testing.expectEqualStrings(r_plain.written(), r_stripped);
}
