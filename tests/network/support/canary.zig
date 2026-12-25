// Shared candidate runner and structured response assertions for public network tests.
const std = @import("std");
const host = @import("host_io");
const paths = @import("test_paths");

pub const io = std.testing.io;
pub const allocator = std.testing.allocator;

pub const Candidate = struct {
    label: []const u8,
    args: []const []const u8,
    timeout_ms: u32 = 8000,
    process_timeout_s: u32 = 25,
    expected_exit: u8 = 0,
};

pub const RunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: RunOutcome) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
    }
};

pub const SniExpect = union(enum) {
    any,
    expect_null,
    expect_non_null,
    exact: []const u8,
};

pub const EdnsExpect = enum {
    any,
    present,
    absent,
};

pub const DnsJsonExpect = struct {
    query_name: ?[]const u8 = null,
    query_type: ?[]const u8 = null,
    query_class: ?[]const u8 = null,
    query_id: ?u16 = null,
    query_rd: ?bool = null,
    query_cd: ?bool = null,
    query_ad: ?bool = null,
    rcode: []const u8 = "NOERROR",
    min_answers: usize = 1,
    resp_aa: ?bool = null,
    resp_tc: ?bool = null,
    resp_rd: ?bool = null,
    resp_ad: ?bool = null,
    resp_cd: ?bool = null,
    protocol: ?[]const u8 = null,
    port: ?u16 = null,
    tls_sni: SniExpect = .any,
    tls_insecure: ?bool = null,
    http_version: ?[]const u8 = null,
    http_version_auto: bool = false,
    http_method: ?[]const u8 = null,
    http_path: ?[]const u8 = null,
    tcp_fallback: ?bool = null,
    edns: EdnsExpect = .any,
    edns_do: ?bool = null,
    required_edns_option: ?[]const u8 = null,
    ecs_address: ?[]const u8 = null,
    ecs_source_prefix: ?i64 = null,
    cookie_client: ?[]const u8 = null,
    require_cookie_server: bool = false,
    required_answer_type: ?[]const u8 = null,
    answer_data_contains: ?[]const u8 = null,
    require_ipv4_answer: bool = false,
    require_ipv6_answer: bool = false,
    require_mx_structured: bool = false,
};

pub const BenchJsonExpect = struct {
    total: ?i64 = null,
    min_success: i64,
    max_failed: i64 = 0,
    min_noerror: i64 = 0,
    server_count: ?usize = null,
};

pub fn runQiz(args: []const []const u8, timeout_ms: u32, process_timeout_s: u32) !RunOutcome {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(allocator);
    try argv.append(allocator, paths.binary);

    var opt_end: usize = args.len;
    for (args, 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--")) {
            opt_end = i;
            break;
        }
    }
    try argv.appendSlice(allocator, args[0..opt_end]);

    var timeout_buf: [16]u8 = undefined;
    if (!hasTimeoutFlag(args[0..opt_end])) {
        const timeout_text = try std.fmt.bufPrint(&timeout_buf, "{d}ms", .{timeout_ms});
        try argv.appendSlice(allocator, &.{ "--timeout", timeout_text });
    }
    if (opt_end < args.len) {
        try argv.appendSlice(allocator, args[opt_end..]);
    }

    const result = try host.capture(allocator, io, .{
        .argv = argv.items,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(process_timeout_s), .clock = .awake } },
        .stdout_limit = .limited(2 * 1024 * 1024),
        .stderr_limit = .limited(1024 * 1024),
    });
    return .{
        .term = result.term,
        .stdout = result.stdout,
        .stderr = result.stderr,
    };
}

/// Runs public candidates in order until one exits with `expected_exit` and passes `validate`.
/// Prints diagnostic details only when every candidate fails.
pub fn runCandidates(
    scope: []const u8,
    candidates: []const Candidate,
    context: anytype,
    comptime validate: anytype,
) !void {
    if (candidates.len == 0) return error.NoCandidates;

    var failure_log: std.Io.Writer.Allocating = .init(allocator);
    defer failure_log.deinit();
    var last_err: anyerror = error.AllCandidatesFailed;

    for (candidates) |cand| {
        const outcome = runQiz(cand.args, cand.timeout_ms, cand.process_timeout_s) catch |err| {
            last_err = err;
            try failure_log.writer.print("[{s}/{s}] spawn/capture error: {s}\n", .{ scope, cand.label, @errorName(err) });
            continue;
        };
        defer outcome.deinit();

        const expected_term: std.process.Child.Term = .{ .exited = cand.expected_exit };
        if (!std.meta.eql(outcome.term, expected_term)) {
            last_err = error.CommandFailed;
            try failure_log.writer.print(
                "[{s}/{s}] exited {any} (expected {d})\nstdout: {s}\nstderr: {s}\n",
                .{ scope, cand.label, outcome.term, cand.expected_exit, trimPreview(outcome.stdout), trimPreview(outcome.stderr) },
            );
            continue;
        }

        validate(context, outcome.stdout) catch |err| {
            last_err = err;
            try failure_log.writer.print(
                "[{s}/{s}] validation failed ({s})\nstdout: {s}\nstderr: {s}\n",
                .{ scope, cand.label, @errorName(err), trimPreview(outcome.stdout), trimPreview(outcome.stderr) },
            );
            continue;
        };

        return;
    }

    std.debug.print("[{s}] all {d} public candidates failed:\n{s}", .{ scope, candidates.len, failure_log.written() });
    return last_err;
}

pub fn runSingle(
    scope: []const u8,
    args: []const []const u8,
    timeout_ms: u32,
    process_timeout_s: u32,
    context: anytype,
    comptime validate: anytype,
) !void {
    const single = [_]Candidate{.{
        .label = scope,
        .args = args,
        .timeout_ms = timeout_ms,
        .process_timeout_s = process_timeout_s,
    }};
    return runCandidates(scope, &single, context, validate);
}

pub fn expectIpv4Lines(_: void, output: []const u8) !void {
    var lines = std.mem.tokenizeAny(u8, output, "\r\n");
    var found = false;
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0) continue;
        _ = try std.Io.net.Ip4Address.parse(trimmed, 0);
        found = true;
    }
    if (!found) return error.EmptyAnswer;
}

pub fn expectIpv6Lines(_: void, output: []const u8) !void {
    var lines = std.mem.tokenizeAny(u8, output, "\r\n");
    var found = false;
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0) continue;
        _ = try std.Io.net.Ip6Address.parse(trimmed, 0);
        found = true;
    }
    if (!found) return error.EmptyAnswer;
}

pub fn expectContainsAll(needles: []const []const u8, output: []const u8) !void {
    for (needles) |needle| {
        if (std.mem.find(u8, output, needle) == null) return error.MissingExpectedText;
    }
}

pub fn expectContainsAny(needles: []const []const u8, output: []const u8) !void {
    for (needles) |needle| {
        if (std.mem.find(u8, output, needle) != null) return;
    }
    return error.MissingExpectedText;
}

pub fn expectDnsJson(expected: DnsJsonExpect, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, stdout, .{});
    defer parsed.deinit();
    try validateDnsJsonValue(expected, parsed.value);
}

pub fn validateDnsJsonValue(expected: DnsJsonExpect, root_val: std.json.Value) !void {
    if (root_val != .object) return error.ExpectedJsonObject;
    const root = root_val.object;
    if (root.get("error") != null) return error.QueryErrorInJson;

    const query = try requireObject(root, "query");
    if (expected.query_name) |name| {
        const actual = try requireString(query, "name");
        if (!std.ascii.eqlIgnoreCase(actual, name)) return error.UnexpectedQueryName;
    }
    if (expected.query_type) |qtype| {
        const actual = try requireString(query, "type");
        if (!std.mem.eql(u8, actual, qtype)) return error.UnexpectedQueryType;
    }
    if (expected.query_class) |qclass| {
        const actual = try requireString(query, "class");
        if (!std.mem.eql(u8, actual, qclass)) return error.UnexpectedQueryClass;
    }
    const qid = try requireInt(query, "id");
    if (qid < 0 or qid > std.math.maxInt(u16)) return error.UnexpectedQueryId;
    if (expected.query_id) |want_id| {
        if (qid != want_id) return error.UnexpectedQueryId;
    }

    const qflags = try requireObject(query, "flags");
    if (expected.query_rd) |want| if ((try requireBool(qflags, "rd")) != want) return error.UnexpectedQueryRdFlag;
    if (expected.query_cd) |want| if ((try requireBool(qflags, "cd")) != want) return error.UnexpectedQueryCdFlag;
    if (expected.query_ad) |want| if ((try requireBool(qflags, "ad")) != want) return error.UnexpectedQueryAdFlag;

    const response = try requireObject(root, "response");
    const rcode = try requireString(response, "rcode");
    if (!std.mem.eql(u8, rcode, expected.rcode)) return error.UnexpectedRcode;

    const rflags = try requireObject(response, "flags");
    if (expected.resp_aa) |want| if ((try requireBool(rflags, "aa")) != want) return error.UnexpectedResponseAaFlag;
    if (expected.resp_tc) |want| if ((try requireBool(rflags, "tc")) != want) return error.UnexpectedResponseTcFlag;
    if (expected.resp_rd) |want| if ((try requireBool(rflags, "rd")) != want) return error.UnexpectedResponseRdFlag;
    if (expected.resp_ad) |want| if ((try requireBool(rflags, "ad")) != want) return error.UnexpectedResponseAdFlag;
    if (expected.resp_cd) |want| if ((try requireBool(rflags, "cd")) != want) return error.UnexpectedResponseCdFlag;

    const sections = try requireObject(response, "sections");
    const answers = try requireArray(sections, "answer");
    if (answers.items.len < expected.min_answers) return error.TooFewAnswers;

    var found_type = expected.required_answer_type == null;
    var found_data = expected.answer_data_contains == null;
    var found_ipv4 = !expected.require_ipv4_answer;
    var found_ipv6 = !expected.require_ipv6_answer;
    var found_mx = !expected.require_mx_structured;

    for (answers.items) |ans_val| {
        if (ans_val != .object) return error.ExpectedAnswerObject;
        const ans = ans_val.object;
        const rtype = try requireString(ans, "type");
        const data = try requireString(ans, "data");

        if (expected.required_answer_type) |want_type| {
            if (std.mem.eql(u8, rtype, want_type)) found_type = true;
        }
        if (expected.answer_data_contains) |needle| {
            if (containsIgnoreCase(data, needle)) found_data = true;
        }
        if (expected.require_ipv4_answer and std.mem.eql(u8, rtype, "A")) {
            const addr = try requireString(ans, "address");
            _ = try std.Io.net.Ip4Address.parse(addr, 0);
            found_ipv4 = true;
        }
        if (expected.require_ipv6_answer and std.mem.eql(u8, rtype, "AAAA")) {
            const addr = try requireString(ans, "address");
            _ = try std.Io.net.Ip6Address.parse(addr, 0);
            found_ipv6 = true;
        }
        if (expected.require_mx_structured and std.mem.eql(u8, rtype, "MX")) {
            _ = try requireInt(ans, "preference");
            const exchange = try requireString(ans, "exchange");
            if (exchange.len > 0) found_mx = true;
        }
    }
    if (!found_type) return error.MissingExpectedAnswerType;
    if (!found_data) return error.MissingExpectedAnswerData;
    if (!found_ipv4) return error.MissingValidIpv4Answer;
    if (!found_ipv6) return error.MissingValidIpv6Answer;
    if (!found_mx) return error.MissingStructuredMxAnswer;

    const server = try requireObject(root, "server");
    if (expected.protocol) |proto| {
        const actual = try requireString(server, "protocol");
        if (!std.mem.eql(u8, actual, proto)) return error.UnexpectedProtocol;
    }
    if (expected.port) |want_port| {
        const actual_port = try requireInt(server, "port");
        if (actual_port != want_port) return error.UnexpectedPort;
    }

    if (expected.tls_sni != .any or expected.tls_insecure != null) {
        const tls = try requireObject(server, "tls");
        const sni_val = tls.get("server_name") orelse return error.MissingTlsServerName;
        switch (expected.tls_sni) {
            .any => {},
            .expect_null => if (sni_val != .null) return error.ExpectedNullTlsSni,
            .expect_non_null => if (sni_val != .string or sni_val.string.len == 0) return error.ExpectedNonNullTlsSni,
            .exact => |want_sni| {
                if (sni_val != .string or !std.mem.eql(u8, sni_val.string, want_sni)) return error.UnexpectedTlsSni;
            },
        }
        if (expected.tls_insecure) |want_insecure| {
            if ((try requireBool(tls, "insecure")) != want_insecure) return error.UnexpectedTlsInsecure;
        }
    }

    if (expected.http_version != null or expected.http_version_auto or expected.http_method != null or expected.http_path != null) {
        const http = try requireObject(server, "http");
        const actual_version = try requireString(http, "version");
        if (expected.http_version) |want_ver| {
            if (!std.mem.eql(u8, actual_version, want_ver)) return error.UnexpectedHttpVersion;
        }
        if (expected.http_version_auto) {
            if (!std.mem.eql(u8, actual_version, "2") and !std.mem.eql(u8, actual_version, "1.1")) {
                return error.UnexpectedAutoHttpVersion;
            }
        }
        if (expected.http_method) |want_method| {
            const actual_method = try requireString(http, "method");
            if (!std.mem.eql(u8, actual_method, want_method)) return error.UnexpectedHttpMethod;
        }
        if (expected.http_path) |want_path| {
            const actual_path = try requireString(http, "path");
            if (!std.mem.eql(u8, actual_path, want_path)) return error.UnexpectedHttpPath;
        }
    }

    const timing = try requireObject(root, "timing");
    if (expected.tcp_fallback) |want_fb| {
        if ((try requireBool(timing, "tcp_fallback")) != want_fb) return error.UnexpectedTcpFallback;
    }

    const edns_val = root.get("edns");
    switch (expected.edns) {
        .any => {},
        .absent => if (edns_val != null) return error.UnexpectedEdnsPresent,
        .present => if (edns_val == null or edns_val.? != .object) return error.MissingEdnsObject,
    }

    const has_edns_opt_detail = expected.ecs_address != null or expected.ecs_source_prefix != null or
        expected.cookie_client != null or expected.require_cookie_server;
    if (has_edns_opt_detail and expected.required_edns_option == null) return error.InvalidExpectation;

    if (expected.edns_do != null or expected.required_edns_option != null) {
        if (edns_val == null or edns_val.? != .object) return error.MissingEdnsObject;
        const edns = edns_val.?.object;
        if (expected.edns_do) |want_do| {
            if ((try requireBool(edns, "do")) != want_do) return error.UnexpectedEdnsDo;
        }
        const opts = try requireArray(edns, "options");
        if (expected.required_edns_option) |want_opt| {
            var found_opt = false;
            for (opts.items) |opt_val| {
                if (opt_val != .object) continue;
                const opt = opt_val.object;
                const name = opt.get("name") orelse continue;
                if (name != .string or !std.mem.eql(u8, name.string, want_opt)) continue;
                if (expected.ecs_address) |want_addr| {
                    const addr = try requireString(opt, "address");
                    if (!std.mem.eql(u8, addr, want_addr)) return error.UnexpectedEcsAddress;
                }
                if (expected.ecs_source_prefix) |want_prefix| {
                    const prefix = try requireInt(opt, "source_prefix");
                    if (prefix != want_prefix) return error.UnexpectedEcsPrefix;
                }
                if (expected.cookie_client) |want_client| {
                    const client = try requireString(opt, "client");
                    if (!std.ascii.eqlIgnoreCase(client, want_client)) return error.UnexpectedCookieClient;
                }
                if (expected.require_cookie_server) {
                    const server_cookie = try requireString(opt, "server");
                    if (server_cookie.len == 0) return error.MissingCookieServer;
                }
                found_opt = true;
                break;
            }
            if (!found_opt) return error.MissingRequiredEdnsOption;
        }
    }
}

pub fn expectBenchJson(expected: BenchJsonExpect, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, stdout, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ExpectedJsonObject;
    const bench = try requireObject(parsed.value.object, "bench");
    const total = try requireInt(bench, "total");
    const success = try requireInt(bench, "success");
    const failed = try requireInt(bench, "failed");
    if (expected.total) |want_total| {
        if (total != want_total) return error.UnexpectedBenchTotal;
    } else if (total < expected.min_success) {
        return error.UnexpectedBenchTotal;
    }
    if (success < expected.min_success) return error.TooFewBenchSuccesses;
    if (failed > expected.max_failed) return error.TooManyBenchFailures;

    if (expected.min_noerror > 0) {
        const rcodes = try requireObject(bench, "rcodes");
        const noerror = try requireInt(rcodes, "NOERROR");
        if (noerror < expected.min_noerror) return error.TooFewNoerrorResponses;
    }
    if (expected.server_count) |want_servers| {
        if (want_servers != 1) return error.UnexpectedServerCount;
        const srv = try requireObject(bench, "server");
        _ = try requireString(srv, "address");
    }
}

pub fn requireObject(obj: std.json.ObjectMap, key: []const u8) !std.json.ObjectMap {
    const val = obj.get(key) orelse return error.MissingJsonField;
    if (val != .object) return error.UnexpectedJsonFieldType;
    return val.object;
}

pub fn requireArray(obj: std.json.ObjectMap, key: []const u8) !std.json.Array {
    const val = obj.get(key) orelse return error.MissingJsonField;
    if (val != .array) return error.UnexpectedJsonFieldType;
    return val.array;
}

pub fn requireString(obj: std.json.ObjectMap, key: []const u8) ![]const u8 {
    const val = obj.get(key) orelse return error.MissingJsonField;
    if (val != .string) return error.UnexpectedJsonFieldType;
    return val.string;
}

pub fn requireInt(obj: std.json.ObjectMap, key: []const u8) !i64 {
    const val = obj.get(key) orelse return error.MissingJsonField;
    if (val != .integer) return error.UnexpectedJsonFieldType;
    return val.integer;
}

pub fn requireBool(obj: std.json.ObjectMap, key: []const u8) !bool {
    const val = obj.get(key) orelse return error.MissingJsonField;
    if (val != .bool) return error.UnexpectedJsonFieldType;
    return val.bool;
}

fn hasTimeoutFlag(args: []const []const u8) bool {
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--timeout") or
            std.mem.startsWith(u8, arg, "--timeout=") or
            std.mem.startsWith(u8, arg, "-T"))
        {
            return true;
        }
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn trimPreview(text: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const limit: usize = 600;
    return if (trimmed.len > limit) trimmed[0..limit] else trimmed;
}
