// Command-line argument scanner and option parser for qiz.
const std = @import("std");
const options_mod = @import("../options.zig");
const parse_values = @import("parse_values.zig");
const diagnostic = @import("diagnostic.zig");
const Options = options_mod.Options;

pub const Diagnostic = diagnostic.Diagnostic;

pub fn parse(allocator: std.mem.Allocator, args: []const []const u8) !Options {
    return parseWithDiagnostic(allocator, args, null);
}

pub fn parseWithDiagnostic(allocator: std.mem.Allocator, args: []const []const u8, diag: ?*Diagnostic) !Options {
    var failing_token: []const u8 = "";
    var failing_value: ?[]const u8 = null;
    var active_protocol: options_mod.Protocol = .udp;
    var duration_requires_unit = false;
    return parseInner(allocator, args, &failing_token, &failing_value, &active_protocol, &duration_requires_unit) catch |err| {
        if (diag) |d| formatParseDiagnostic(d, err, failing_token, failing_value, active_protocol, duration_requires_unit);
        return err;
    };
}

fn parseInner(
    allocator: std.mem.Allocator,
    args: []const []const u8,
    failing_token: *[]const u8,
    failing_value: *?[]const u8,
    active_protocol: *options_mod.Protocol,
    duration_requires_unit: *bool,
) !Options {
    var opts: Options = .{};
    errdefer opts.deinit(allocator);
    var positionals: [3][]const u8 = undefined;
    var pos_len: usize = 0;
    var end_of_options = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        failing_token.* = arg;
        failing_value.* = null;
        active_protocol.* = opts.protocol;
        duration_requires_unit.* = false;
        if (i == 0) {
            if (std.mem.eql(u8, arg, "diff")) {
                opts.command = .diff;
                continue;
            }
            if (std.mem.eql(u8, arg, "check")) {
                opts.command = .check;
                opts.max_queries = 128;
                continue;
            }
            if (std.mem.eql(u8, arg, "bench")) {
                opts.command = .bench;
                opts.retries = 0;
                continue;
            }
            if (std.mem.eql(u8, arg, "trace")) {
                opts.command = .trace;
                continue;
            }
            if (std.mem.eql(u8, arg, "verify")) {
                opts.command = .verify;
                continue;
            }
            if (std.mem.eql(u8, arg, "whois")) {
                opts.command = .rdap;
                opts.retries = 0;
                continue;
            }
        }

        if (end_of_options) {
            try pushPositional(&positionals, &pos_len, arg);
            continue;
        }
        if (std.mem.eql(u8, arg, "--")) {
            end_of_options = true;
            continue;
        }
        if (arg.len >= 2 and arg[0] == '-' and arg[1] != '-') {
            try parseShortCluster(allocator, args, &i, &opts, failing_value, duration_requires_unit);
            continue;
        }
        if (std.mem.eql(u8, arg, "--help")) {
            opts.help = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--version")) {
            opts.version = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--verbose")) {
            opts.verbose = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ipv4")) {
            opts.address_family = .ipv4;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ipv6")) {
            opts.address_family = .ipv6;
            continue;
        }
        if (std.mem.eql(u8, arg, "--idn")) {
            opts.idn_enabled = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-idn")) {
            opts.idn_enabled = false;
            continue;
        }
        if (std.mem.eql(u8, arg, "--search")) {
            opts.search = true;
            opts.search_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-search")) {
            opts.search = false;
            opts.search_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--ndots", failing_value)) |val| {
            const parsed = std.fmt.parseInt(u8, val, 10) catch return error.InvalidNdots;
            if (parsed > 15) return error.InvalidNdots;
            opts.ndots = parsed;
            if (!opts.search_options_set) opts.search = true;
            opts.search_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--shuffle")) {
            opts.bench_shuffle = true;
            opts.bench_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--progress")) {
            opts.bench_progress = true;
            opts.bench_options_set = true;
            continue;
        }
        if (arg.len >= 1 and arg[0] == '@') {
            if (arg.len == 1) return error.InvalidServer;
            try parse_values.appendServer(allocator, &opts, arg[1..], opts.port_override);
            continue;
        }

        if (try optionValue(args, &i, "--reverse", failing_value)) |val| {
            try applyReverse(allocator, &opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--type", failing_value)) |val| {
            try parse_values.setQueryType(allocator, &opts, val);
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--file", failing_value)) |val| {
            opts.query_file = val;
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--class", failing_value)) |val| {
            opts.qclass = try parse_values.parseClass(val);
            opts.qclass_explicit = true;
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--port", failing_value)) |val| {
            try applyPort(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--protocol", failing_value)) |val| {
            try parse_values.setProtocol(&opts, try parse_values.parseProtocol(val));
            continue;
        }
        if (std.mem.eql(u8, arg, "--udp")) {
            try parse_values.setProtocol(&opts, .udp);
            continue;
        }
        if (std.mem.eql(u8, arg, "--tcp")) {
            try parse_values.setProtocol(&opts, .tcp);
            continue;
        }
        if (std.mem.eql(u8, arg, "--dot")) {
            try parse_values.setProtocol(&opts, .dot);
            continue;
        }
        if (std.mem.eql(u8, arg, "--doh")) {
            try parse_values.setProtocol(&opts, .doh);
            continue;
        }
        if (std.mem.eql(u8, arg, "--doq")) {
            try parse_values.setProtocol(&opts, .doq);
            continue;
        }
        if (try optionValue(args, &i, "--server", failing_value)) |val| {
            try parse_values.appendServer(allocator, &opts, val, opts.port_override);
            continue;
        }
        if (try optionValue(args, &i, "--bind", failing_value)) |val| {
            try parse_values.parseBind(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--tls-server-name", failing_value)) |val| {
            opts.tls_server_name = val;
            opts.tls_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--tls-ca-file", failing_value)) |val| {
            opts.tls_ca_file = val;
            opts.tls_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--root", failing_value)) |val| {
            try parse_values.appendTraceRoot(allocator, &opts, val);
            continue;
        }
        if (std.mem.eql(u8, arg, "--follow-cname")) {
            opts.trace_follow_cname = true;
            continue;
        }
        if (try optionValue(args, &i, "--max-queries", failing_value)) |val| {
            opts.max_queries = try std.fmt.parseInt(u32, val, 10);
            opts.max_queries_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--trust-anchor", failing_value)) |val| {
            try opts.verify_trust_anchors.append(allocator, val);
            opts.verify_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--trust-anchor-file", failing_value)) |val| {
            try opts.verify_trust_anchor_files.append(allocator, val);
            opts.verify_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-default-anchors")) {
            opts.verify_no_default_anchors = true;
            opts.verify_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--verify-time", failing_value)) |val| {
            opts.verify_time = val;
            opts.verify_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--iterative")) {
            opts.verify_iterative = true;
            opts.verify_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--proxy", failing_value)) |val| {
            opts.proxy = try parse_values.parseProxy(val);
            continue;
        }
        if (std.mem.eql(u8, arg, "--insecure")) {
            opts.insecure = true;
            opts.tls_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-proxy")) {
            opts.proxy = null;
            continue;
        }
        if (try optionValue(args, &i, "--compare", failing_value)) |val| {
            try parse_values.addDiffCompare(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--ttl-tolerance", failing_value)) |val| {
            opts.diff_ttl_tolerance = try parse_values.parseDurationSec(val);
            opts.diff_compare.ttl = true;
            opts.diff_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--parent", failing_value)) |val| {
            try parse_values.appendCheckParent(allocator, &opts, val);
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-tcp-check")) {
            opts.check_tcp = false;
            opts.check_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-edns-check")) {
            opts.check_edns = false;
            opts.check_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--doh-path", failing_value)) |val| {
            opts.doh_path = val;
            opts.doh_path_set = true;
            for (opts.servers.items) |*server| {
                if (opts.command == .diff and server.doh_path_explicit) continue;
                server.doh_path = val;
            }
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (try optionValue(args, &i, "--doh-method", failing_value)) |val| {
            opts.doh_method = try parse_values.parseDohMethod(val);
            opts.doh_method_set = true;
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (try optionValue(args, &i, "--doh-header", failing_value)) |val| {
            try parse_values.appendDohHeader(allocator, &opts, val);
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (try optionValue(args, &i, "--http-version", failing_value)) |val| {
            opts.http_version = try parse_values.parseHttpVersion(val);
            opts.http_version_set = true;
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (std.mem.eql(u8, arg, "--http1")) {
            opts.http_version = .http1;
            opts.http_version_set = true;
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (std.mem.eql(u8, arg, "--http2")) {
            opts.http_version = .http2;
            opts.http_version_set = true;
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (std.mem.eql(u8, arg, "--http3")) {
            opts.http_version = .http3;
            opts.http_version_set = true;
            try parse_values.implyDoh(&opts);
            continue;
        }
        if (std.mem.eql(u8, arg, "--tcp-fallback")) {
            opts.tcp_fallback = true;
            opts.tcp_fallback_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-tcp-fallback")) {
            opts.tcp_fallback = false;
            opts.tcp_fallback_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--rd")) {
            opts.rd = true;
            opts.dns_flags_set = true;
            opts.trace_fixed_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-rd")) {
            opts.rd = false;
            opts.dns_flags_set = true;
            opts.trace_fixed_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--cd")) {
            opts.cd = true;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-cd")) {
            opts.cd = false;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ad")) {
            opts.ad = true;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-ad")) {
            opts.ad = false;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--edns")) {
            opts.edns = true;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-edns")) {
            opts.edns = false;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--dnssec")) {
            opts.dnssec_ok = true;
            opts.dns_flags_set = true;
            opts.trace_fixed_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-dnssec")) {
            opts.dnssec_ok = false;
            opts.dns_flags_set = true;
            opts.trace_fixed_flags_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--edns-option", failing_value)) |val| {
            try parse_values.appendRawEdnsOption(allocator, &opts, val);
            opts.edns_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--bufsize", failing_value)) |val| {
            opts.udp_size = try std.fmt.parseInt(u16, val, 10);
            opts.udp_size_set = true;
            opts.edns_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--ecs", failing_value)) |val| {
            opts.ecs = val;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-ecs")) {
            opts.ecs = null;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--cookie")) {
            opts.cookie = "";
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--cookie=")) {
            const val = arg["--cookie=".len..];
            if (val.len == 0) {
                failing_value.* = val;
                return error.InvalidCookie;
            }
            opts.cookie = val;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-cookie")) {
            opts.cookie = null;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--nsid")) {
            opts.nsid = true;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-nsid")) {
            opts.nsid = false;
            opts.edns_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--padding", failing_value)) |val| {
            opts.padding = try parse_values.parsePadding(val);
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-padding")) {
            opts.padding = null;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--short")) {
            opts.short_requested = true;
            opts.short_option_set = true;
            opts.output = .short;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-short")) {
            opts.short_requested = false;
            opts.short_option_set = true;
            if (opts.output == .short) opts.output = if (opts.json_requested) .json else .human;
            continue;
        }
        if (std.mem.eql(u8, arg, "--json")) {
            opts.json_requested = true;
            opts.output = .json;
            continue;
        }
        if (try optionValue(args, &i, "--color", failing_value)) |val| {
            opts.color = try parse_values.parseColorMode(val);
            continue;
        }
        if (try optionValue(args, &i, "--timeout", failing_value)) |val| {
            try applyTimeout(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--rdap-base", failing_value)) |val| {
            opts.rdap_base = val;
            continue;
        }
        if (try optionValue(args, &i, "--retries", failing_value)) |val| {
            opts.retries = try std.fmt.parseInt(u8, val, 10);
            opts.retries_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--count", failing_value)) |val| {
            try applyCount(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--duration", failing_value)) |val| {
            duration_requires_unit.* = true;
            try applyDuration(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--file-mode", failing_value)) |val| {
            opts.bench_file_mode = try parse_values.parseBenchFileMode(val);
            opts.bench_file_mode_set = true;
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--fail", failing_value)) |val| {
            try parse_values.addFailCondition(&opts, val);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--random-label", failing_value)) |val| {
            opts.bench_random_label_len = try std.fmt.parseInt(u8, val, 10);
            opts.bench_random_label_set = true;
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--rate", failing_value)) |val| {
            opts.bench_rate = try std.fmt.parseInt(u32, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--connections", failing_value)) |val| {
            opts.bench_connections = try std.fmt.parseInt(u32, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--seed", failing_value)) |val| {
            opts.bench_seed = try std.fmt.parseInt(u64, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--warmup", failing_value)) |val| {
            try parse_values.parseWarmup(&opts, val);
            opts.bench_warmup_set = true;
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--concurrency", failing_value)) |val| {
            try applyConcurrency(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--jsonl", failing_value)) |val| {
            opts.bench_jsonl = val;
            opts.bench_options_set = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return error.UnknownOption;

        try pushPositional(&positionals, &pos_len, arg);
    }

    if (opts.command == .rdap) {
        if (pos_len > 0) opts.setBorrowedName(allocator, positionals[0]);
        if (pos_len > 1) {
            failing_token.* = positionals[1];
            return error.TooManyPositionals;
        }
        if (!opts.timeout_set) opts.timeout_ms = options_mod.rdap_default_timeout_ms;
        return opts;
    }

    if (opts.command == .check) {
        if (pos_len > 0) opts.setBorrowedName(allocator, positionals[0]);
        if (pos_len > 1) {
            failing_token.* = positionals[1];
            return error.TooManyPositionals;
        }
        return opts;
    }

    if (opts.reverse and pos_len > 0) {
        failing_token.* = positionals[0];
        return error.ReversePositionalConflict;
    }
    if (!opts.reverse and pos_len > 0) opts.setBorrowedName(allocator, positionals[0]);
    if (pos_len > 1) {
        failing_token.* = positionals[1];
        if (opts.qtype_explicit) return error.TypeConflict;
        try parse_values.setQueryType(allocator, &opts, positionals[1]);
    }
    if (pos_len > 2) {
        failing_token.* = positionals[2];
        if (opts.qclass_explicit) return error.ClassConflict;
        opts.qclass = try parse_values.parseClass(positionals[2]);
        opts.qclass_explicit = true;
    }
    if (opts.reverse) {
        if (opts.qtype != 12) return error.ReverseTypeConflict;
        for (opts.query_types.items) |qt| {
            if (qt != 12) return error.ReverseTypeConflict;
        }
        for (opts.bench_types.items) |bt| {
            if (bt != 12) return error.ReverseTypeConflict;
        }
    }
    if (opts.command == .diff and opts.diff_compare.ttl and
        !opts.diff_compare.answer and !opts.diff_compare.authority and
        !opts.diff_compare.additional and !opts.diff_compare.flags)
    {
        opts.diff_compare.answer = true;
    }
    return opts;
}

fn redactFragment(text: []const u8) []const u8 {
    return if (std.mem.findScalar(u8, text, '#')) |idx| text[0..idx] else text;
}

fn formatParseDiagnostic(diag: *Diagnostic, err: anyerror, token: []const u8, value: ?[]const u8, protocol: options_mod.Protocol, duration_requires_unit: bool) void {
    const subject = value orelse token;
    const safe_subject = redactFragment(subject);
    switch (err) {
        error.UnknownOption => diag.set("unrecognized option '{s}'", .{token}),
        error.MissingOptionValue => diag.set("option '{s}' requires a value", .{token}),
        error.ProtocolConflict => diag.set("'{s}' conflicts with already selected protocol '{s}'", .{ safe_subject, @tagName(protocol) }),
        error.InvalidServer => diag.set("invalid server specification '{s}'", .{safe_subject}),
        error.InvalidServerOption => diag.set("invalid URI option on server '{s}' (supported: tls-server-name, tls-ca-file, insecure, http-version, http1..3, doh-method, doh-header)", .{safe_subject}),
        error.InvalidTraceRoot => diag.set("invalid trace root '{s}' (expected <ip|host>[:port] or [ipv6]:port)", .{subject}),
        error.InvalidDohHeader => diag.set("invalid DoH header '{s}' (expected name:value)", .{safe_subject}),
        error.ReservedDohHeader => diag.set("reserved DoH header '{s}' cannot be overridden", .{safe_subject}),
        error.UnsupportedProxyScheme => diag.set("unsupported proxy scheme '{s}' (only socks5:// is supported)", .{subject}),
        error.InvalidProxy => diag.set("invalid proxy '{s}' (expected socks5://[user:pass@]host:port)", .{subject}),
        error.Socks5CredentialTooLong => diag.set("SOCKS5 username/password exceeds 255 bytes in '{s}'", .{subject}),
        error.UnknownProtocol => diag.set("unknown protocol '{s}' (expected udp, tcp, dot, doh, or doq)", .{subject}),
        error.InvalidColor => diag.set("invalid --color value '{s}' (expected auto, always, or never)", .{subject}),
        error.UnknownDiffCompare => diag.set("unknown --compare value '{s}' (expected answer, authority, additional, flags, ttl, or all)", .{subject}),
        error.UnknownBenchFileMode => diag.set("unknown file mode '{s}' (expected cycle or random)", .{subject}),
        error.UnknownDohMethod => diag.set("unknown DoH method '{s}' (expected post or get)", .{subject}),
        error.UnknownHttpVersion => diag.set("unknown HTTP version '{s}' (expected 1.1, 2, or 3)", .{subject}),
        error.UnknownFailCondition => diag.set("unknown fail condition '{s}' (expected timeout, network, rcode, negative, idmismatch, or validation)", .{subject}),
        error.UnknownType => diag.set("unknown DNS query type '{s}'", .{subject}),
        error.TypeConflict => diag.set("cannot combine positional query type '{s}' with -t/--type", .{token}),
        error.MultipleTypesUnsupported => diag.set("multiple query types are only supported in 'qiz' query and 'qiz bench'", .{}),
        error.UnknownClass => diag.set("unknown DNS query class '{s}'", .{subject}),
        error.ClassConflict => diag.set("cannot combine positional query class '{s}' with --class", .{token}),
        error.InvalidAddress => diag.set("invalid IP address '{s}' for -r/--reverse", .{subject}),
        error.InvalidBindAddress => diag.set("invalid bind address '{s}' (expected addr[#port], ipv4:port, or [ipv6]:port)", .{subject}),
        error.InvalidEdnsOption => diag.set("invalid EDNS option '{s}' (expected code[:hex])", .{subject}),
        error.InvalidCookie => diag.set("invalid --cookie value '{s}' (expected 16 hex chars client cookie, or 32..80 hex chars with server cookie)", .{subject}),
        error.InvalidPadding => diag.set("invalid EDNS padding '{s}'", .{subject}),
        error.InvalidNdots => diag.set("invalid --ndots value '{s}' (expected integer 0..15)", .{subject}),
        error.InvalidDuration => if (duration_requires_unit)
            diag.set("invalid duration '{s}' (expected <n><ms|s|m|h>, e.g. 30s or 500ms)", .{subject})
        else
            diag.set("invalid duration '{s}' (expected <n>[ms|s|m|h], e.g. 2s or 500ms; bare number is ms)", .{subject}),
        error.InvalidTtlTolerance => diag.set("invalid --ttl-tolerance '{s}' (expected seconds or <n>[s|m|h|d])", .{subject}),
        error.ReverseTypeConflict => diag.set("-r/--reverse lookup requires PTR type", .{}),
        error.ReversePositionalConflict => diag.set("-r/--reverse cannot be combined with positional argument '{s}'", .{token}),
        error.TooManyPositionals => diag.set("unexpected extra positional argument '{s}'", .{token}),
        error.InvalidCharacter, error.Overflow => if (value) |v|
            diag.set("invalid numeric value '{s}' for '{s}'", .{ v, token })
        else
            diag.set("invalid numeric value for '{s}'", .{token}),
        else => {},
    }
}

fn parseShortCluster(
    allocator: std.mem.Allocator,
    args: []const []const u8,
    i: *usize,
    opts: *Options,
    out_value: *?[]const u8,
    duration_requires_unit: *bool,
) !void {
    const arg = args[i.*];
    var pos: usize = 1;
    while (pos < arg.len) : (pos += 1) {
        switch (arg[pos]) {
            'h' => opts.help = true,
            'V' => opts.version = true,
            'v' => opts.verbose = true,
            '4' => opts.address_family = .ipv4,
            '6' => opts.address_family = .ipv6,
            's' => {
                opts.short_requested = true;
                opts.short_option_set = true;
                opts.output = .short;
            },
            'j' => {
                opts.json_requested = true;
                opts.output = .json;
            },
            'i' => {
                opts.verify_iterative = true;
                opts.verify_options_set = true;
            },
            'r', 'R', 't', 'T', 'p', 'P', 'f', 'c', 'C', 'd' => |ch| {
                const val = try shortOptionValue(args, i, pos, out_value);
                switch (ch) {
                    'r' => try applyReverse(allocator, opts, val),
                    'R' => try parse_values.appendTraceRoot(allocator, opts, val),
                    't' => {
                        try parse_values.setQueryType(allocator, opts, val);
                        opts.dns_target_options_set = true;
                    },
                    'T' => try applyTimeout(opts, val),
                    'p' => try applyPort(opts, val),
                    'P' => try parse_values.setProtocol(opts, try parse_values.parseProtocol(val)),
                    'f' => {
                        opts.query_file = val;
                        opts.dns_target_options_set = true;
                    },
                    'c' => try applyCount(opts, val),
                    'C' => try applyConcurrency(opts, val),
                    'd' => {
                        duration_requires_unit.* = true;
                        try applyDuration(opts, val);
                    },
                    else => unreachable,
                }
                return;
            },
            else => return error.UnknownOption,
        }
    }
}

fn shortOptionValue(args: []const []const u8, i: *usize, pos: usize, out_value: *?[]const u8) ![]const u8 {
    const arg = args[i.*];
    if (pos + 1 < arg.len) {
        const val = if (arg[pos + 1] == '=') arg[pos + 2 ..] else arg[pos + 1 ..];
        out_value.* = val;
        return val;
    }
    i.* += 1;
    if (i.* >= args.len) return error.MissingOptionValue;
    out_value.* = args[i.*];
    return args[i.*];
}

fn applyReverse(allocator: std.mem.Allocator, opts: *Options, val: []const u8) !void {
    if (opts.qtype_explicit and opts.qtype != 12) return error.ReverseTypeConflict;
    const rev = try parse_values.reverseName(allocator, val);
    opts.setOwnedName(allocator, rev);
    opts.reverse = true;
    opts.qtype = 12;
    opts.dns_target_options_set = true;
}

fn applyPort(opts: *Options, val: []const u8) !void {
    const port = try std.fmt.parseInt(u16, val, 10);
    opts.port_override = port;
    opts.dns_target_options_set = true;
    for (opts.servers.items) |*server| {
        if (opts.command == .diff and (server.port_explicit or server.protocol_hint != null)) continue;
        server.port = port;
        if (opts.command != .diff) server.port_explicit = true;
    }
}

fn applyTimeout(opts: *Options, val: []const u8) !void {
    const ms = try parse_values.parseDurationMs(val);
    opts.timeout_ms = std.math.cast(u32, ms) orelse return error.Overflow;
    opts.timeout_set = true;
}

fn applyCount(opts: *Options, val: []const u8) !void {
    opts.bench_count = try std.fmt.parseInt(u32, val, 10);
    opts.bench_count_set = true;
    opts.bench_options_set = true;
}

fn applyConcurrency(opts: *Options, val: []const u8) !void {
    opts.bench_concurrency = try std.fmt.parseInt(u32, val, 10);
    opts.bench_options_set = true;
}

fn applyDuration(opts: *Options, val: []const u8) !void {
    opts.bench_duration_ms = try parse_values.parseDurationMsWithUnit(val);
    opts.bench_options_set = true;
}

fn pushPositional(positionals: *[3][]const u8, pos_len: *usize, arg: []const u8) !void {
    if (pos_len.* >= positionals.len) return error.TooManyPositionals;
    positionals[pos_len.*] = arg;
    pos_len.* += 1;
}

fn optionValue(args: []const []const u8, i: *usize, long: []const u8, out_value: *?[]const u8) !?[]const u8 {
    const arg = args[i.*];
    if (std.mem.eql(u8, arg, long)) {
        i.* += 1;
        if (i.* >= args.len) return error.MissingOptionValue;
        out_value.* = args[i.*];
        return args[i.*];
    }
    if (arg.len > long.len and std.mem.startsWith(u8, arg, long) and arg[long.len] == '=') {
        const val = arg[long.len + 1 ..];
        out_value.* = val;
        return val;
    }
    return null;
}
