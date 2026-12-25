// Command-line argument scanner and option parser for qiz.
const std = @import("std");
const options_mod = @import("../options.zig");
const parse_values = @import("parse_values.zig");
const diagnostic = @import("diagnostic.zig");
const Options = options_mod.Options;

pub const Diagnostic = diagnostic.Diagnostic;

const Slot = enum {
    help_version,
    address_family,
    protocol,
    http_version,
    port,
    reverse,
    file,
    timeout,
    color,
    class,
    ndots,
    bind,
    proxy,
    tls_server_name,
    tls_ca_file,
    doh_path,
    doh_method,
    bufsize,
    ecs,
    cookie,
    padding,
    retries,
    max_queries,
    ttl_tolerance,
    verify_time,
    rdap_base,
    count,
    duration,
    concurrency,
    rate,
    connections,
    warmup,
    file_mode,
    seed,
    random_label,
    jsonl,
    short,
    json,
    verbose,
    dnssec,
    insecure,
    search,
    no_idn,
    no_tcp_fallback,
    no_rd,
    cd,
    ad,
    no_edns,
    nsid,
    no_tcp_check,
    no_edns_check,
    iterative,
    no_default_anchors,
    follow_cname,
    shuffle,
    progress,
};

const SlotEntry = struct {
    member: u8,
    token: []const u8,
};

const SlotTracker = struct {
    entries: std.EnumArray(Slot, ?SlotEntry) = .initFill(null),

    fn claim(
        self: *SlotTracker,
        slot: Slot,
        member: u8,
        token: []const u8,
        first_token: *[]const u8,
        second_token: *[]const u8,
    ) !void {
        if (self.entries.get(slot)) |prev| {
            first_token.* = prev.token;
            second_token.* = token;
            return if (prev.member == member) error.DuplicateOption else error.OptionConflict;
        }
        self.entries.set(slot, .{ .member = member, .token = token });
    }
};

pub fn parse(allocator: std.mem.Allocator, args: []const []const u8) !Options {
    return parseWithDiagnostic(allocator, args, null);
}

pub fn parseWithDiagnostic(allocator: std.mem.Allocator, args: []const []const u8, diag: ?*Diagnostic) !Options {
    var failing_token: []const u8 = "";
    var failing_value: ?[]const u8 = null;
    var first_token: []const u8 = "";
    var second_token: []const u8 = "";
    var duration_requires_unit = false;
    return parseInner(allocator, args, &failing_token, &failing_value, &first_token, &second_token, &duration_requires_unit) catch |err| {
        if (diag) |d| formatParseDiagnostic(d, err, failing_token, failing_value, first_token, second_token, duration_requires_unit);
        return err;
    };
}

fn parseInner(
    allocator: std.mem.Allocator,
    args: []const []const u8,
    failing_token: *[]const u8,
    failing_value: *?[]const u8,
    first_token: *[]const u8,
    second_token: *[]const u8,
    duration_requires_unit: *bool,
) !Options {
    var opts: Options = .{};
    errdefer opts.deinit(allocator);
    var slots: SlotTracker = .{};
    var positionals: [3][]const u8 = undefined;
    var pos_len: usize = 0;
    var end_of_options = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        failing_token.* = arg;
        failing_value.* = null;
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
            try parseShortCluster(allocator, args, &i, &opts, &slots, failing_value, first_token, second_token, duration_requires_unit);
            continue;
        }
        if (std.mem.eql(u8, arg, "--help")) {
            try slots.claim(.help_version, 0, "--help", first_token, second_token);
            opts.help = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--version")) {
            try slots.claim(.help_version, 1, "--version", first_token, second_token);
            opts.version = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--verbose")) {
            try slots.claim(.verbose, 0, "--verbose", first_token, second_token);
            opts.verbose = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ipv4")) {
            try slots.claim(.address_family, 0, "--ipv4", first_token, second_token);
            opts.address_family = .ipv4;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ipv6")) {
            try slots.claim(.address_family, 1, "--ipv6", first_token, second_token);
            opts.address_family = .ipv6;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-idn")) {
            try slots.claim(.no_idn, 0, "--no-idn", first_token, second_token);
            opts.idn_enabled = false;
            continue;
        }
        if (std.mem.eql(u8, arg, "--search")) {
            try slots.claim(.search, 0, "--search", first_token, second_token);
            opts.search = true;
            opts.search_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--ndots", failing_value)) |val| {
            try slots.claim(.ndots, 0, "--ndots", first_token, second_token);
            const parsed = std.fmt.parseInt(u8, val, 10) catch return error.InvalidNdots;
            if (parsed > 15) return error.InvalidNdots;
            opts.ndots = parsed;
            opts.search = true;
            opts.search_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--shuffle")) {
            try slots.claim(.shuffle, 0, "--shuffle", first_token, second_token);
            opts.bench_shuffle = true;
            opts.bench_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--progress")) {
            try slots.claim(.progress, 0, "--progress", first_token, second_token);
            opts.bench_progress = true;
            opts.bench_options_set = true;
            continue;
        }
        if (arg.len >= 1 and arg[0] == '@') {
            if (arg.len == 1) return error.InvalidServer;
            try parse_values.appendServer(allocator, &opts, arg[1..]);
            continue;
        }

        if (try optionValue(args, &i, "--reverse", failing_value)) |val| {
            try slots.claim(.reverse, 0, "--reverse", first_token, second_token);
            try applyReverse(allocator, &opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--type", failing_value)) |val| {
            try parse_values.setQueryType(allocator, &opts, val);
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--file", failing_value)) |val| {
            try slots.claim(.file, 0, "--file", first_token, second_token);
            opts.query_file = val;
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--class", failing_value)) |val| {
            try slots.claim(.class, 0, "--class", first_token, second_token);
            opts.qclass = try parse_values.parseClass(val);
            opts.qclass_explicit = true;
            opts.dns_target_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--port", failing_value)) |val| {
            try slots.claim(.port, 0, "--port", first_token, second_token);
            try applyPort(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--protocol", failing_value)) |val| {
            try slots.claim(.protocol, 0, "--protocol", first_token, second_token);
            parse_values.setProtocol(&opts, try parse_values.parseProtocol(val));
            continue;
        }
        if (std.mem.eql(u8, arg, "--udp")) {
            try slots.claim(.protocol, 1, "--udp", first_token, second_token);
            parse_values.setProtocol(&opts, .udp);
            continue;
        }
        if (std.mem.eql(u8, arg, "--tcp")) {
            try slots.claim(.protocol, 2, "--tcp", first_token, second_token);
            parse_values.setProtocol(&opts, .tcp);
            continue;
        }
        if (std.mem.eql(u8, arg, "--dot")) {
            try slots.claim(.protocol, 3, "--dot", first_token, second_token);
            parse_values.setProtocol(&opts, .dot);
            continue;
        }
        if (std.mem.eql(u8, arg, "--doh")) {
            try slots.claim(.protocol, 4, "--doh", first_token, second_token);
            parse_values.setProtocol(&opts, .doh);
            continue;
        }
        if (std.mem.eql(u8, arg, "--doq")) {
            try slots.claim(.protocol, 5, "--doq", first_token, second_token);
            parse_values.setProtocol(&opts, .doq);
            continue;
        }
        if (try optionValue(args, &i, "--server", failing_value)) |val| {
            try parse_values.appendServer(allocator, &opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--bind", failing_value)) |val| {
            try slots.claim(.bind, 0, "--bind", first_token, second_token);
            try parse_values.parseBind(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--tls-server-name", failing_value)) |val| {
            try slots.claim(.tls_server_name, 0, "--tls-server-name", first_token, second_token);
            opts.tls_server_name = val;
            opts.tls_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--tls-ca-file", failing_value)) |val| {
            try slots.claim(.tls_ca_file, 0, "--tls-ca-file", first_token, second_token);
            opts.tls_ca_file = val;
            opts.tls_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--root", failing_value)) |val| {
            try parse_values.appendTraceRoot(allocator, &opts, val);
            continue;
        }
        if (std.mem.eql(u8, arg, "--follow-cname")) {
            try slots.claim(.follow_cname, 0, "--follow-cname", first_token, second_token);
            opts.trace_follow_cname = true;
            continue;
        }
        if (try optionValue(args, &i, "--max-queries", failing_value)) |val| {
            try slots.claim(.max_queries, 0, "--max-queries", first_token, second_token);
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
            try slots.claim(.no_default_anchors, 0, "--no-default-anchors", first_token, second_token);
            opts.verify_no_default_anchors = true;
            opts.verify_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--verify-time", failing_value)) |val| {
            try slots.claim(.verify_time, 0, "--verify-time", first_token, second_token);
            opts.verify_time = val;
            opts.verify_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--iterative")) {
            try slots.claim(.iterative, 0, "--iterative", first_token, second_token);
            opts.verify_iterative = true;
            opts.verify_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--proxy", failing_value)) |val| {
            try slots.claim(.proxy, 0, "--proxy", first_token, second_token);
            opts.proxy = try parse_values.parseProxy(val);
            continue;
        }
        if (std.mem.eql(u8, arg, "--insecure")) {
            try slots.claim(.insecure, 0, "--insecure", first_token, second_token);
            opts.insecure = true;
            opts.tls_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--compare", failing_value)) |val| {
            try parse_values.addDiffCompare(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--ttl-tolerance", failing_value)) |val| {
            try slots.claim(.ttl_tolerance, 0, "--ttl-tolerance", first_token, second_token);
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
            try slots.claim(.no_tcp_check, 0, "--no-tcp-check", first_token, second_token);
            opts.check_tcp = false;
            opts.check_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-edns-check")) {
            try slots.claim(.no_edns_check, 0, "--no-edns-check", first_token, second_token);
            opts.check_edns = false;
            opts.check_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--doh-path", failing_value)) |val| {
            try slots.claim(.doh_path, 0, "--doh-path", first_token, second_token);
            opts.doh_path = val;
            opts.doh_path_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--doh-method", failing_value)) |val| {
            try slots.claim(.doh_method, 0, "--doh-method", first_token, second_token);
            opts.doh_method = try parse_values.parseDohMethod(val);
            opts.doh_method_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--doh-header", failing_value)) |val| {
            try parse_values.appendDohHeader(allocator, &opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--http-version", failing_value)) |val| {
            try slots.claim(.http_version, 0, "--http-version", first_token, second_token);
            opts.http_version = try parse_values.parseHttpVersion(val);
            opts.http_version_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--http1")) {
            try slots.claim(.http_version, 1, "--http1", first_token, second_token);
            opts.http_version = .http1;
            opts.http_version_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--http2")) {
            try slots.claim(.http_version, 2, "--http2", first_token, second_token);
            opts.http_version = .http2;
            opts.http_version_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--http3")) {
            try slots.claim(.http_version, 3, "--http3", first_token, second_token);
            opts.http_version = .http3;
            opts.http_version_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-tcp-fallback")) {
            try slots.claim(.no_tcp_fallback, 0, "--no-tcp-fallback", first_token, second_token);
            opts.tcp_fallback = false;
            opts.tcp_fallback_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-rd")) {
            try slots.claim(.no_rd, 0, "--no-rd", first_token, second_token);
            opts.rd = false;
            opts.dns_flags_set = true;
            opts.trace_fixed_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--cd")) {
            try slots.claim(.cd, 0, "--cd", first_token, second_token);
            opts.cd = true;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--ad")) {
            try slots.claim(.ad, 0, "--ad", first_token, second_token);
            opts.ad = true;
            opts.dns_flags_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-edns")) {
            try slots.claim(.no_edns, 0, "--no-edns", first_token, second_token);
            opts.edns = false;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--dnssec")) {
            try slots.claim(.dnssec, 0, "--dnssec", first_token, second_token);
            opts.dnssec_ok = true;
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
            try slots.claim(.bufsize, 0, "--bufsize", first_token, second_token);
            opts.udp_size = try std.fmt.parseInt(u16, val, 10);
            opts.udp_size_set = true;
            opts.edns_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--ecs", failing_value)) |val| {
            try slots.claim(.ecs, 0, "--ecs", first_token, second_token);
            opts.ecs = val;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--cookie")) {
            try slots.claim(.cookie, 0, "--cookie", first_token, second_token);
            opts.cookie = "";
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--cookie=")) {
            try slots.claim(.cookie, 0, "--cookie", first_token, second_token);
            const val = arg["--cookie=".len..];
            if (val.len == 0) {
                failing_value.* = val;
                return error.InvalidCookie;
            }
            opts.cookie = val;
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--nsid")) {
            try slots.claim(.nsid, 0, "--nsid", first_token, second_token);
            opts.nsid = true;
            opts.edns_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--padding", failing_value)) |val| {
            try slots.claim(.padding, 0, "--padding", first_token, second_token);
            opts.padding = try parse_values.parsePadding(val);
            opts.edns_options_set = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--short")) {
            try slots.claim(.short, 0, "--short", first_token, second_token);
            opts.short_requested = true;
            opts.output = .short;
            continue;
        }
        if (std.mem.eql(u8, arg, "--json")) {
            try slots.claim(.json, 0, "--json", first_token, second_token);
            opts.json_requested = true;
            opts.output = .json;
            continue;
        }
        if (try optionValue(args, &i, "--color", failing_value)) |val| {
            try slots.claim(.color, 0, "--color", first_token, second_token);
            opts.color = try parse_values.parseColorMode(val);
            continue;
        }
        if (try optionValue(args, &i, "--timeout", failing_value)) |val| {
            try slots.claim(.timeout, 0, "--timeout", first_token, second_token);
            try applyTimeout(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--rdap-base", failing_value)) |val| {
            try slots.claim(.rdap_base, 0, "--rdap-base", first_token, second_token);
            opts.rdap_base = val;
            continue;
        }
        if (try optionValue(args, &i, "--retries", failing_value)) |val| {
            try slots.claim(.retries, 0, "--retries", first_token, second_token);
            opts.retries = try std.fmt.parseInt(u8, val, 10);
            opts.retries_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--count", failing_value)) |val| {
            try slots.claim(.count, 0, "--count", first_token, second_token);
            try applyCount(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--duration", failing_value)) |val| {
            try slots.claim(.duration, 0, "--duration", first_token, second_token);
            duration_requires_unit.* = true;
            try applyDuration(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--file-mode", failing_value)) |val| {
            try slots.claim(.file_mode, 0, "--file-mode", first_token, second_token);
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
            try slots.claim(.random_label, 0, "--random-label", first_token, second_token);
            opts.bench_random_label_len = try std.fmt.parseInt(u8, val, 10);
            opts.bench_random_label_set = true;
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--rate", failing_value)) |val| {
            try slots.claim(.rate, 0, "--rate", first_token, second_token);
            opts.bench_rate = try std.fmt.parseInt(u32, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--connections", failing_value)) |val| {
            try slots.claim(.connections, 0, "--connections", first_token, second_token);
            opts.bench_connections = try std.fmt.parseInt(u32, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--seed", failing_value)) |val| {
            try slots.claim(.seed, 0, "--seed", first_token, second_token);
            opts.bench_seed = try std.fmt.parseInt(u64, val, 10);
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--warmup", failing_value)) |val| {
            try slots.claim(.warmup, 0, "--warmup", first_token, second_token);
            try parse_values.parseWarmup(&opts, val);
            opts.bench_warmup_set = true;
            opts.bench_options_set = true;
            continue;
        }
        if (try optionValue(args, &i, "--concurrency", failing_value)) |val| {
            try slots.claim(.concurrency, 0, "--concurrency", first_token, second_token);
            try applyConcurrency(&opts, val);
            continue;
        }
        if (try optionValue(args, &i, "--jsonl", failing_value)) |val| {
            try slots.claim(.jsonl, 0, "--jsonl", first_token, second_token);
            opts.bench_jsonl = val;
            opts.bench_options_set = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return error.UnknownOption;

        try pushPositional(&positionals, &pos_len, arg);
    }

    parse_values.finalizeServerDefaults(&opts);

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

fn formatParseDiagnostic(
    diag: *Diagnostic,
    err: anyerror,
    token: []const u8,
    value: ?[]const u8,
    first_token: []const u8,
    second_token: []const u8,
    duration_requires_unit: bool,
) void {
    const subject = value orelse token;
    const safe_subject = redactFragment(subject);
    switch (err) {
        error.UnknownOption => diag.set("unrecognized option '{s}'", .{token}),
        error.MissingOptionValue => diag.set("option '{s}' requires a value", .{token}),
        error.DuplicateOption => if (std.mem.eql(u8, first_token, second_token))
            diag.set("duplicate option '{s}'", .{second_token})
        else
            diag.set("duplicate option '{s}' (already specified as '{s}')", .{ second_token, first_token }),
        error.OptionConflict => diag.set("conflicting options '{s}' and '{s}'", .{ first_token, second_token }),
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
    slots: *SlotTracker,
    out_value: *?[]const u8,
    first_token: *[]const u8,
    second_token: *[]const u8,
    duration_requires_unit: *bool,
) !void {
    const arg = args[i.*];
    var pos: usize = 1;
    while (pos < arg.len) : (pos += 1) {
        switch (arg[pos]) {
            'h' => {
                try slots.claim(.help_version, 0, "-h", first_token, second_token);
                opts.help = true;
            },
            'V' => {
                try slots.claim(.help_version, 1, "-V", first_token, second_token);
                opts.version = true;
            },
            'v' => {
                try slots.claim(.verbose, 0, "-v", first_token, second_token);
                opts.verbose = true;
            },
            '4' => {
                try slots.claim(.address_family, 0, "-4", first_token, second_token);
                opts.address_family = .ipv4;
            },
            '6' => {
                try slots.claim(.address_family, 1, "-6", first_token, second_token);
                opts.address_family = .ipv6;
            },
            's' => {
                try slots.claim(.short, 0, "-s", first_token, second_token);
                opts.short_requested = true;
                opts.output = .short;
            },
            'j' => {
                try slots.claim(.json, 0, "-j", first_token, second_token);
                opts.json_requested = true;
                opts.output = .json;
            },
            'i' => {
                try slots.claim(.iterative, 0, "-i", first_token, second_token);
                opts.verify_iterative = true;
                opts.verify_options_set = true;
            },
            'r', 'R', 't', 'T', 'p', 'P', 'f', 'c', 'C', 'd' => |ch| {
                const val = try shortOptionValue(args, i, pos, out_value);
                switch (ch) {
                    'r' => {
                        try slots.claim(.reverse, 0, "-r", first_token, second_token);
                        try applyReverse(allocator, opts, val);
                    },
                    'R' => try parse_values.appendTraceRoot(allocator, opts, val),
                    't' => {
                        try parse_values.setQueryType(allocator, opts, val);
                        opts.dns_target_options_set = true;
                    },
                    'T' => {
                        try slots.claim(.timeout, 0, "-T", first_token, second_token);
                        try applyTimeout(opts, val);
                    },
                    'p' => {
                        try slots.claim(.port, 0, "-p", first_token, second_token);
                        try applyPort(opts, val);
                    },
                    'P' => {
                        try slots.claim(.protocol, 0, "-P", first_token, second_token);
                        parse_values.setProtocol(opts, try parse_values.parseProtocol(val));
                    },
                    'f' => {
                        try slots.claim(.file, 0, "-f", first_token, second_token);
                        opts.query_file = val;
                        opts.dns_target_options_set = true;
                    },
                    'c' => {
                        try slots.claim(.count, 0, "-c", first_token, second_token);
                        try applyCount(opts, val);
                    },
                    'C' => {
                        try slots.claim(.concurrency, 0, "-C", first_token, second_token);
                        try applyConcurrency(opts, val);
                    },
                    'd' => {
                        try slots.claim(.duration, 0, "-d", first_token, second_token);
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
    opts.port_override = try std.fmt.parseInt(u16, val, 10);
    opts.dns_target_options_set = true;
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
