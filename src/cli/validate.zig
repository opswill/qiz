// CLI option conflict and range validation.
const std = @import("std");
const options_mod = @import("../options.zig");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const diagnostic = @import("diagnostic.zig");

const Options = options_mod.Options;
const Protocol = options_mod.Protocol;
const Server = options_mod.Server;

pub const Diagnostic = diagnostic.Diagnostic;

pub fn options(opts: *const Options) !void {
    return optionsWithDiagnostic(opts, null);
}

pub fn optionsWithDiagnostic(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.version and opts.command != .query) {
        return fail(diag, error.UnsupportedFeature, "'-V/--version' is only supported on top-level 'qiz'", .{});
    }
    if (opts.short_requested and opts.json_requested) {
        return fail(diag, error.OutputConflict, "'--short' cannot be combined with '--json'", .{});
    }
    if (opts.short_requested and opts.verbose) {
        return fail(diag, error.OutputConflict, "'--short' cannot be combined with '--verbose'", .{});
    }

    switch (opts.command) {
        .rdap => return validateRdap(opts, diag),
        .diff => try validateDiff(opts, diag),
        .check => try validateCheck(opts, diag),
        .verify => try validateVerify(opts, diag),
        .trace => try validateTrace(opts, diag),
        .bench => try validateBench(opts, diag),
        .query => try validateQuery(opts, diag),
    }

    if (opts.timeout_ms == 0) return fail(diag, error.InvalidTimeout, "--timeout must be greater than 0", .{});
    if (opts.port_override == 0) return fail(diag, error.InvalidPort, "--port must be between 1 and 65535", .{});
    try validateSingleServerUriConflicts(opts, diag);
    for (opts.servers.items) |server| {
        if (server.port == 0) return fail(diag, error.InvalidPort, "server '{s}' port must be between 1 and 65535", .{server.original});
        if (idn.hasNonAscii(server.host)) {
            if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII server '{s}' requires IDN (remove --no-idn)", .{server.host});
            if (!std.unicode.utf8ValidateSlice(server.host)) return fail(diag, error.InvalidIdnName, "server name is not valid UTF-8", .{});
        }
        const eff_proto = server.effectiveProtocol(opts.protocol);
        if (server.hasTlsOverrides() and eff_proto != .dot and eff_proto != .doh and eff_proto != .doq) {
            return fail(diag, error.ProtocolConflict, "TLS URI options on '{s}' are only valid for DoT, DoH, or DoQ (not '{s}')", .{ server.original, @tagName(eff_proto) });
        }
        if (server.hasDohOverrides() and eff_proto != .doh) {
            return fail(diag, error.ProtocolConflict, "DoH URI options on '{s}' are only valid for DoH (not '{s}')", .{ server.original, @tagName(eff_proto) });
        }
        if (server.tls_ca_file) |path| {
            if (path.len == 0) return fail(diag, error.InvalidTlsCaFile, "tls-ca-file on '{s}' cannot be empty", .{server.original});
        }
        if (server.tls_server_name) |sni| {
            if (!isValidTlsServerName(sni)) {
                return fail(diag, error.InvalidTlsServerName, "tls-server-name '{s}' on '{s}' must be a valid hostname or IP without whitespace or control characters", .{ sni, server.original });
            }
            if (idn.hasNonAscii(sni)) {
                if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII tls-server-name '{s}' requires IDN (remove --no-idn)", .{sni});
                if (!std.unicode.utf8ValidateSlice(sni)) return fail(diag, error.InvalidIdnName, "tls-server-name is not valid UTF-8", .{});
            }
        }
    }
    try validateBindAndServerFamily(opts, diag);
    if (opts.name == null and opts.query_file == null and !opts.help and !opts.version) {
        if (opts.command == .check) {
            return fail(diag, error.MissingName, "missing zone name", .{});
        }
        if (opts.command == .query or opts.command == .bench) {
            return fail(diag, error.MissingName, "missing query name (or specify --file <path>)", .{});
        }
        return fail(diag, error.MissingName, "missing query name", .{});
    }
    if (opts.udp_size == 0) return fail(diag, error.InvalidBufsize, "--bufsize must be greater than 0", .{});
    if (opts.name) |name| {
        if (idn.hasNonAscii(name)) {
            if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII domain '{s}' requires IDN (remove --no-idn)", .{name});
            if (!std.unicode.utf8ValidateSlice(name)) return fail(diag, error.InvalidIdnName, "domain name is not valid UTF-8", .{});
        }
    }
    if (opts.ecs) |ecs_text| {
        if (!isValidEcsInput(ecs_text)) {
            return fail(diag, error.InvalidEcs, "invalid --ecs value '{s}' (expected <cidr>, <ip>, or 0)", .{ecs_text});
        }
    }
    if (opts.cookie) |cookie_text| {
        if (!isValidCookieInput(cookie_text)) {
            return fail(diag, error.InvalidCookie, "invalid --cookie value '{s}' (expected 16 hex chars client cookie, or 32..80 hex chars with server cookie)", .{cookie_text});
        }
    }
    if (opts.ecs != null and opts.qclass != 1) {
        return fail(diag, error.EcsClassConflict, "--ecs is only supported with IN class", .{});
    }
    if (!opts.edns and (opts.dnssec_ok or opts.ecs != null or opts.cookie != null or opts.nsid or opts.padding != null or opts.udp_size_set or opts.raw_edns_options.items.len != 0)) {
        return fail(diag, error.EdnsConflict, "--no-edns cannot be combined with DNSSEC, ECS, Cookie, NSID, padding, bufsize, or raw EDNS options", .{});
    }
    if (opts.padding) |padding| {
        const padding_limit = opts.paddingLimit();
        if (padding > padding_limit) return fail(diag, error.PaddingTooLarge, "--padding ({d}) exceeds limit ({d})", .{ padding, padding_limit });
    }
    if (opts.proxy) |proxy| {
        if (proxy.port == 0) return fail(diag, error.InvalidProxy, "proxy port must be between 1 and 65535", .{});
    }
    for (opts.servers.items) |server| {
        if (server.effectiveProtocol(opts.protocol) == .doh and !validRequestTarget(server.doh_path)) {
            return fail(diag, error.InvalidDohPath, "DoH path '{s}' must start with '/' and contain no whitespace or '#'", .{server.doh_path});
        }
    }
    if (opts.tls_ca_file) |path| {
        if (path.len == 0) return fail(diag, error.InvalidTlsCaFile, "--tls-ca-file path cannot be empty", .{});
    }
    if (opts.tls_server_name) |sni| {
        if (!isValidTlsServerName(sni)) {
            return fail(diag, error.InvalidTlsServerName, "--tls-server-name '{s}' must be a valid hostname or IP without whitespace or control characters", .{sni});
        }
        if (idn.hasNonAscii(sni)) {
            if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII --tls-server-name '{s}' requires IDN (remove --no-idn)", .{sni});
            if (!std.unicode.utf8ValidateSlice(sni)) return fail(diag, error.InvalidIdnName, "--tls-server-name is not valid UTF-8", .{});
        }
    }
    if (opts.protocol != .doh and (opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0)) {
        return fail(diag, error.ProtocolConflict, "DoH options (--doh-path, --doh-method, --doh-header, --http-version) require a DoH server or --doh", .{});
    }
    if (opts.tls_options_set and opts.protocol != .dot and opts.protocol != .doh and opts.protocol != .doq) {
        return fail(diag, error.ProtocolConflict, "TLS options (--tls-server-name, --tls-ca-file, --insecure) are only valid for DoT, DoH, or DoQ (not '{s}')", .{@tagName(opts.protocol)});
    }
    if (opts.tcp_fallback_set and opts.protocol != .udp) {
        return fail(diag, error.ProtocolConflict, "--no-tcp-fallback is only valid for UDP (not '{s}')", .{@tagName(opts.protocol)});
    }
    if (opts.command != .diff and opts.protocol != .udp and opts.protocol != .tcp and opts.servers.items.len == 0) {
        return fail(diag, error.MissingServer, "protocol '{s}' requires an explicit @server", .{@tagName(opts.protocol)});
    }
}

fn validateSingleServerUriConflicts(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.command == .diff or opts.servers.items.len != 1) return;
    const server = opts.servers.items[0];
    if (opts.protocol_set) {
        if (server.protocol_hint) |hint| {
            if (hint != opts.protocol) {
                return fail(diag, error.ProtocolConflict, "server '{s}' scheme conflicts with explicit protocol '{s}'", .{ server.original, @tagName(opts.protocol) });
            }
        }
    }
    if (server.port_explicit and opts.port_override != null) {
        return fail(diag, error.OptionConflict, "conflicting options '-p' and explicit port in server '{s}'", .{server.original});
    }
    if (server.doh_path_explicit and opts.doh_path_set) {
        return fail(diag, error.OptionConflict, "conflicting options '--doh-path' and explicit path in server '{s}'", .{server.original});
    }
    if (server.tls_server_name != null and opts.tls_server_name != null) {
        return fail(diag, error.OptionConflict, "conflicting options '--tls-server-name' and '#tls-server-name' on server '{s}'", .{server.original});
    }
    if (server.tls_ca_file != null and opts.tls_ca_file != null) {
        return fail(diag, error.OptionConflict, "conflicting options '--tls-ca-file' and '#tls-ca-file' on server '{s}'", .{server.original});
    }
    if (server.insecure != null and opts.insecure) {
        return fail(diag, error.OptionConflict, "conflicting options '--insecure' and '#insecure' on server '{s}'", .{server.original});
    }
    if (server.http_version) |srv_hv| {
        if (opts.http_version_set) {
            return fail(diag, error.OptionConflict, "conflicting options '--{s}' and '#{s}' on server '{s}'", .{ @tagName(opts.http_version), @tagName(srv_hv), server.original });
        }
    }
    if (server.doh_method != null and opts.doh_method_set) {
        return fail(diag, error.OptionConflict, "conflicting options '--doh-method' and '#doh-method' on server '{s}'", .{server.original});
    }
    for (server.doh_headers.items) |srv_hdr| {
        for (opts.doh_headers.items) |global_hdr| {
            if (std.mem.eql(u8, srv_hdr.lower_name, global_hdr.lower_name)) {
                return fail(diag, error.OptionConflict, "conflicting DoH header '{s}' in '--doh-header' and '#doh-header' on server '{s}'", .{ srv_hdr.name, server.original });
            }
        }
    }
}

fn validateDiff(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.servers.items.len < 2) {
        return fail(diag, error.MissingServer, "diff requires at least two @server/--server arguments", .{});
    }
    if (opts.short_requested) return fail(diag, error.OutputConflict, "diff does not support '-s/--short'", .{});
    if (opts.query_file != null) return fail(diag, error.UnsupportedFeature, "diff does not support '--file'", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "diff does not support '--rdap-base'", .{});
    if (opts.trace_roots.items.len != 0) return fail(diag, error.UnsupportedFeature, "diff does not support '--root'", .{});
    if (opts.trace_follow_cname) return fail(diag, error.UnsupportedFeature, "diff does not support '--follow-cname'", .{});
    if (opts.max_queries_set) return fail(diag, error.UnsupportedFeature, "diff does not support '--max-queries'", .{});
    if (opts.verify_options_set) return fail(diag, error.UnsupportedFeature, "diff does not support verify options", .{});
    if (opts.bench_options_set) return fail(diag, error.UnsupportedFeature, "diff does not support benchmark options", .{});
    if (opts.check_options_set) return fail(diag, error.UnsupportedFeature, "diff does not support check options", .{});
    if (opts.search_options_set) return fail(diag, error.UnsupportedFeature, "diff does not support --search/--ndots", .{});
    if (opts.diff_compare.ttl and !opts.diff_compare.answer and !opts.diff_compare.authority and !opts.diff_compare.additional) {
        return fail(diag, error.CompareConflict, "TTL comparison requires at least one RR section (answer, authority, or additional)", .{});
    }
    var scheme_count: usize = 0;
    for (opts.servers.items) |server| {
        if (server.protocol_hint != null) scheme_count += 1;
    }
    if (scheme_count > 0 and scheme_count < opts.servers.items.len) {
        return fail(diag, error.OptionConflict, "diff cannot mix plain servers and URI scheme servers; specify a scheme on all servers or none", .{});
    }
    if (scheme_count == opts.servers.items.len) {
        if (opts.protocol_set) {
            return fail(diag, error.OptionConflict, "diff with URI scheme servers does not allow global protocol options (-P/--protocol, --udp..--doq)", .{});
        }
        if (opts.port_override != null) {
            return fail(diag, error.OptionConflict, "diff with URI scheme servers does not allow global -p/--port; specify :port in each server URI", .{});
        }
        if (opts.tcp_fallback_set) {
            return fail(diag, error.OptionConflict, "diff with URI scheme servers does not allow global --no-tcp-fallback", .{});
        }
        if (opts.tls_options_set) {
            return fail(diag, error.OptionConflict, "diff with URI scheme servers does not allow global TLS options; use #<opt> in each server URI", .{});
        }
        if (opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0) {
            return fail(diag, error.OptionConflict, "diff with URI scheme servers does not allow global DoH options; use /path or #<opt> in each server URI", .{});
        }
    } else if (opts.port_override != null) {
        for (opts.servers.items) |server| {
            if (server.port_explicit) {
                return fail(diag, error.OptionConflict, "conflicting options '-p' and explicit port in server '{s}'", .{server.original});
            }
        }
    }
}

fn validateCheck(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.servers.items.len != 0) return fail(diag, error.UnsupportedFeature, "check does not accept @server/--server; use --root or --parent instead", .{});
    if (opts.port_override != null) return fail(diag, error.UnsupportedFeature, "check does not support --port", .{});
    if (opts.tls_options_set or opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0) {
        return fail(diag, error.ProtocolConflict, "check does not support TLS or DoH options", .{});
    }
    if (opts.protocol_set) return fail(diag, error.ProtocolConflict, "check manages UDP/TCP probing automatically and does not accept --protocol", .{});
    if (opts.dns_target_options_set) return fail(diag, error.UnsupportedFeature, "check does not support -r/--reverse, --type, --class, --port, or --file", .{});
    if (opts.dns_flags_set or opts.edns_options_set or opts.tcp_fallback_set) {
        return fail(diag, error.UnsupportedFeature, "check manages DNS flags, EDNS, and TCP probing automatically", .{});
    }
    if (opts.short_requested) return fail(diag, error.OutputConflict, "check does not support '-s/--short'", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "check does not support '--rdap-base'", .{});
    if (opts.trace_follow_cname) return fail(diag, error.UnsupportedFeature, "check does not support '--follow-cname'", .{});
    if (opts.verify_options_set) return fail(diag, error.UnsupportedFeature, "check does not support verify options", .{});
    if (opts.bench_options_set) return fail(diag, error.UnsupportedFeature, "check does not support benchmark options", .{});
    if (opts.diff_options_set) return fail(diag, error.UnsupportedFeature, "check does not support diff options", .{});
    if (opts.search_options_set) return fail(diag, error.UnsupportedFeature, "check does not support --search/--ndots", .{});
    if (opts.max_queries == 0) return fail(diag, error.InvalidCount, "--max-queries must be greater than 0", .{});
    try validateServerList(opts.trace_roots.items, opts, diag, "root");
    try validateServerList(opts.check_parents.items, opts, diag, "parent");
}

fn validateQuery(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.servers.items.len > 1) return fail(diag, error.MultipleServersUnsupported, "only one @server/--server is supported", .{});
    if (opts.diff_options_set) return fail(diag, error.UnsupportedFeature, "diff options (--compare, --ttl-tolerance) are only supported by 'qiz diff'", .{});
    if (opts.check_options_set) return fail(diag, error.UnsupportedFeature, "check options (--parent, --no-tcp-check, --no-edns-check) are only supported by 'qiz check'", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "--rdap-base is only supported by 'qiz whois'", .{});
    if (opts.trace_roots.items.len != 0) return fail(diag, error.UnsupportedFeature, "--root is only supported by 'qiz check', 'qiz trace', and 'qiz verify --iterative'", .{});
    if (opts.trace_follow_cname) return fail(diag, error.UnsupportedFeature, "--follow-cname is only supported by 'qiz trace'", .{});
    if (opts.max_queries_set) return fail(diag, error.UnsupportedFeature, "--max-queries is only supported by 'qiz check', 'qiz trace', and 'qiz verify'", .{});
    if (opts.verify_options_set) return fail(diag, error.UnsupportedFeature, "DNSSEC verification options are only supported by 'qiz verify'", .{});
    if (opts.bench_options_set) return fail(diag, error.UnsupportedFeature, "benchmark options are only supported by 'qiz bench'", .{});
    if (opts.query_file != null and opts.reverse) {
        return fail(diag, error.QueryFileConflict, "--file cannot be combined with -r/--reverse", .{});
    }
    if (opts.query_file != null and (opts.name != null or opts.qclass_explicit)) {
        return fail(diag, error.QueryFileConflict, "--file cannot be combined with a positional name or --class", .{});
    }
    if (opts.ndots) |ndots| {
        if (ndots > 15) return fail(diag, error.InvalidNdots, "--ndots must be between 0 and 15", .{});
    }
}

fn validateVerify(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.short_requested) return fail(diag, error.OutputConflict, "verify does not support '-s/--short'", .{});
    if (opts.query_file != null) return fail(diag, error.UnsupportedFeature, "verify does not support '--file'", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "verify does not support '--rdap-base'", .{});
    if (opts.trace_follow_cname) return fail(diag, error.UnsupportedFeature, "verify does not support '--follow-cname'", .{});
    if (opts.bench_options_set) return fail(diag, error.UnsupportedFeature, "verify does not support benchmark options", .{});
    if (opts.diff_options_set) return fail(diag, error.UnsupportedFeature, "verify does not support diff options", .{});
    if (opts.check_options_set) return fail(diag, error.UnsupportedFeature, "verify does not support check options", .{});
    if (opts.search_options_set) return fail(diag, error.UnsupportedFeature, "verify does not support --search/--ndots", .{});
    if (opts.verify_iterative) {
        if (opts.servers.items.len != 0) {
            return fail(diag, error.UnsupportedFeature, "verify --iterative does not accept @server/--server; use --root <server> instead", .{});
        }
        if (opts.port_override != null) {
            return fail(diag, error.UnsupportedFeature, "verify --iterative does not support --port", .{});
        }
        if (opts.protocol != .udp and opts.protocol != .tcp) {
            return fail(diag, error.ProtocolConflict, "verify --iterative only supports UDP or TCP (not '{s}')", .{@tagName(opts.protocol)});
        }
        if (opts.tls_options_set or opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0) {
            return fail(diag, error.ProtocolConflict, "verify --iterative does not support TLS or DoH options", .{});
        }
        try validateRoots(opts, diag);
    } else {
        if (opts.servers.items.len > 1) {
            return fail(diag, error.MultipleServersUnsupported, "verify only supports a single @server/--server", .{});
        }
        if (opts.trace_roots.items.len != 0) {
            return fail(diag, error.UnsupportedFeature, "--root requires --iterative in 'qiz verify'", .{});
        }
    }
    if (opts.qclass != 1) {
        return fail(diag, error.UnsupportedFeature, "verify only supports IN class", .{});
    }
    if (!opts.edns) {
        return fail(diag, error.UnsupportedFeature, "verify requires EDNS with DO=1; --no-edns is not supported", .{});
    }
    if (opts.dns_flags_set) {
        return fail(diag, error.UnsupportedFeature, "verify manages RD, CD, AD, and DO automatically; DNS flag overrides (--no-rd/--cd/--ad/--dnssec) are not supported", .{});
    }
    if (opts.max_queries == 0) {
        return fail(diag, error.InvalidCount, "--max-queries must be greater than 0", .{});
    }
    if (opts.verify_no_default_anchors and opts.verify_trust_anchors.items.len == 0 and opts.verify_trust_anchor_files.items.len == 0) {
        return fail(diag, error.MissingTrustAnchors, "--no-default-anchors requires at least one --trust-anchor or --trust-anchor-file", .{});
    }
    for (opts.verify_trust_anchors.items) |rec| {
        if (std.mem.trim(u8, rec, " \t\r\n").len == 0) {
            return fail(diag, error.InvalidTrustAnchor, "--trust-anchor record cannot be empty", .{});
        }
    }
    for (opts.verify_trust_anchor_files.items) |path| {
        if (path.len == 0) {
            return fail(diag, error.InvalidTrustAnchorFile, "--trust-anchor-file path cannot be empty", .{});
        }
    }
    if (opts.verify_time) |vt| {
        if (!isValidVerifyTimeSyntax(vt)) {
            return fail(diag, error.InvalidVerifyTime, "invalid --verify-time '{s}' (expected UTC ISO-8601, YYYYMMDDHHMMSS, Unix seconds, or (+|-)<n><s|m|h|d>)", .{vt});
        }
    }
}

fn validateTrace(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.servers.items.len != 0) return fail(diag, error.UnsupportedFeature, "trace does not accept @server/--server; use --root <server> instead", .{});
    if (opts.port_override != null) return fail(diag, error.UnsupportedFeature, "trace does not support --port", .{});
    if (opts.query_file != null) return fail(diag, error.UnsupportedFeature, "trace does not support --file", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "trace does not support --rdap-base", .{});
    if (opts.verify_options_set) return fail(diag, error.UnsupportedFeature, "trace does not support verify options", .{});
    if (opts.bench_options_set) return fail(diag, error.UnsupportedFeature, "trace does not support benchmark options", .{});
    if (opts.diff_options_set) return fail(diag, error.UnsupportedFeature, "trace does not support diff options", .{});
    if (opts.check_options_set) return fail(diag, error.UnsupportedFeature, "trace does not support check options", .{});
    if (opts.search_options_set) return fail(diag, error.UnsupportedFeature, "trace does not support --search/--ndots", .{});
    if (opts.short_requested) {
        return fail(diag, error.OutputConflict, "trace does not support '-s/--short'", .{});
    }
    if (opts.protocol != .udp and opts.protocol != .tcp) {
        return fail(diag, error.ProtocolConflict, "trace only supports UDP or TCP (not '{s}')", .{@tagName(opts.protocol)});
    }
    if (opts.tls_options_set or opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0) {
        return fail(diag, error.ProtocolConflict, "trace does not support TLS or DoH options", .{});
    }
    if (opts.trace_fixed_flags_set) {
        return fail(diag, error.UnsupportedFeature, "trace fixes RD=0 and DO=1; --no-rd/--dnssec cannot override them", .{});
    }
    if (opts.max_queries == 0) return fail(diag, error.InvalidCount, "--max-queries must be greater than 0", .{});
    try validateRoots(opts, diag);
}

fn validateRoots(opts: *const Options, diag: ?*Diagnostic) !void {
    try validateServerList(opts.trace_roots.items, opts, diag, "root");
}

fn validateServerList(items: []const Server, opts: *const Options, diag: ?*Diagnostic, comptime label: []const u8) !void {
    for (items) |root| {
        if (root.port == 0) return fail(diag, error.InvalidPort, label ++ " server '{s}' port must be between 1 and 65535", .{root.original});
        if (idn.hasNonAscii(root.host)) {
            if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII " ++ label ++ " server '{s}' requires IDN (remove --no-idn)", .{root.host});
            if (!std.unicode.utf8ValidateSlice(root.host)) return fail(diag, error.InvalidIdnName, label ++ " server name is not valid UTF-8", .{});
        }
    }
    if (items.len != 0 and opts.address_family != .any) {
        var any_compatible = false;
        for (items) |root| {
            const parsed = dns.ip_literal.parse(root.host) catch {
                any_compatible = true;
                break;
            };
            const matches = switch (parsed) {
                .ip4 => opts.address_family == .ipv4,
                .ip6 => opts.address_family == .ipv6,
            };
            if (matches) {
                any_compatible = true;
                break;
            }
        }
        if (!any_compatible) {
            return fail(diag, error.AddressFamilyConflict, "--" ++ label ++ " addresses do not match requested IP address family", .{});
        }
    }
}

fn validateBench(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.short_requested) return fail(diag, error.OutputConflict, "bench does not support '-s/--short'", .{});
    if (opts.proxy != null) return fail(diag, error.UnsupportedFeature, "bench does not support '--proxy'", .{});
    if (opts.rdap_base != null) return fail(diag, error.UnsupportedFeature, "bench does not support '--rdap-base'", .{});
    if (opts.trace_roots.items.len != 0) return fail(diag, error.UnsupportedFeature, "bench does not support '--root'", .{});
    if (opts.trace_follow_cname) return fail(diag, error.UnsupportedFeature, "bench does not support '--follow-cname'", .{});
    if (opts.max_queries_set) return fail(diag, error.UnsupportedFeature, "bench does not support '--max-queries'", .{});
    if (opts.verify_options_set) return fail(diag, error.UnsupportedFeature, "bench does not support verify options", .{});
    if (opts.diff_options_set) return fail(diag, error.UnsupportedFeature, "bench does not support diff options", .{});
    if (opts.check_options_set) return fail(diag, error.UnsupportedFeature, "bench does not support check options", .{});
    if (opts.search_options_set) return fail(diag, error.UnsupportedFeature, "bench does not support --search/--ndots", .{});
    if (opts.servers.items.len > 1) return fail(diag, error.MultipleServersUnsupported, "bench only supports a single @server/--server", .{});
    if (opts.bench_count == 0) return fail(diag, error.InvalidCount, "--count must be greater than 0", .{});
    const max_ms = std.math.maxInt(u64) / std.time.ns_per_ms;
    if ((opts.bench_duration_ms orelse 0) > max_ms or (opts.bench_warmup_duration_ms orelse 0) > max_ms)
        return fail(diag, error.InvalidDuration, "--duration and --warmup cannot exceed {d}ms", .{max_ms});
    if (opts.bench_duration_ms == 0) return fail(diag, error.InvalidDuration, "--duration must be greater than 0", .{});
    if (opts.bench_count_set and opts.bench_duration_ms != null) {
        return fail(diag, error.BenchCountDurationConflict, "--count cannot be combined with --duration", .{});
    }
    if (opts.bench_warmup_duration_ms == 0) return fail(diag, error.InvalidDuration, "--warmup duration must be greater than 0", .{});
    if (opts.bench_warmup_set and opts.bench_warmup_count == 0 and opts.bench_warmup_duration_ms == null) {
        return fail(diag, error.InvalidCount, "--warmup count must be greater than 0", .{});
    }
    if (opts.bench_rate == 0) return fail(diag, error.InvalidRate, "--rate must be greater than 0", .{});
    if (opts.bench_connections == 0) return fail(diag, error.InvalidConnections, "--connections must be greater than 0", .{});
    if (opts.bench_concurrency == 0) return fail(diag, error.InvalidCount, "--concurrency must be greater than 0", .{});
    if (opts.bind_port != 0 and (opts.bench_connections orelse opts.bench_concurrency) > 1) {
        return fail(diag, error.UnsupportedFeature, "--bind with an explicit port cannot be combined with multiple connections or concurrency (use --connections 1 or omit the port)", .{});
    }
    if (opts.bench_random_label_set and (opts.bench_random_label_len == 0 or opts.bench_random_label_len > 63)) {
        return fail(diag, error.InvalidRandomLabelLength, "--random-label length must be between 1 and 63", .{});
    }
    if (opts.bench_random_label_len > 63) return fail(diag, error.InvalidRandomLabelLength, "--random-label length cannot exceed 63", .{});
    if (opts.reverse and opts.bench_random_label_len != 0) {
        return fail(diag, error.UnsupportedFeature, "-r/--reverse cannot be combined with --random-label", .{});
    }
    if (opts.bench_jsonl) |path| {
        if (path.len == 0) return fail(diag, error.InvalidJsonlPath, "--jsonl path cannot be empty", .{});
    }
    if (opts.query_file != null and opts.reverse) {
        return fail(diag, error.BenchFileConflict, "bench --file cannot be combined with -r/--reverse", .{});
    }
    if (opts.query_file != null and (opts.name != null or opts.qclass_explicit)) {
        return fail(diag, error.BenchFileConflict, "bench --file cannot be combined with a positional name or --class", .{});
    }
    if (opts.query_file == null and (opts.bench_file_mode_set or opts.bench_shuffle)) {
        return fail(diag, error.UnsupportedFeature, "--file-mode and --shuffle require --file", .{});
    }
    if (opts.bench_seed != null and opts.bench_file_mode != .random and !opts.bench_shuffle and opts.bench_random_label_len == 0) {
        return fail(diag, error.UnsupportedFeature, "--seed requires --file-mode random, --shuffle, or --random-label", .{});
    }
}

fn validateRdap(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.name == null and !opts.help and !opts.version) {
        return fail(diag, error.MissingName, "missing RDAP target (<ip|cidr|asn|domain>)", .{});
    }
    if (opts.short_requested) return fail(diag, error.UnsupportedFeature, "whois does not support '-s/--short'", .{});
    if (opts.retries_set) return fail(diag, error.UnsupportedFeature, "whois does not support '--retries'", .{});
    if (opts.servers.items.len != 0 or opts.protocol_set) {
        return fail(diag, error.UnsupportedFeature, "whois does not support DNS @server or protocol options", .{});
    }
    if (opts.dns_target_options_set) return fail(diag, error.UnsupportedFeature, "whois does not support DNS target options (-r/--reverse, --type, --class, --port, --file)", .{});
    if (opts.dns_flags_set or opts.edns_options_set or opts.tcp_fallback_set) {
        return fail(diag, error.UnsupportedFeature, "whois does not support DNS flags, EDNS, or --no-tcp-fallback options", .{});
    }
    if (opts.trace_roots.items.len != 0 or opts.trace_follow_cname or opts.max_queries_set or opts.verify_options_set or opts.bench_options_set or opts.diff_options_set or opts.check_options_set or opts.search_options_set) {
        return fail(diag, error.UnsupportedFeature, "whois does not support trace, verify, diff, check, search, or benchmark options", .{});
    }
    if (opts.doh_path_set or opts.doh_method_set or opts.http_version_set or opts.doh_headers.items.len != 0 or opts.tls_server_name != null) {
        return fail(diag, error.ProtocolConflict, "whois does not support DoH options or --tls-server-name", .{});
    }
    if (opts.timeout_ms == 0) return fail(diag, error.InvalidTimeout, "--timeout must be greater than 0", .{});
    try validateBindAndServerFamily(opts, diag);
    if (opts.tls_ca_file) |path| {
        if (path.len == 0) return fail(diag, error.InvalidTlsCaFile, "--tls-ca-file path cannot be empty", .{});
    }
    if (opts.rdap_base) |base| {
        const base_host = parseRdapBaseHost(base) orelse return fail(diag, error.InvalidRdapBase, "--rdap-base must be a valid https:// URL without query or fragment", .{});
        if (opts.proxy == null) {
            if (dns.ip_literal.parse(base_host)) |parsed| {
                const base_family: options_mod.AddressFamily = switch (parsed) {
                    .ip4 => .ipv4,
                    .ip6 => .ipv6,
                };
                if (opts.address_family != .any and base_family != opts.address_family) {
                    return fail(diag, error.AddressFamilyConflict, "--rdap-base address '{s}' conflicts with requested IP address family", .{base_host});
                }
                if (opts.bind_addr) |bind_addr| {
                    if (dns.ip_literal.parse(bind_addr)) |bind_parsed| {
                        const bind_family: options_mod.AddressFamily = switch (bind_parsed) {
                            .ip4 => .ipv4,
                            .ip6 => .ipv6,
                        };
                        if (bind_family != base_family) {
                            return fail(diag, error.AddressFamilyConflict, "--bind address '{s}' conflicts with --rdap-base IP address family", .{bind_addr});
                        }
                    } else |_| {}
                }
            } else |_| {}
        }
    }
    if (opts.name) |name| {
        if (idn.hasNonAscii(name)) {
            if (!opts.idn_enabled) return fail(diag, error.UnsupportedFeature, "non-ASCII domain '{s}' requires IDN (remove --no-idn)", .{name});
            if (!std.unicode.utf8ValidateSlice(name)) return fail(diag, error.InvalidIdnName, "domain name is not valid UTF-8", .{});
        }
    }
}

fn fail(diag: ?*Diagnostic, err: anyerror, comptime fmt: []const u8, args: anytype) anyerror {
    if (diag) |d| d.set(fmt, args);
    return err;
}

fn parseRdapBaseHost(url: []const u8) ?[]const u8 {
    const prefix = "https://";
    if (!std.ascii.startsWithIgnoreCase(url, prefix) or hasUnsafeHttpByte(url)) return null;
    if (std.mem.findScalar(u8, url, '?') != null) return null;
    const rest = url[prefix.len..];
    const authority_end = std.mem.findScalar(u8, rest, '/') orelse rest.len;
    const authority = rest[0..authority_end];
    if (authority.len == 0 or std.mem.findScalar(u8, authority, '@') != null) return null;
    if (authority[0] == '[') {
        const close = std.mem.findScalar(u8, authority, ']') orelse return null;
        if (close <= 1) return null;
        const host = authority[1..close];
        const parsed = dns.ip_literal.parse(host) catch return null;
        if (parsed != .ip6) return null;
        if (close + 1 < authority.len) {
            if (authority[close + 1] != ':') return null;
            const port = std.fmt.parseInt(u16, authority[close + 2 ..], 10) catch return null;
            if (port == 0) return null;
        }
        return host;
    }
    var host = authority;
    if (std.mem.findScalarLast(u8, authority, ':')) |colon| {
        if (colon == 0 or std.mem.findScalar(u8, authority, ':') != colon) return null;
        const port = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch return null;
        if (port == 0) return null;
        host = authority[0..colon];
    }
    if (host.len == 0 or std.mem.findAny(u8, host, "[]\\") != null) return null;
    return host;
}

fn validRequestTarget(path: []const u8) bool {
    return path.len != 0 and path[0] == '/' and !hasUnsafeHttpByte(path);
}

fn isValidTlsServerName(sni: []const u8) bool {
    if (sni.len == 0) return false;
    if (std.mem.findAny(u8, sni, "/?#@\\[]") != null) return false;
    for (sni) |ch| {
        if (ch <= ' ' or ch == 0x7f) return false;
    }
    return true;
}

fn validateBindAndServerFamily(opts: *const Options, diag: ?*Diagnostic) !void {
    if (opts.bind_addr) |bind_addr| {
        if (dns.ip_literal.parse(bind_addr)) |parsed| {
            const bind_family: options_mod.AddressFamily = switch (parsed) {
                .ip4 => .ipv4,
                .ip6 => .ipv6,
            };
            if (opts.address_family != .any and bind_family != opts.address_family) {
                return fail(diag, error.AddressFamilyConflict, "--bind address '{s}' conflicts with requested IP address family", .{bind_addr});
            }
            if (opts.proxy == null and opts.servers.items.len != 0) {
                const family_ok = if (opts.command == .diff)
                    allServersMatchFamily(opts.servers.items, bind_family)
                else
                    anyServerMatchesFamily(opts.servers.items, bind_family);
                if (!family_ok) {
                    return fail(diag, error.AddressFamilyConflict, "--bind address '{s}' conflicts with @server IP address family", .{bind_addr});
                }
            }
            if (opts.proxy == null and opts.trace_roots.items.len != 0) {
                if (!anyServerMatchesFamily(opts.trace_roots.items, bind_family)) {
                    return fail(diag, error.AddressFamilyConflict, "--bind address '{s}' conflicts with --root IP address family", .{bind_addr});
                }
            }
            if (opts.proxy == null and opts.check_parents.items.len != 0) {
                if (!anyServerMatchesFamily(opts.check_parents.items, bind_family)) {
                    return fail(diag, error.AddressFamilyConflict, "--bind address '{s}' conflicts with --parent IP address family", .{bind_addr});
                }
            }
        } else |_| {}
    }
    if (opts.bind_port != 0 and opts.command == .check)
        return fail(diag, error.OptionConflict, "parallel check probes require --bind without a fixed port", .{});
    if (opts.bind_port != 0 and opts.command == .diff) {
        var udp = false;
        var tcp = false;
        for (opts.servers.items) |server| {
            const datagram = switch (server.effectiveProtocol(opts.protocol)) {
                .udp, .doq => true,
                .doh => (server.http_version orelse opts.http_version) == .http3,
                .tcp, .dot => false,
            };
            // SOCKS5 UDP associations also bind a TCP control socket.
            if ((datagram and udp) or ((!datagram or opts.proxy != null) and tcp))
                return fail(diag, error.OptionConflict, "parallel diff sockets share a fixed --bind port; omit the source port", .{});
            udp = udp or datagram;
            tcp = tcp or !datagram or opts.proxy != null;
        }
    }
    if (opts.address_family != .any and opts.servers.items.len != 0) {
        const family_ok = if (opts.command == .diff)
            allServersMatchFamily(opts.servers.items, opts.address_family)
        else
            anyServerMatchesFamily(opts.servers.items, opts.address_family);
        if (!family_ok) {
            return fail(diag, error.AddressFamilyConflict, "@server addresses do not match requested IP address family", .{});
        }
    }
}

fn anyServerMatchesFamily(servers: []const Server, family: options_mod.AddressFamily) bool {
    for (servers) |server| {
        const parsed = dns.ip_literal.parse(server.host) catch return true;
        const matches = switch (parsed) {
            .ip4 => family == .ipv4,
            .ip6 => family == .ipv6,
        };
        if (matches) return true;
    }
    return false;
}

fn allServersMatchFamily(servers: []const Server, family: options_mod.AddressFamily) bool {
    for (servers) |server| {
        const parsed = dns.ip_literal.parse(server.host) catch continue;
        const matches = switch (parsed) {
            .ip4 => family == .ipv4,
            .ip6 => family == .ipv6,
        };
        if (!matches) return false;
    }
    return true;
}

fn hasUnsafeHttpByte(text: []const u8) bool {
    for (text) |c| if (c <= ' ' or c >= 0x7f or c == '#') return true;
    return false;
}

fn isValidEcsInput(text: []const u8) bool {
    if (text.len == 0) return false;
    if (std.mem.eql(u8, text, "0")) return true;
    if (std.mem.findScalar(u8, text, '/')) |slash| {
        const addr_text = text[0..slash];
        const prefix_text = text[slash + 1 ..];
        if (prefix_text.len == 0) return false;
        const prefix = std.fmt.parseInt(u8, prefix_text, 10) catch return false;
        const parsed = dns.ip_literal.parse(addr_text) catch return false;
        const max_prefix: u8 = switch (parsed) {
            .ip4 => 32,
            .ip6 => 128,
        };
        return prefix <= max_prefix;
    }
    _ = dns.ip_literal.parse(text) catch return false;
    return true;
}

fn isValidCookieInput(text: []const u8) bool {
    if (text.len == 0) return true;
    if (text.len % 2 != 0 or text.len > 80 or (text.len != 16 and text.len < 32)) return false;
    for (text) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

fn isValidVerifyTimeSyntax(text: []const u8) bool {
    if (text.len == 0) return false;
    if (text[0] == '+' or text[0] == '-') {
        if (text.len < 3) return false;
        const mult: i64 = switch (text[text.len - 1]) {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            else => return false,
        };
        const digits = text[1 .. text.len - 1];
        for (digits) |c| if (!std.ascii.isDigit(c)) return false;
        const mag = std.fmt.parseInt(i64, digits, 10) catch return false;
        const delta = std.math.mul(i64, mag, mult) catch return false;
        // Guard against overflow when added to or subtracted from realistic Unix epoch timestamps.
        if (delta > 300_000_000_000) return false;
        return true;
    }
    if (std.mem.findScalar(u8, text, 'T') != null or std.mem.findScalar(u8, text, 't') != null) {
        if (text.len != 20 and text.len != 25) return false;
        if (text[4] != '-' or text[7] != '-' or (text[10] != 'T' and text[10] != 't') or text[13] != ':' or text[16] != ':') return false;
        const year = parseVerifyDigits(u32, text[0..4]) orelse return false;
        const month = parseVerifyDigits(u32, text[5..7]) orelse return false;
        const day = parseVerifyDigits(u32, text[8..10]) orelse return false;
        const hour = parseVerifyDigits(u32, text[11..13]) orelse return false;
        const minute = parseVerifyDigits(u32, text[14..16]) orelse return false;
        const second = parseVerifyDigits(u32, text[17..19]) orelse return false;
        if (!isValidUtcCivilDateTime(year, month, day, hour, minute, second)) return false;
        const tz = text[19..];
        if (tz.len == 1) return tz[0] == 'Z' or tz[0] == 'z';
        if (tz.len != 6 or (tz[0] != '+' and tz[0] != '-') or tz[3] != ':') return false;
        const off_h = parseVerifyDigits(u32, tz[1..3]) orelse return false;
        const off_m = parseVerifyDigits(u32, tz[4..6]) orelse return false;
        return off_h <= 23 and off_m <= 59;
    }
    for (text) |c| if (!std.ascii.isDigit(c)) return false;
    if (text.len == 14) {
        const year = parseVerifyDigits(u32, text[0..4]) orelse return false;
        const month = parseVerifyDigits(u32, text[4..6]) orelse return false;
        const day = parseVerifyDigits(u32, text[6..8]) orelse return false;
        const hour = parseVerifyDigits(u32, text[8..10]) orelse return false;
        const minute = parseVerifyDigits(u32, text[10..12]) orelse return false;
        const second = parseVerifyDigits(u32, text[12..14]) orelse return false;
        return isValidUtcCivilDateTime(year, month, day, hour, minute, second);
    }
    _ = std.fmt.parseInt(i64, text, 10) catch return false;
    return true;
}

fn parseVerifyDigits(comptime T: type, text: []const u8) ?T {
    if (text.len == 0) return null;
    for (text) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(T, text, 10) catch null;
}

fn isValidUtcCivilDateTime(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) bool {
    if (year < 1970 or year > 9999) return false;
    if (month < 1 or month > 12 or hour > 23 or minute > 59 or second > 59) return false;
    const max_day: u32 = switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if ((year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)) 29 else 28,
        else => 0,
    };
    return day >= 1 and day <= max_day;
}
