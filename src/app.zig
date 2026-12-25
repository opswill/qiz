// Top-level command runner for query, diff, check, verify, trace, whois (RDAP), and bench modes.
const std = @import("std");
const build_options = @import("build_options");
const cli = @import("cli/args.zig");
const validate = @import("cli/validate.zig");
const request = @import("query/request.zig");
const execute = @import("query/execute.zig");
const help = @import("output/help.zig");
const response_output = @import("output/response.zig");
const rdap_output = @import("output/rdap.zig");
const diff_output = @import("output/diff.zig");
const check_output = @import("output/check.zig");
const verify_output = @import("output/verify.zig");
const style_mod = @import("output/style.zig");
const compat_terminal = @import("platform/compat/terminal.zig");
const resolver = @import("query/resolver_config.zig");
const search_query = @import("query/search.zig");
const diff_query = @import("query/diff.zig");
const check_query = @import("query/check.zig");
const trace = @import("query/trace.zig");
const verify_query = @import("query/verify.zig");
const rdap = @import("query/rdap.zig");
const bench = @import("bench/runner.zig");
const ColorMode = @import("options.zig").ColorMode;
const EffectiveServerOptions = @import("options.zig").EffectiveServerOptions;
const Options = @import("options.zig").Options;
const idn = @import("dns/idn.zig");

const QueryLine = request.QueryLine;

pub fn run(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    return runWithEnv(io, allocator, args, null, stdout, stderr);
}

pub fn runWithEnv(
    io: std.Io,
    allocator: std.mem.Allocator,
    args: []const []const u8,
    env: ?*const std.process.Environ.Map,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) !u8 {
    if (args.len == 0) {
        const stdout_color = compat_terminal.resolveColor(io, env, .auto, .stdout);
        try help.printStyled(stdout, .query, stdout_color);
        return 0;
    }

    var diag: cli.Diagnostic = .{};
    var opts = cli.parseWithDiagnostic(allocator, args, &diag) catch |err| {
        const help_command = inferHelpCommand(args);
        const stderr_color = compat_terminal.resolveColor(io, env, inferColorMode(args), .stderr);
        try printErrorLine(stderr, stderr_color, @errorName(err), if (diag.hasMessage()) diag.message() else null, help_command);
        return error.InvalidArguments;
    };
    defer opts.deinit(allocator);

    const stdout_color = compat_terminal.resolveColor(io, env, opts.color, .stdout);
    opts.color_enabled = opts.output == .human and stdout_color;
    opts.stderr_color_enabled = compat_terminal.resolveColor(io, env, opts.color, .stderr);

    if (opts.help) {
        try help.printStyled(stdout, opts.command, stdout_color);
        return 0;
    }
    if (opts.version and opts.command == .query) {
        try stdout.print("qiz {s}\n", .{build_options.version});
        return 0;
    }

    // Validate CLI options before probing system resolvers so argument errors
    // surface cleanly even on hosts without /etc/resolv.conf.
    diag = .{};
    validate.optionsWithDiagnostic(&opts, &diag) catch |err| {
        const help_command = switch (opts.command) {
            .query => "qiz -h",
            .diff => "qiz diff -h",
            .check => "qiz check -h",
            .verify => "qiz verify -h",
            .trace => "qiz trace -h",
            .bench => "qiz bench -h",
            .rdap => "qiz whois -h",
        };
        try printErrorLine(stderr, opts.stderr_color_enabled, @errorName(err), if (diag.hasMessage()) diag.message() else null, help_command);
        return switch (err) {
            error.UnsupportedFeature => err,
            else => error.InvalidArguments,
        };
    };

    if (opts.command == .query or opts.command == .bench) try resolver.fillDefaultServer(io, allocator, &opts);
    if (opts.command == .query and opts.search and !opts.reverse) try resolver.fillSearchConfig(io, allocator, &opts);

    var eff_storage: ?EffectiveServerOptions = null;
    defer if (eff_storage) |*eff| eff.deinit(allocator);
    const active_opts: *Options = if (opts.command != .diff and opts.servers.items.len == 1 and opts.servers.items[0].hasOverrides()) blk: {
        eff_storage = try EffectiveServerOptions.init(allocator, &opts, opts.servers.items[0]);
        break :blk &eff_storage.?.opts;
    } else &opts;

    switch (active_opts.command) {
        .bench => {
            bench.runWithProgress(io, allocator, active_opts, stdout, stderr) catch |err| switch (err) {
                error.BenchInterrupted => return 130,
                error.InvalidQueryFileLine,
                error.BenchFileTypeConflict,
                error.EcsClassConflict,
                error.InvalidDnsName,
                error.InvalidIdnName,
                error.PaddingTooLarge,
                error.UnknownType,
                error.UnknownClass,
                => {
                    try printErrorLine(stderr, active_opts.stderr_color_enabled, @errorName(err), null, "qiz bench -h");
                    return error.InvalidArguments;
                },
                error.UnsupportedFeature => {
                    try printErrorLine(stderr, active_opts.stderr_color_enabled, @errorName(err), null, "qiz bench -h");
                    return err;
                },
                else => return err,
            };
            return 0;
        },
        .rdap => {
            var failure: rdap.FailureInfo = .{};
            defer failure.deinit(allocator);
            var result = rdap.lookupWithFailure(io, allocator, active_opts, &failure) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                const is_input_err = err == error.InvalidRdapTarget or err == error.InvalidIdnName;
                if (active_opts.output == .json and !is_input_err) {
                    try rdap_output.printJsonFailure(stdout, active_opts, err, failure.target_kind, failure.last_status, failure.attempts.items);
                    return 1;
                }
                try rdap_output.printFailure(stderr, active_opts, err, failure.target_kind, failure.last_status, failure.attempts.items);
                return if (is_input_err) error.InvalidArguments else 1;
            };
            defer result.deinit(allocator);
            rdap_output.print(stdout, allocator, active_opts, &result) catch |err| {
                if (err == error.InvalidRdapJson) {
                    if (active_opts.output == .json) {
                        try rdap_output.printJsonFailure(stdout, active_opts, err, result.target.kind, result.status, result.attempts.items);
                    } else {
                        try rdap_output.printFailure(stderr, active_opts, err, result.target.kind, result.status, result.attempts.items);
                    }
                    return 1;
                }
                return err;
            };
            return 0;
        },
        .diff => {
            var result = try diff_query.run(io, allocator, active_opts);
            defer result.deinit(allocator);
            try diff_output.print(stdout, allocator, active_opts, &result);
            return result.exitCode();
        },
        .check => {
            var result = check_query.run(io, allocator, active_opts) catch |err| switch (err) {
                error.InvalidDnsName,
                error.InvalidIdnName,
                error.UnsupportedFeature,
                => {
                    try printErrorLine(stderr, active_opts.stderr_color_enabled, @errorName(err), null, "qiz check -h");
                    return error.InvalidArguments;
                },
                else => return err,
            };
            defer result.deinit(allocator);
            try check_output.print(stdout, active_opts, &result);
            return result.exitCode();
        },
        .trace => {
            const ok = trace.run(io, allocator, active_opts, stdout) catch |err| switch (err) {
                error.InvalidDnsName,
                error.InvalidIdnName,
                error.PaddingTooLarge,
                error.UnsupportedFeature,
                => {
                    try printErrorLine(stderr, active_opts.stderr_color_enabled, @errorName(err), null, "qiz trace -h");
                    return error.InvalidArguments;
                },
                else => return err,
            };
            return if (ok) 0 else 1;
        },
        .verify => {
            var result = verify_query.run(io, allocator, active_opts) catch |err| switch (err) {
                error.InvalidTrustAnchor,
                error.TrustAnchorFileReadFailed,
                error.TrustAnchorFileTooBig,
                error.TrustAnchorLimitExceeded,
                error.MissingTrustAnchors,
                error.InvalidVerifyTime,
                error.PaddingTooLarge,
                error.InvalidDnsName,
                error.InvalidIdnName,
                error.UnsupportedFeature,
                => {
                    try printErrorLine(stderr, active_opts.stderr_color_enabled, @errorName(err), null, "qiz verify -h");
                    return error.InvalidArguments;
                },
                else => return err,
            };
            defer result.deinit(allocator);
            try verify_output.print(stdout, allocator, active_opts, &result);
            return result.exitCode();
        },
        .query => {},
    }
    if (active_opts.query_file != null) {
        queryFile(io, allocator, active_opts, stdout, stderr) catch |err| {
            if (err == error.QueryFailedPrinted) return 1;
            return err;
        };
        return 0;
    }

    if (active_opts.query_types.items.len > 1) {
        queryMultiTypes(io, allocator, active_opts, stdout, stderr) catch |err| {
            if (err == error.QueryFailedPrinted) return 1;
            return err;
        };
        return 0;
    }

    queryOnce(io, allocator, active_opts, stdout, stderr) catch |err| {
        if (err == error.QueryFailedPrinted) return 1;
        return err;
    };
    return 0;
}

pub fn printErrorLine(
    w: *std.Io.Writer,
    color_enabled: bool,
    err_name: []const u8,
    detail: ?[]const u8,
    help_command: ?[]const u8,
) !void {
    const s = style_mod.Style.init(color_enabled);
    try s.write(w, .err_bold, "qiz:");
    try w.writeByte(' ');
    try s.write(w, .err, err_name);
    if (detail) |msg| {
        try w.print(": {s}", .{msg});
    }
    if (help_command) |cmd| {
        try s.print(w, .muted, "; see '{s}'", .{cmd});
    }
    try w.writeByte('\n');
}

pub fn inferColorMode(args: []const []const u8) ColorMode {
    var mode: ColorMode = .auto;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--")) break;
        if (std.mem.eql(u8, arg, "--color")) {
            if (i + 1 < args.len) {
                i += 1;
                if (parseColorHint(args[i])) |parsed| mode = parsed;
            }
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--color=")) {
            if (parseColorHint(arg["--color=".len..])) |parsed| mode = parsed;
        }
    }
    return mode;
}

fn parseColorHint(text: []const u8) ?ColorMode {
    if (std.ascii.eqlIgnoreCase(text, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(text, "always")) return .always;
    if (std.ascii.eqlIgnoreCase(text, "never")) return .never;
    return null;
}

fn inferHelpCommand(args: []const []const u8) []const u8 {
    if (args.len == 0) return "qiz -h";
    if (std.mem.eql(u8, args[0], "diff")) return "qiz diff -h";
    if (std.mem.eql(u8, args[0], "check")) return "qiz check -h";
    if (std.mem.eql(u8, args[0], "verify")) return "qiz verify -h";
    if (std.mem.eql(u8, args[0], "trace")) return "qiz trace -h";
    if (std.mem.eql(u8, args[0], "whois")) return "qiz whois -h";
    if (std.mem.eql(u8, args[0], "bench")) return "qiz bench -h";
    return "qiz -h";
}

fn readQueryInput(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    if (std.mem.eql(u8, path, "-")) {
        var buf: [4096]u8 = undefined;
        var reader = std.Io.File.stdin().reader(io, &buf);
        return reader.interface.allocRemaining(allocator, .limited(1024 * 1024 + 1)) catch |err| switch (err) {
            error.StreamTooLong => return error.FileTooBig,
            error.ReadFailed => return reader.err orelse error.ReadFailed,
            else => return err,
        };
    }
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024 + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.FileTooBig,
        else => return err,
    };
}

fn queryMultiTypes(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const original_qtype = opts.qtype;
    defer opts.qtype = original_qtype;

    if (opts.output == .json) {
        var buffer: std.Io.Writer.Allocating = .init(allocator);
        defer buffer.deinit();
        var any_failed = false;
        try buffer.writer.writeAll("{\"responses\":[");
        for (opts.query_types.items, 0..) |qtype, i| {
            if (i != 0) try buffer.writer.writeByte(',');
            opts.qtype = qtype;
            if (!try queryOnceJsonValue(io, allocator, opts, &buffer.writer)) any_failed = true;
        }
        try buffer.writer.writeAll("]}\n");
        try stdout.writeAll(buffer.written());
        if (any_failed) return error.QueryFailedPrinted;
        return;
    }

    var failed = false;
    for (opts.query_types.items, 0..) |qtype, i| {
        if (i != 0 and opts.output != .short) try stdout.writeByte('\n');
        opts.qtype = qtype;
        if (!try queryHumanValue(io, allocator, opts, stdout, stderr)) failed = true;
    }
    if (failed) return error.QueryFailedPrinted;
}

fn queryFile(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const content = try readQueryInput(io, allocator, opts.query_file.?);
    defer allocator.free(content);

    var queries: std.ArrayList(QueryLine) = .empty;
    defer queries.deinit(allocator);
    try request.parseQueryFile(allocator, content, &queries);
    if (queries.items.len == 0) return error.EmptyQueryFile;

    if (opts.query_types.items.len != 0) {
        for (queries.items) |line| {
            if (line.has_type) {
                try printErrorLine(stderr, opts.stderr_color_enabled, "QueryFileTypeConflict", "query file lines with explicit types cannot be combined with -t/--type", "qiz -h");
                return error.InvalidArguments;
            }
        }
    }

    for (queries.items) |line| {
        try validateQueryLine(opts, line, stderr);
    }

    const original_name = opts.name;
    const original_qtype = opts.qtype;
    const original_qclass = opts.qclass;
    const original_owned = opts.owned_name;
    defer {
        opts.name = original_name;
        opts.qtype = original_qtype;
        opts.qclass = original_qclass;
        opts.owned_name = original_owned;
    }

    const has_override_types = opts.query_types.items.len != 0;

    if (opts.output == .json) {
        var buffer: std.Io.Writer.Allocating = .init(allocator);
        defer buffer.deinit();
        var any_failed = false;
        var emitted: usize = 0;
        try buffer.writer.writeAll("{\"responses\":[");
        for (queries.items) |line| {
            const types: []const u16 = if (has_override_types) opts.query_types.items else &.{line.qtype};
            for (types) |qtype| {
                if (emitted != 0) try buffer.writer.writeByte(',');
                emitted += 1;
                setQueryLine(opts, line, qtype);
                if (!try queryOnceJsonValue(io, allocator, opts, &buffer.writer)) any_failed = true;
            }
        }
        try buffer.writer.writeAll("]}\n");
        try stdout.writeAll(buffer.written());
        if (any_failed) return error.QueryFailedPrinted;
        return;
    }

    var failed = false;
    var emitted: usize = 0;
    for (queries.items) |line| {
        const types: []const u16 = if (has_override_types) opts.query_types.items else &.{line.qtype};
        for (types) |qtype| {
            if (emitted != 0 and opts.output != .short) try stdout.writeByte('\n');
            emitted += 1;
            setQueryLine(opts, line, qtype);
            if (!try queryHumanValue(io, allocator, opts, stdout, stderr)) failed = true;
        }
    }
    if (failed) return error.QueryFailedPrinted;
}

fn validateQueryLine(opts: *const Options, line: QueryLine, stderr: *std.Io.Writer) !void {
    if (opts.ecs != null and line.qclass != 1) {
        try printErrorLine(stderr, opts.stderr_color_enabled, "EcsClassConflict", null, "qiz -h");
        return error.InvalidArguments;
    }
    if (idn.hasNonAscii(line.name)) {
        if (!opts.idn_enabled) {
            try printErrorLine(stderr, opts.stderr_color_enabled, "UnsupportedFeature", null, "qiz -h");
            return error.UnsupportedFeature;
        }
        if (!std.unicode.utf8ValidateSlice(line.name)) {
            try printErrorLine(stderr, opts.stderr_color_enabled, "InvalidIdnName", null, "qiz -h");
            return error.InvalidArguments;
        }
    }
}

fn setQueryLine(opts: *Options, line: QueryLine, qtype: u16) void {
    opts.name = line.name;
    opts.qtype = qtype;
    opts.qclass = line.qclass;
    opts.owned_name = false;
}

fn queryHumanValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !bool {
    queryOnce(io, allocator, opts, stdout, stderr) catch |err| {
        if (err == error.QueryFailedPrinted) return false;
        return err;
    };
    return true;
}

fn queryOnce(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (opts.search and !opts.reverse and opts.name != null and opts.search_domains.items.len != 0) {
        var candidates = try search_query.buildCandidates(allocator, opts.name.?, opts.search_domains.items, opts.effective_ndots);
        defer candidates.deinit(allocator);
        const orig_name = opts.name;
        const orig_owned = opts.owned_name;
        defer {
            opts.name = orig_name;
            opts.owned_name = orig_owned;
        }
        for (candidates.items.items, 0..) |candidate, idx| {
            opts.name = candidate;
            opts.owned_name = false;
            const is_last = idx + 1 == candidates.items.items.len;
            if (try queryOnceAttempt(io, allocator, opts, stdout, stderr, !is_last)) return;
        }
        return;
    }
    _ = try queryOnceAttempt(io, allocator, opts, stdout, stderr, false);
}

fn queryOnceAttempt(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    continue_on_nxdomain: bool,
) !bool {
    const packet = request.build(allocator, opts) catch |err| {
        if (err == error.OutOfMemory) return err;
        if (opts.output == .json) {
            try response_output.printJsonErrorValue(stdout, opts, null, err, 0, 0);
            try stdout.writeByte('\n');
            return error.QueryFailedPrinted;
        }
        if (opts.output == .short) {
            try printErrorLine(stderr, opts.stderr_color_enabled, @errorName(err), null, null);
            return error.QueryFailedPrinted;
        }
        try response_output.printQueryFailureWithAttempts(stdout, opts, null, err, 0);
        return error.QueryFailedPrinted;
    };
    defer allocator.free(packet);

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var failure: execute.FailureInfo = .{};
    var result = execute.queryWithFailure(io, allocator, opts, packet, &failure) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        const failed_server: ?usize = if (failure.attempts > 0) failure.server_index else null;
        if (opts.output == .json) {
            try response_output.printJsonErrorValue(stdout, opts, failed_server, err, elapsedMs(io, started), failure.retries);
            try stdout.writeByte('\n');
            return error.QueryFailedPrinted;
        }
        if (opts.verbose) try response_output.printVerboseQueryWireStyled(stdout, opts.color_enabled, packet);
        if (opts.output == .short) {
            try printErrorLine(stderr, opts.stderr_color_enabled, @errorName(err), null, null);
            return error.QueryFailedPrinted;
        }
        try response_output.printQueryFailureWithAttempts(stdout, opts, failed_server, err, failure.attempts);
        return error.QueryFailedPrinted;
    };
    defer result.deinit(allocator);
    if (continue_on_nxdomain and search_query.isNxdomainResponse(result.response)) return false;

    try response_output.printResponseWithDiagnostics(stdout, allocator, opts, result.protocol, result.server_index, packet, result.response, elapsedMs(io, started), result.retries, result.http_version, result.resolved_ip, &result.diagnostics);
    return true;
}

fn queryOnceJsonValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer) !bool {
    if (opts.search and !opts.reverse and opts.name != null and opts.search_domains.items.len != 0) {
        var candidates = try search_query.buildCandidates(allocator, opts.name.?, opts.search_domains.items, opts.effective_ndots);
        defer candidates.deinit(allocator);
        const orig_name = opts.name;
        const orig_owned = opts.owned_name;
        defer {
            opts.name = orig_name;
            opts.owned_name = orig_owned;
        }
        for (candidates.items.items, 0..) |candidate, idx| {
            opts.name = candidate;
            opts.owned_name = false;
            const is_last = idx + 1 == candidates.items.items.len;
            const outcome = try queryOnceJsonAttempt(io, allocator, opts, stdout, !is_last);
            switch (outcome) {
                .continue_search => continue,
                .done_ok => return true,
                .done_err => return false,
            }
        }
        return false;
    }
    return switch (try queryOnceJsonAttempt(io, allocator, opts, stdout, false)) {
        .done_ok => true,
        .done_err, .continue_search => false,
    };
}

const JsonAttemptOutcome = enum { done_ok, done_err, continue_search };

fn queryOnceJsonAttempt(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: *const Options,
    stdout: *std.Io.Writer,
    continue_on_nxdomain: bool,
) !JsonAttemptOutcome {
    const packet = request.build(allocator, opts) catch |err| {
        if (err == error.OutOfMemory) return err;
        try response_output.printJsonErrorValue(stdout, opts, null, err, 0, 0);
        return .done_err;
    };
    defer allocator.free(packet);
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var failure: execute.FailureInfo = .{};
    var result = execute.queryWithFailure(io, allocator, opts, packet, &failure) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        const failed_server: ?usize = if (failure.attempts > 0) failure.server_index else null;
        try response_output.printJsonErrorValue(stdout, opts, failed_server, err, elapsedMs(io, started), failure.retries);
        return .done_err;
    };
    defer result.deinit(allocator);
    if (continue_on_nxdomain and search_query.isNxdomainResponse(result.response)) return .continue_search;
    try response_output.printJsonValue(stdout, allocator, opts, result.protocol, result.server_index, packet, result.response, elapsedMs(io, started), result.retries, result.http_version, result.resolved_ip, &result.diagnostics);
    return .done_ok;
}

fn elapsedMs(io: std.Io, started: std.Io.Clock.Timestamp) u64 {
    return @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
}
