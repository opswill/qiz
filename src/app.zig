// Top-level command runner for query, trace, whois (RDAP), and bench modes.
const std = @import("std");
const build_options = @import("build_options");
const cli = @import("cli/args.zig");
const validate = @import("cli/validate.zig");
const request = @import("query/request.zig");
const execute = @import("query/execute.zig");
const help = @import("output/help.zig");
const response_output = @import("output/response.zig");
const rdap_output = @import("output/rdap.zig");
const verify_output = @import("output/verify.zig");
const resolver = @import("query/resolver_config.zig");
const trace = @import("query/trace.zig");
const verify_query = @import("query/verify.zig");
const rdap = @import("query/rdap.zig");
const bench = @import("bench/runner.zig");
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
    var diag: cli.Diagnostic = .{};
    var opts = cli.parseWithDiagnostic(allocator, args, &diag) catch |err| {
        const help_command = inferHelpCommand(args);
        if (diag.hasMessage()) {
            try stderr.print("qiz: {s}: {s}; see '{s}'\n", .{ @errorName(err), diag.message(), help_command });
        } else {
            try stderr.print("qiz: {s}; see '{s}'\n", .{ @errorName(err), help_command });
        }
        return error.InvalidArguments;
    };
    defer opts.deinit(allocator);

    if (opts.help) {
        try help.print(stdout, opts.command);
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
            .verify => "qiz verify -h",
            .trace => "qiz trace -h",
            .bench => "qiz bench -h",
            .rdap => "qiz whois -h",
        };
        if (diag.hasMessage()) {
            try stderr.print("qiz: {s}: {s}; see '{s}'\n", .{ @errorName(err), diag.message(), help_command });
        } else {
            try stderr.print("qiz: {s}; see '{s}'\n", .{ @errorName(err), help_command });
        }
        return switch (err) {
            error.UnsupportedFeature => err,
            else => error.InvalidArguments,
        };
    };

    if (opts.command == .query or opts.command == .bench or (opts.command == .verify and !opts.verify_iterative)) try resolver.fillDefaultServer(io, allocator, &opts);

    switch (opts.command) {
        .bench => {
            bench.runWithProgress(io, allocator, &opts, stdout, stderr) catch |err| switch (err) {
                error.BenchInterrupted => return 130,
                else => return err,
            };
            return 0;
        },
        .rdap => {
            var failure: rdap.FailureInfo = .{};
            defer failure.deinit(allocator);
            var result = rdap.lookupWithFailure(io, allocator, &opts, &failure) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                if (opts.output == .json and err != error.InvalidRdapTarget) {
                    try rdap_output.printJsonFailure(stdout, &opts, err, failure.target_kind, failure.last_status, failure.attempts.items);
                    return 1;
                }
                try rdap_output.printFailure(stderr, &opts, err, failure.target_kind, failure.last_status, failure.attempts.items);
                return if (err == error.InvalidRdapTarget) error.InvalidArguments else 1;
            };
            defer result.deinit(allocator);
            rdap_output.print(stdout, allocator, &opts, &result) catch |err| {
                if (opts.output == .json and err == error.InvalidRdapJson) {
                    try rdap_output.printJsonFailure(stdout, &opts, err, result.target.kind, result.status, result.attempts.items);
                    return 1;
                }
                return err;
            };
            return 0;
        },
        .trace => {
            return if (try trace.run(io, allocator, &opts, stdout)) 0 else 1;
        },
        .verify => {
            var result = verify_query.run(io, allocator, &opts) catch |err| switch (err) {
                error.InvalidTrustAnchor,
                error.TrustAnchorFileReadFailed,
                error.TrustAnchorFileTooBig,
                error.TrustAnchorLimitExceeded,
                error.MissingTrustAnchors,
                error.InvalidVerifyTime,
                error.InvalidDnsName,
                error.InvalidIdnName,
                error.UnsupportedFeature,
                => {
                    try stderr.print("qiz: {s}; see 'qiz verify -h'\n", .{@errorName(err)});
                    return error.InvalidArguments;
                },
                else => return err,
            };
            defer result.deinit(allocator);
            try verify_output.print(stdout, allocator, &opts, &result);
            return result.exitCode();
        },
        .query => {},
    }
    if (opts.query_file != null) {
        queryFile(io, allocator, &opts, stdout, stderr) catch |err| {
            if (err == error.QueryFailedPrinted) return 1;
            return err;
        };
        return 0;
    }

    if (opts.server_strategy == .all) {
        if (opts.output == .json) {
            return if (try queryAllJson(io, allocator, &opts, stdout)) 0 else 1;
        }
        return if (try queryAllHuman(io, allocator, &opts, stdout, stderr)) 0 else 1;
    }

    queryOnce(io, allocator, &opts, stdout, null) catch |err| {
        if (err == error.QueryFailedPrinted) return 1;
        return err;
    };
    return 0;
}

fn inferHelpCommand(args: []const []const u8) []const u8 {
    if (args.len == 0) return "qiz -h";
    if (std.mem.eql(u8, args[0], "verify")) return "qiz verify -h";
    if (std.mem.eql(u8, args[0], "trace")) return "qiz trace -h";
    if (std.mem.eql(u8, args[0], "whois")) return "qiz whois -h";
    if (std.mem.eql(u8, args[0], "bench")) return "qiz bench -h";
    return "qiz -h";
}

fn queryFile(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const content = std.Io.Dir.cwd().readFileAlloc(io, opts.query_file.?, allocator, .limited(1024 * 1024 + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.FileTooBig,
        else => return err,
    };
    defer allocator.free(content);

    var queries: std.ArrayList(QueryLine) = .empty;
    defer queries.deinit(allocator);
    try request.parseQueryFile(allocator, content, &queries);
    if (queries.items.len == 0) return error.EmptyQueryFile;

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

    if (opts.output == .json) {
        var buffer: std.Io.Writer.Allocating = .init(allocator);
        defer buffer.deinit();
        var any_failed = false;
        try buffer.writer.writeAll("{\"responses\":[");
        for (queries.items, 0..) |line, i| {
            if (i != 0) try buffer.writer.writeByte(',');
            setQueryLine(opts, line);
            if (!try queryJsonValue(io, allocator, opts, &buffer.writer)) any_failed = true;
        }
        try buffer.writer.writeAll("]}\n");
        try stdout.writeAll(buffer.written());
        if (any_failed) return error.QueryFailedPrinted;
        return;
    }

    var failed = false;
    for (queries.items, 0..) |line, i| {
        if (i != 0 and opts.output != .short) try stdout.writeByte('\n');
        setQueryLine(opts, line);
        if (!try queryHumanValue(io, allocator, opts, stdout, stderr)) failed = true;
    }
    if (failed) return error.QueryFailedPrinted;
}

fn validateQueryLine(opts: *const Options, line: QueryLine, stderr: *std.Io.Writer) !void {
    if (opts.ecs != null and line.qclass != 1) {
        try stderr.print("qiz: EcsClassConflict; see 'qiz -h'\n", .{});
        return error.InvalidArguments;
    }
    if (idn.hasNonAscii(line.name)) {
        if (!opts.idn_enabled) {
            try stderr.print("qiz: UnsupportedFeature; see 'qiz -h'\n", .{});
            return error.UnsupportedFeature;
        }
        if (!std.unicode.utf8ValidateSlice(line.name)) {
            try stderr.print("qiz: InvalidIdnName; see 'qiz -h'\n", .{});
            return error.InvalidArguments;
        }
    }
}

fn setQueryLine(opts: *Options, line: QueryLine) void {
    opts.name = line.name;
    opts.qtype = line.qtype;
    opts.qclass = line.qclass;
    opts.owned_name = false;
}

fn queryAllHuman(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !bool {
    var failed = false;
    for (opts.servers.items, 0..) |_, server_index| {
        queryOnce(io, allocator, opts, stdout, server_index) catch |err| {
            failed = true;
            if (err != error.QueryFailedPrinted) {
                try stderr.print("qiz: server {s}: {s}\n", .{ opts.servers.items[server_index].host, @errorName(err) });
            }
        };
        if (server_index + 1 < opts.servers.items.len and opts.output != .short) try stdout.writeByte('\n');
    }
    return !failed;
}

fn queryHumanValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !bool {
    if (opts.server_strategy == .all) {
        return queryAllHuman(io, allocator, opts, stdout, stderr);
    }
    queryOnce(io, allocator, opts, stdout, null) catch |err| {
        if (err == error.QueryFailedPrinted) return false;
        return err;
    };
    return true;
}

fn queryJsonValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer) !bool {
    if (opts.server_strategy == .all) {
        return queryAllJsonValue(io, allocator, opts, stdout);
    }
    return queryOnceJsonValue(io, allocator, opts, stdout, null);
}

fn queryOnce(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, server_index: ?usize) !void {
    const packet = request.build(allocator, opts) catch |err| {
        if (opts.output == .json and err != error.OutOfMemory) {
            try response_output.printJsonErrorValue(stdout, opts, server_index, err, 0, 0);
            try stdout.writeByte('\n');
            return error.QueryFailedPrinted;
        }
        return err;
    };
    defer allocator.free(packet);

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var result = (if (server_index) |idx|
        execute.queryServer(io, allocator, opts, packet, idx)
    else
        execute.query(io, allocator, opts, packet)) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        if (opts.output == .json) {
            const elapsed_ms: u64 = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
            try response_output.printJsonErrorValue(stdout, opts, server_index, err, elapsed_ms, opts.retries);
            try stdout.writeByte('\n');
            return error.QueryFailedPrinted;
        }
        if (opts.verbose) try response_output.printVerboseQueryWire(stdout, packet);
        if (opts.output != .short) {
            try response_output.printQueryFailure(stdout, opts, server_index, err);
            return error.QueryFailedPrinted;
        }
        return err;
    };
    defer result.deinit(allocator);
    const elapsed_ms: u64 = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));

    try response_output.printResponseWithDiagnostics(stdout, allocator, opts, result.protocol, result.server_index, packet, result.response, elapsed_ms, result.retries, result.http_version, result.resolved_ip, &result.diagnostics);
}

fn queryAllJson(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer) !bool {
    var buffer: std.Io.Writer.Allocating = .init(allocator);
    defer buffer.deinit();
    try buffer.writer.writeAll("{\"responses\":[");
    const all_ok = try queryAllJsonItems(io, allocator, opts, &buffer.writer);
    try buffer.writer.writeAll("]}\n");
    try stdout.writeAll(buffer.written());
    return all_ok;
}

fn queryAllJsonValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer) !bool {
    try stdout.writeAll("{\"responses\":[");
    const all_ok = try queryAllJsonItems(io, allocator, opts, stdout);
    try stdout.writeAll("]}");
    return all_ok;
}

fn queryAllJsonItems(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer) !bool {
    var all_ok = true;
    for (opts.servers.items, 0..) |_, server_index| {
        if (server_index != 0) try stdout.writeByte(',');
        if (!try queryOnceJsonValue(io, allocator, opts, stdout, server_index)) all_ok = false;
    }
    return all_ok;
}

fn queryOnceJsonValue(io: std.Io, allocator: std.mem.Allocator, opts: *Options, stdout: *std.Io.Writer, server_index: ?usize) !bool {
    const packet = request.build(allocator, opts) catch |err| {
        if (err == error.OutOfMemory) return err;
        try response_output.printJsonErrorValue(stdout, opts, server_index, err, 0, 0);
        return false;
    };
    defer allocator.free(packet);
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var result = (if (server_index) |idx|
        execute.queryServer(io, allocator, opts, packet, idx)
    else
        execute.query(io, allocator, opts, packet)) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        const elapsed_ms: u64 = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
        try response_output.printJsonErrorValue(stdout, opts, server_index, err, elapsed_ms, opts.retries);
        return false;
    };
    defer result.deinit(allocator);
    const elapsed_ms: u64 = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
    try response_output.printJsonValue(stdout, allocator, opts, result.protocol, result.server_index, packet, result.response, elapsed_ms, result.retries, result.http_version);
    return true;
}
