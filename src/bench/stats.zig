// Benchmark statistics aggregation and output formatting.
const std = @import("std");
const Options = @import("../options.zig").Options;
const DohMethod = @import("../options.zig").DohMethod;
const HttpVersion = @import("../options.zig").HttpVersion;
const Protocol = @import("../options.zig").Protocol;
const dns = @import("../dns/wire.zig");
const style_mod = @import("../output/style.zig");
const pool_policy = @import("pool_policy.zig");
const bench_schedule = @import("schedule.zig");
const LatencyDistribution = @import("latency_distribution.zig").LatencyDistribution;
const Style = style_mod.Style;

const latency_bounds_ms = [_]u64{ 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000 };

pub const max_error_buckets: usize = 8;

pub const ErrorBucket = struct {
    name: []const u8 = "",
    count: u64 = 0,
};

pub const Stats = struct {
    execution: enum { serial, worker_pool, multiplexed } = .serial,
    total_ns: u128 = 0,
    min_ns: u128 = std.math.maxInt(u128),
    max_ns: u128 = 0,
    success: u64 = 0,
    failed: u64 = 0,
    timeout_failed: u64 = 0,
    network_failed: u64 = 0,
    id_mismatch_failed: u64 = 0,
    rcode_failed: u64 = 0,
    badvers_failed: u64 = 0,
    badcookie_failed: u64 = 0,
    negative_failed: u64 = 0,
    validation_failed: u64 = 0,
    retry_count: u64 = 0,
    retry_success: u64 = 0,
    response_bytes_total: u64 = 0,
    response_min_bytes: usize = std.math.maxInt(usize),
    response_max_bytes: usize = 0,
    rcode_counts: [16]u64 = @splat(0),
    extended_rcode_other: u64 = 0,
    latency: LatencyDistribution = .{},
    latency_buckets: [latency_bounds_ms.len + 1]u64 = @splat(0),
    error_buckets: [max_error_buckets]ErrorBucket = @splat(.{}),
    error_buckets_len: usize = 0,
    error_other_count: u64 = 0,

    pub fn percentileNs(self: *const Stats, pct: u8) u64 {
        if (self.success == 0) return 0;
        const cap: u64 = @intCast(@min(self.max_ns, std.math.maxInt(u64)));
        return @min(self.latency.percentile(pct), cap);
    }
};

pub fn merge(dst: *Stats, src: *const Stats) void {
    dst.total_ns += src.total_ns;
    if (src.success != 0) {
        dst.min_ns = @min(dst.min_ns, src.min_ns);
        dst.max_ns = @max(dst.max_ns, src.max_ns);
    }
    dst.success += src.success;
    dst.failed += src.failed;
    dst.timeout_failed += src.timeout_failed;
    dst.network_failed += src.network_failed;
    dst.id_mismatch_failed += src.id_mismatch_failed;
    dst.rcode_failed += src.rcode_failed;
    dst.badvers_failed += src.badvers_failed;
    dst.badcookie_failed += src.badcookie_failed;
    dst.negative_failed += src.negative_failed;
    dst.validation_failed += src.validation_failed;
    dst.retry_count += src.retry_count;
    dst.retry_success += src.retry_success;
    dst.response_bytes_total += src.response_bytes_total;
    if (src.success != 0) dst.response_min_bytes = @min(dst.response_min_bytes, src.response_min_bytes);
    dst.response_max_bytes = @max(dst.response_max_bytes, src.response_max_bytes);
    for (&dst.rcode_counts, src.rcode_counts) |*dst_count, src_count| dst_count.* += src_count;
    dst.extended_rcode_other += src.extended_rcode_other;
    dst.latency.merge(&src.latency);
    for (&dst.latency_buckets, src.latency_buckets) |*dst_count, src_count| dst_count.* += src_count;
    for (src.error_buckets[0..src.error_buckets_len]) |bucket| {
        addErrorCount(dst, bucket.name, bucket.count);
    }
    dst.error_other_count += src.error_other_count;
}

fn addErrorCount(stats: *Stats, name: []const u8, count: u64) void {
    if (count == 0 or name.len == 0) return;
    for (stats.error_buckets[0..stats.error_buckets_len]) |*bucket| {
        if (std.mem.eql(u8, bucket.name, name)) {
            bucket.count += count;
            return;
        }
    }
    if (stats.error_buckets_len < max_error_buckets) {
        stats.error_buckets[stats.error_buckets_len] = .{ .name = name, .count = count };
        stats.error_buckets_len += 1;
    } else {
        stats.error_other_count += count;
    }
}

pub fn isValidationError(err: anyerror) bool {
    return switch (err) {
        error.InvalidDnsResponse,
        error.CookieMismatch,
        error.TruncatedDnsPacket,
        error.PayloadTooLarge,
        error.PacketTooShort,
        error.InvalidDnsName,
        error.CompressionLoop,
        error.InvalidCompressionPointer,
        error.NameTooLong,
        => true,
        else => false,
    };
}

pub fn recordFailure(stats: *Stats, err: anyerror) void {
    stats.failed += 1;
    addErrorCount(stats, @errorName(err), 1);
    if (err == error.Timeout) {
        stats.timeout_failed += 1;
    } else if (err == error.TransactionIdMismatch) {
        stats.id_mismatch_failed += 1;
    } else if (isValidationError(err)) {
        stats.validation_failed += 1;
    } else {
        stats.network_failed += 1;
    }
}

pub fn recordSuccess(stats: *Stats, rcode: u16, negative: bool, ns: u128, bytes: usize, retries: u16) void {
    stats.total_ns += ns;
    stats.min_ns = @min(stats.min_ns, ns);
    stats.max_ns = @max(stats.max_ns, ns);
    stats.success += 1;
    stats.retry_count += retries;
    if (retries != 0) stats.retry_success += 1;
    stats.response_bytes_total += @intCast(bytes);
    stats.response_min_bytes = @min(stats.response_min_bytes, bytes);
    stats.response_max_bytes = @max(stats.response_max_bytes, bytes);
    if (rcode < stats.rcode_counts.len) {
        stats.rcode_counts[rcode] += 1;
    } else if (rcode == 16) {
        stats.badvers_failed += 1;
    } else if (rcode == 23) {
        stats.badcookie_failed += 1;
    } else {
        stats.extended_rcode_other += 1;
    }
    if (rcode != 0) stats.rcode_failed += 1;
    if (negative) stats.negative_failed += 1;
    const latency_ns: u64 = @intCast(@min(ns, std.math.maxInt(u64)));
    stats.latency.add(latency_ns);
    var bucket: usize = latency_bounds_ms.len;
    for (latency_bounds_ms, 0..) |bound_ms, i| {
        if (latency_ns < bound_ms * std.time.ns_per_ms) {
            bucket = i;
            break;
        }
    }
    stats.latency_buckets[bucket] += 1;
}

pub fn writeJsonlFailure(w: *std.Io.Writer, opts: *const Options, server_index: usize, token: u64, ns: u128, err: anyerror) !void {
    var type_buf: [16]u8 = undefined;
    try w.print("{{\"token\":{d},\"server\":", .{token + 1});
    try writeServerString(w, opts, server_index);
    try w.writeAll(",\"protocol\":");
    try writeJsonString(w, @tagName(opts.protocol));
    try w.writeAll(",\"name\":");
    try writeJsonString(w, opts.name.?);
    try w.print(",\"type\":\"{s}\",\"latency_ms\":{d:.3},\"ok\":false,\"failure\":\"{s}\",\"error\":\"{s}\"}}\n", .{ typeName(opts.qtype, &type_buf), nsToMs(ns), benchErrorKind(err), @errorName(err) });
}

pub fn writeJsonlSuccess(w: *std.Io.Writer, opts: *const Options, server_index: usize, protocol: Protocol, token: u64, rcode: u16, ns: u128, bytes: usize, retries: u16) !void {
    var type_buf: [16]u8 = undefined;
    try w.print("{{\"token\":{d},\"server\":", .{token + 1});
    try writeServerString(w, opts, server_index);
    try w.writeAll(",\"protocol\":");
    try writeJsonString(w, @tagName(protocol));
    try w.writeAll(",\"name\":");
    try writeJsonString(w, opts.name.?);
    var rcode_buf: [16]u8 = undefined;
    try w.print(",\"type\":\"{s}\",\"rcode\":\"{s}\",\"latency_ms\":{d:.3},\"bytes\":{d},\"retries\":{d},\"ok\":true}}\n", .{ typeName(opts.qtype, &type_buf), rcodeName(rcode, &rcode_buf), nsToMs(ns), bytes, retries });
}

pub fn writeJson(w: *std.Io.Writer, stats: *const Stats, elapsed_ns: u128) !void {
    const total = stats.success + stats.failed;
    // Split across two format calls to stay under the 32-argument limit.
    try w.print(
        "\"total\":{d},\"success\":{d},\"failed\":{d},\"timeout\":{d},\"network\":{d},\"id_mismatch\":{d},\"rcode_error\":{d},\"badvers\":{d},\"badcookie\":{d},\"negative\":{d},\"validation\":{d},\"retry_count\":{d},\"retry_success\":{d},\"elapsed_ms\":{d:.3},\"min_ms\":{d:.3},\"avg_ms\":{d:.3},\"percentiles_approximate\":true,\"p50_ms\":{d:.3},\"p90_ms\":{d:.3},\"p95_ms\":{d:.3},\"p99_ms\":{d:.3},\"max_ms\":{d:.3},\"qps\":{d},\"attempt_qps\":{d},\"response_min_bytes\":{d},\"response_avg_bytes\":{d},\"response_max_bytes\":{d},",
        .{
            total,
            stats.success,
            stats.failed,
            stats.timeout_failed,
            stats.network_failed,
            stats.id_mismatch_failed,
            stats.rcode_failed,
            stats.badvers_failed,
            stats.badcookie_failed,
            stats.negative_failed,
            stats.validation_failed,
            stats.retry_count,
            stats.retry_success,
            nsToMs(elapsed_ns),
            statsMinMs(stats),
            statsAvgMs(stats),
            nsToMs(stats.percentileNs(50)),
            nsToMs(stats.percentileNs(90)),
            nsToMs(stats.percentileNs(95)),
            nsToMs(stats.percentileNs(99)),
            nsToMs(stats.max_ns),
            (@as(u128, stats.success) * std.time.ns_per_s) / elapsed_ns,
            (@as(u128, total) * std.time.ns_per_s) / elapsed_ns,
            if (stats.success == 0) 0 else stats.response_min_bytes,
            if (stats.success == 0) 0 else stats.response_bytes_total / stats.success,
            stats.response_max_bytes,
        },
    );
    try w.print(
        "\"rcodes\":{{\"NOERROR\":{d},\"FORMERR\":{d},\"SERVFAIL\":{d},\"NXDOMAIN\":{d},\"NOTIMP\":{d},\"REFUSED\":{d},\"BADVERS\":{d},\"BADCOOKIE\":{d},\"other\":{d}}}",
        .{
            stats.rcode_counts[0],
            stats.rcode_counts[1],
            stats.rcode_counts[2],
            stats.rcode_counts[3],
            stats.rcode_counts[4],
            stats.rcode_counts[5],
            stats.badvers_failed,
            stats.badcookie_failed,
            otherRcodes(stats),
        },
    );
}

pub fn writeHumanWithStatus(w: *std.Io.Writer, opts: *const Options, stats: *const Stats, elapsed_ns: u128, interrupted: bool) !void {
    const s = Style.init(opts.color_enabled);
    var type_buf: [16]u8 = undefined;
    const total = stats.success + stats.failed;
    const server = if (opts.servers.items.len == 0) null else opts.servers.items[0];
    try s.write(w, .heading, "DNS Benchmark");
    try w.writeByte('\n');
    if (interrupted) {
        try s.write(w, .label, "Status:      ");
        try s.write(w, .warn, "interrupted (partial results)");
        try w.writeByte('\n');
    }
    if (server) |srv| {
        try s.write(w, .label, "Target:      ");
        try writeHostPort(w, srv.host, srv.port);
        try w.writeByte(' ');
        try s.write(w, .info, protocolSummary(opts));
        try w.writeByte('\n');
    } else {
        try s.write(w, .label, "Target:      ");
        try w.writeAll("system resolver ");
        try s.write(w, .info, protocolSummary(opts));
        try w.writeByte('\n');
    }
    try s.write(w, .label, "Query:       ");
    try s.write(w, .primary, opts.name orelse "(file)");
    if (opts.bench_types.items.len > 1) {
        try w.writeByte(' ');
        for (opts.bench_types.items, 0..) |qtype, idx| {
            if (idx != 0) try w.writeByte(',');
            try s.write(w, .rr_type, typeName(qtype, &type_buf));
        }
        try w.writeByte('\n');
    } else if (opts.bench_types.items.len == 1) {
        try w.writeByte(' ');
        try s.write(w, .rr_type, typeName(opts.bench_types.items[0], &type_buf));
        try w.writeByte('\n');
    } else if (opts.query_file != null) {
        try w.writeByte('\n');
    } else {
        try w.writeByte(' ');
        try s.write(w, .rr_type, typeName(opts.qtype, &type_buf));
        try w.writeByte('\n');
    }
    try s.write(w, .label, "Concurrency: ");
    try w.print("{d}\n", .{opts.bench_concurrency});
    if (opts.verbose) try s.labelFmt(w, "Execution:   ", "{s}\n", .{@tagName(stats.execution)});
    try writeBenchConfig(w, s, opts);
    if (opts.bench_warmup_count != 0) {
        try s.write(w, .label, "Warmup:      ");
        try w.print("{d} requests\n", .{opts.bench_warmup_count});
    } else if (opts.bench_warmup_duration_ms) |ms| {
        try s.write(w, .label, "Warmup:      ");
        try w.print("{d} ms\n", .{ms});
    }
    try s.write(w, .label, "Requests:    ");
    try w.print("{d}\n", .{total});
    try s.write(w, .label, "Duration:    ");
    try writeSeconds2(w, elapsed_ns);
    try w.writeAll("\n\n");
    try s.write(w, .label, "Throughput:  ");
    try s.print(w, if (stats.success != 0) .ok_bold else .err_bold, "{d} successful qps", .{(@as(u128, stats.success) * std.time.ns_per_s) / elapsed_ns});
    try w.writeByte('\n');
    if (stats.failed != 0) {
        try s.write(w, .label, "Attempt rate: ");
        try w.print("{d} qps\n", .{(@as(u128, total) * std.time.ns_per_s) / elapsed_ns});
    }
    try w.writeByte('\n');
    try s.headingLine(w, "Latency (percentiles approximate)");
    try writeLatencyRow(w, s, "  min        ", if (stats.success == 0) 0 else stats.min_ns, .plain);
    try writeLatencyRow(w, s, "  avg        ", if (stats.success == 0) 0 else stats.total_ns / stats.success, .plain);
    try writeLatencyRow(w, s, "  p50        ", stats.percentileNs(50), .primary);
    try writeLatencyRow(w, s, "  p90        ", stats.percentileNs(90), .plain);
    try writeLatencyRow(w, s, "  p95        ", stats.percentileNs(95), .plain);
    try writeLatencyRow(w, s, "  p99        ", stats.percentileNs(99), .primary);
    try writeLatencyRow(w, s, "  max        ", stats.max_ns, .plain);
    try w.writeByte('\n');
    try writeLatencyHistogram(w, s, stats);

    try s.headingLine(w, "Results");
    try writeCountRow(w, s, "  success       ", stats.success, if (stats.success != 0) .ok else .muted);
    try writeCountRow(w, s, "  failed        ", stats.failed, if (stats.failed != 0) .err else .muted);
    try writeCountRow(w, s, "  timeout       ", stats.timeout_failed, if (stats.timeout_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  network       ", stats.network_failed, if (stats.network_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  id_mismatch   ", stats.id_mismatch_failed, if (stats.id_mismatch_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  rcode_error   ", stats.rcode_failed, if (stats.rcode_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  negative      ", stats.negative_failed, if (stats.negative_failed != 0) .warn else .muted);
    try writeCountRow(w, s, "  validation    ", stats.validation_failed, if (stats.validation_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  retry_count   ", stats.retry_count, if (stats.retry_count != 0) .warn else .muted);
    try writeCountRow(w, s, "  retry_success ", stats.retry_success, if (stats.retry_success != 0) .plain else .muted);
    try w.writeByte('\n');

    if (opts.verbose and stats.failed != 0) {
        try s.headingLine(w, "Error Breakdown");
        for (stats.error_buckets[0..stats.error_buckets_len]) |bucket| {
            try w.writeAll("  ");
            try s.printPadded(w, .label, bucket.name, 22);
            try s.print(w, .err, " {d}\n", .{bucket.count});
        }
        if (stats.error_other_count != 0) {
            try w.writeAll("  ");
            try s.printPadded(w, .label, "other", 22);
            try s.print(w, .err, " {d}\n", .{stats.error_other_count});
        }
        try w.writeByte('\n');
    }

    try s.headingLine(w, "Responses");
    try writeCountRow(w, s, "  NOERROR       ", stats.rcode_counts[0], if (stats.rcode_counts[0] != 0) .ok else .muted);
    try writeCountRow(w, s, "  FORMERR       ", stats.rcode_counts[1], if (stats.rcode_counts[1] != 0) .err else .muted);
    try writeCountRow(w, s, "  SERVFAIL      ", stats.rcode_counts[2], if (stats.rcode_counts[2] != 0) .err else .muted);
    try writeCountRow(w, s, "  NXDOMAIN      ", stats.rcode_counts[3], if (stats.rcode_counts[3] != 0) .warn else .muted);
    try writeCountRow(w, s, "  NOTIMP        ", stats.rcode_counts[4], if (stats.rcode_counts[4] != 0) .err else .muted);
    try writeCountRow(w, s, "  REFUSED       ", stats.rcode_counts[5], if (stats.rcode_counts[5] != 0) .err else .muted);
    try writeCountRow(w, s, "  BADVERS       ", stats.badvers_failed, if (stats.badvers_failed != 0) .err else .muted);
    try writeCountRow(w, s, "  BADCOOKIE     ", stats.badcookie_failed, if (stats.badcookie_failed != 0) .err else .muted);
    const other = otherRcodes(stats);
    try writeCountRow(w, s, "  other         ", other, if (other != 0) .err else .muted);
    try w.writeByte('\n');

    try s.headingLine(w, "Response Size");
    try s.labelFmt(w, "  min           ", "{d} B\n", .{if (stats.success == 0) 0 else stats.response_min_bytes});
    try s.labelFmt(w, "  avg           ", "{d} B\n", .{if (stats.success == 0) 0 else stats.response_bytes_total / stats.success});
    try s.labelFmt(w, "  max           ", "{d} B\n", .{stats.response_max_bytes});
}

fn writeLatencyRow(w: *std.Io.Writer, s: Style, label: []const u8, ns: u128, val_role: style_mod.Role) !void {
    try s.write(w, .label, label);
    try s.begin(w, val_role);
    try writeMillis2(w, ns);
    try s.end(w, val_role);
    try w.writeByte('\n');
}

fn writeCountRow(w: *std.Io.Writer, s: Style, label: []const u8, count: u64, role: style_mod.Role) !void {
    try s.write(w, .label, label);
    try s.print(w, role, "{d}", .{count});
    try w.writeByte('\n');
}

fn writeBenchConfig(w: *std.Io.Writer, s: Style, opts: *const Options) !void {
    if (opts.bench_duration_ms) |ms| {
        try s.write(w, .label, "Schedule:    ");
        try w.writeAll("duration ");
        try writeDurationMs(w, ms);
        try w.writeByte('\n');
    }
    if (opts.bench_connections != null or opts.verbose) {
        const effective_connections = pool_policy.connectionCount(opts, bench_schedule.activeServerCount(opts));
        try s.write(w, .label, "Connections: ");
        try w.print("{d}\n", .{effective_connections});
    }
    if (opts.verbose) {
        try s.write(w, .label, "Timeout:     ");
        try writeDurationMs(w, opts.timeout_ms);
        try w.writeByte('\n');
        try s.write(w, .label, "Retries:     ");
        try w.print("{d}\n", .{opts.retries});
    }
    if (opts.bench_rate) |rate| {
        try s.write(w, .label, "Rate:        ");
        try w.print("{d} qps\n", .{rate});
    }
    if (opts.query_file) |path| {
        try s.write(w, .label, "Workload:    ");
        try w.print("file {s}, mode {s}", .{ path, @tagName(opts.bench_file_mode) });
        if (opts.bench_shuffle) try w.writeAll(", shuffle");
        if (opts.bench_seed) |seed| try w.print(", seed {d}", .{seed});
        try w.writeByte('\n');
    }
    if (opts.bench_random_label_len != 0) {
        try s.write(w, .label, "Random:      ");
        try w.print("left-label {d}", .{opts.bench_random_label_len});
        if (opts.query_file == null) {
            if (opts.bench_seed) |seed| try w.print(", seed {d}", .{seed});
        }
        try w.writeByte('\n');
    }
    if (hasFailCondition(opts)) {
        try s.write(w, .label, "Fail on:     ");
        try writeFailConditions(w, opts);
        try w.writeByte('\n');
    }
    if (opts.protocol == .doh) {
        const doh_path = if (opts.servers.items.len != 0) opts.servers.items[0].doh_path else opts.doh_path;
        try s.write(w, .label, "HTTP:        ");
        try w.print("{s} {s} ({s})", .{ dohMethodName(opts.doh_method), doh_path, httpVersionName(opts.http_version) });
        if (opts.doh_headers.items.len != 0) {
            try w.print(", {d} custom {s}", .{
                opts.doh_headers.items.len,
                if (opts.doh_headers.items.len == 1) "header" else "headers",
            });
        }
        try w.writeByte('\n');
    }
    if ((opts.protocol == .dot or opts.protocol == .doh or opts.protocol == .doq) and (opts.tls_server_name != null or opts.insecure or opts.tls_ca_file != null)) {
        try s.write(w, .label, "TLS:         ");
        try w.print("sni={s}, insecure={}, custom_ca={}\n", .{ opts.tls_server_name orelse "default", opts.insecure, opts.tls_ca_file != null });
    }
}

fn writeDurationMs(w: *std.Io.Writer, ms: u64) !void {
    if (ms % 1000 == 0) return w.print("{d}s", .{ms / 1000});
    if (ms >= 1000) return w.print("{d}.{d:0>3}s", .{ ms / 1000, ms % 1000 });
    try w.print("{d}ms", .{ms});
}

fn writeHostPort(w: *std.Io.Writer, host: []const u8, port: u16) !void {
    const parsed = dns.ip_literal.parse(host) catch {
        try w.writeAll(host);
        try w.print(":{d}", .{port});
        return;
    };
    switch (parsed) {
        .ip4 => |ip| try w.print("{d}.{d}.{d}.{d}:{d}", .{ ip[0], ip[1], ip[2], ip[3], port }),
        .ip6 => |ip| {
            try w.writeByte('[');
            try dns.writeIpv6(w, ip);
            try w.print("]:{d}", .{port});
        },
    }
}

fn hasFailCondition(opts: *const Options) bool {
    return opts.fail_timeout or opts.fail_network or opts.fail_rcode or opts.fail_negative or opts.fail_idmismatch or opts.fail_validation;
}

fn writeFailConditions(w: *std.Io.Writer, opts: *const Options) !void {
    var first = true;
    if (opts.fail_timeout) try writeListItem(w, &first, "timeout");
    if (opts.fail_network) try writeListItem(w, &first, "network");
    if (opts.fail_rcode) try writeListItem(w, &first, "rcode");
    if (opts.fail_negative) try writeListItem(w, &first, "negative");
    if (opts.fail_idmismatch) try writeListItem(w, &first, "idmismatch");
    if (opts.fail_validation) try writeListItem(w, &first, "validation");
}

fn writeListItem(w: *std.Io.Writer, first: *bool, text: []const u8) !void {
    if (!first.*) try w.writeAll(", ");
    first.* = false;
    try w.writeAll(text);
}

fn writeLatencyHistogram(w: *std.Io.Writer, s: Style, stats: *const Stats) !void {
    if (stats.success == 0) return;
    try s.headingLine(w, "Latency Histogram");
    for (stats.latency_buckets, 0..) |count, i| {
        try writeHistogramLabel(w, s, &latency_bounds_ms, i);
        if (count == 0) {
            try s.print(w, .muted, " {d: >8}  ", .{count});
            try s.begin(w, .muted);
            try writePercent2(w, count, stats.success);
            try s.end(w, .muted);
        } else {
            try w.print(" {d: >8}  ", .{count});
            try s.begin(w, .info);
            try writePercent2(w, count, stats.success);
            try s.end(w, .info);
        }
        try w.writeByte('\n');
    }
    try w.writeByte('\n');
}

fn writePercent2(w: *std.Io.Writer, count: u64, total: u64) !void {
    const scaled = if (total == 0) 0 else (@as(u128, count) * 10000) / total;
    try w.print("{d}.{d:0>2}%", .{ scaled / 100, scaled % 100 });
}

fn writeHistogramLabel(w: *std.Io.Writer, s: Style, bounds_ms: []const u64, index: usize) !void {
    var buf: [32]u8 = undefined;
    const label = if (index == 0)
        try std.mem.print(&buf, "<{d}ms", .{bounds_ms[0]})
    else if (index == bounds_ms.len)
        try std.mem.print(&buf, ">={d}ms", .{bounds_ms[bounds_ms.len - 1]})
    else
        try std.mem.print(&buf, "{d}-{d}ms", .{ bounds_ms[index - 1], bounds_ms[index] });

    try w.writeAll("  ");
    try s.printPadded(w, .label, label, 10);
}

fn dohMethodName(method: DohMethod) []const u8 {
    return switch (method) {
        .post => "POST",
        .get => "GET",
    };
}

pub fn jsonHttpVersion(version: HttpVersion) []const u8 {
    return switch (version) {
        .http1 => "1.1",
        .http2 => "2",
        .http3 => "3",
    };
}

fn httpVersionName(version: HttpVersion) []const u8 {
    return switch (version) {
        .http1 => "HTTP/1.1",
        .http2 => "HTTP/2",
        .http3 => "HTTP/3",
    };
}

pub fn writeJsonDiagnostics(w: *std.Io.Writer, opts: *const Options, stats: *const Stats, active_server_count: usize) !void {
    const effective_connections = pool_policy.connectionCount(opts, active_server_count);
    try w.print(
        ",\"diagnostics\":{{\"concurrency\":{d},\"connections\":{d},\"timeout_ms\":{d},\"retries\":{d},\"execution\":\"{s}\",\"errors\":{{",
        .{ opts.bench_concurrency, effective_connections, opts.timeout_ms, opts.retries, @tagName(stats.execution) },
    );
    var first = true;
    for (stats.error_buckets[0..stats.error_buckets_len]) |bucket| {
        if (!first) try w.writeByte(',');
        first = false;
        try writeJsonString(w, bucket.name);
        try w.print(":{d}", .{bucket.count});
    }
    if (stats.error_other_count != 0) {
        if (!first) try w.writeByte(',');
        try w.print("\"other\":{d}", .{stats.error_other_count});
    }
    try w.writeAll("}}");
}

fn protocolSummary(opts: *const Options) []const u8 {
    return switch (opts.protocol) {
        .udp => "UDP",
        .tcp => "TCP",
        .dot => "DoT",
        .doh => switch (opts.http_version) {
            .http1 => "DoH/1.1",
            .http2 => "DoH/2",
            .http3 => "DoH/3",
        },
        .doq => "DoQ",
    };
}

fn writeServerString(w: *std.Io.Writer, opts: *const Options, server_index: usize) !void {
    const server = opts.servers.items[server_index];
    try w.writeByte('"');
    const is_ip6 = if (dns.ip_literal.parse(server.host)) |parsed| switch (parsed) {
        .ip4 => false,
        .ip6 => true,
    } else |_| false;
    if (is_ip6) try w.writeByte('[');
    try writeJsonStringContent(w, server.host);
    if (is_ip6) try w.writeByte(']');
    try w.print(":{d}\"", .{server.port});
}

pub fn writeJsonString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    try writeJsonStringContent(w, text);
    try w.writeByte('"');
}

fn writeJsonStringContent(w: *std.Io.Writer, text: []const u8) !void {
    var i: usize = 0;
    while (i < text.len) {
        const c = text[i];
        switch (c) {
            '"' => {
                try w.writeAll("\\\"");
                i += 1;
            },
            '\\' => {
                try w.writeAll("\\\\");
                i += 1;
            },
            '\n' => {
                try w.writeAll("\\n");
                i += 1;
            },
            '\r' => {
                try w.writeAll("\\r");
                i += 1;
            },
            '\t' => {
                try w.writeAll("\\t");
                i += 1;
            },
            0x08 => {
                try w.writeAll("\\b");
                i += 1;
            },
            0x0c => {
                try w.writeAll("\\f");
                i += 1;
            },
            else => {
                if (c < 0x20 or c == 0x7f) {
                    try w.print("\\u00{x:0>2}", .{c});
                    i += 1;
                } else if (c < 0x80) {
                    try w.writeByte(c);
                    i += 1;
                } else {
                    const seq_len = std.unicode.utf8ByteSequenceLength(c) catch {
                        try w.print("\\u00{x:0>2}", .{c});
                        i += 1;
                        continue;
                    };
                    if (i + seq_len <= text.len) {
                        if (std.unicode.utf8Decode(text[i .. i + seq_len])) |_| {
                            try w.writeAll(text[i .. i + seq_len]);
                            i += seq_len;
                            continue;
                        } else |_| {}
                    }
                    try w.print("\\u00{x:0>2}", .{c});
                    i += 1;
                }
            },
        }
    }
}

fn benchErrorKind(err: anyerror) []const u8 {
    if (err == error.Timeout) return "timeout";
    if (err == error.TransactionIdMismatch) return "id_mismatch";
    if (isValidationError(err)) return "validation";
    return "network";
}

fn statsMinMs(stats: *const Stats) f64 {
    return nsToMs(if (stats.success == 0) 0 else stats.min_ns);
}

fn statsAvgMs(stats: *const Stats) f64 {
    return if (stats.success == 0) 0 else nsToMs(stats.total_ns / stats.success);
}

fn nsToMs(ns: u128) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
}

fn writeSeconds2(w: *std.Io.Writer, ns: u128) !void {
    const hundredths = (ns * 100) / std.time.ns_per_s;
    try w.print("{d}.{d:0>2}s", .{ hundredths / 100, hundredths % 100 });
}

fn writeMillis2(w: *std.Io.Writer, ns: u128) !void {
    const hundredths = (ns * 100) / std.time.ns_per_ms;
    try w.print("{d}.{d:0>2} ms", .{ hundredths / 100, hundredths % 100 });
}

fn otherRcodes(stats: *const Stats) u64 {
    var total = stats.extended_rcode_other;
    for (stats.rcode_counts[6..]) |count| total += count;
    return total;
}

fn typeName(t: u16, buf: *[16]u8) []const u8 {
    const qt = dns.rr_types.QueryType.fromU16(t);
    const s = qt.toString();
    return if (std.mem.eql(u8, s, "UNKNOWN")) std.mem.print(buf, "TYPE{d}", .{t}) catch "TYPE" else s;
}

fn rcodeName(rcode: u16, buf: *[16]u8) []const u8 {
    return switch (rcode) {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        16 => "BADVERS",
        23 => "BADCOOKIE",
        else => std.mem.print(buf, "RCODE{d}", .{rcode}) catch "RCODE",
    };
}
