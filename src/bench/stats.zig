// Benchmark statistics aggregation and output formatting.
const std = @import("std");
const Options = @import("../options.zig").Options;
const DohMethod = @import("../options.zig").DohMethod;
const HttpVersion = @import("../options.zig").HttpVersion;
const Protocol = @import("../options.zig").Protocol;
const dns = @import("../dns/wire.zig");
const LatencyDistribution = @import("latency_distribution.zig").LatencyDistribution;

const latency_bounds_ms = [_]u64{ 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000 };

pub const Stats = struct {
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

pub fn recordSuccess(stats: *Stats, rcode: u16, answer_count: u16, ns: u128, bytes: usize, retries: u16) void {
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
    if (rcode == 3 or (rcode == 0 and answer_count == 0)) stats.negative_failed += 1;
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

pub fn responseRcode(response: []const u8, header_rcode: u4, arcount: u16) !u16 {
    // Most responses have no EDNS OPT record; skip the full parse.
    if (arcount == 0) return header_rcode;
    const extended_rcode = (try dns.edns.extendedRcodeFromPacket(response)) orelse return header_rcode;
    return (@as(u16, extended_rcode) << 4) | header_rcode;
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
        "\"total\":{d},\"success\":{d},\"failed\":{d},\"timeout\":{d},\"network\":{d},\"id_mismatch\":{d},\"rcode_error\":{d},\"badvers\":{d},\"badcookie\":{d},\"negative\":{d},\"validation\":{d},\"retry_count\":{d},\"retry_success\":{d},\"min_ms\":{d:.3},\"avg_ms\":{d:.3},\"percentiles_approximate\":true,\"p50_ms\":{d:.3},\"p90_ms\":{d:.3},\"p95_ms\":{d:.3},\"p99_ms\":{d:.3},\"max_ms\":{d:.3},\"qps\":{d},\"attempt_qps\":{d},\"response_min_bytes\":{d},\"response_avg_bytes\":{d},\"response_max_bytes\":{d},",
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

pub fn writeHuman(w: *std.Io.Writer, opts: *const Options, server_index: ?usize, stats: *const Stats, elapsed_ns: u128) !void {
    return writeHumanWithStatus(w, opts, server_index, stats, elapsed_ns, false);
}

pub fn writeHumanWithStatus(w: *std.Io.Writer, opts: *const Options, server_index: ?usize, stats: *const Stats, elapsed_ns: u128, interrupted: bool) !void {
    var type_buf: [16]u8 = undefined;
    const total = stats.success + stats.failed;
    const server = if (opts.servers.items.len == 0) null else if (server_index) |i| opts.servers.items[i] else opts.servers.items[0];
    try w.writeAll("DNS Benchmark\n");
    if (interrupted and server_index == null) try w.writeAll("Status:      interrupted (partial results)\n");
    if (server) |s| {
        try w.writeAll("Target:      ");
        try writeHostPort(w, s.host, s.port);
        try w.print(" {s}\n", .{protocolName(opts.protocol)});
    } else {
        try w.print("Target:      system resolver {s}\n", .{protocolName(opts.protocol)});
    }
    if (server_index == null and opts.servers.items.len > 1) try w.print("Servers:     {d}\n", .{opts.servers.items.len});
    try w.print("Query:       {s} ", .{opts.name orelse "(file)"});
    if (opts.bench_types.items.len > 1) {
        for (opts.bench_types.items, 0..) |qtype, idx| {
            if (idx != 0) try w.writeByte(',');
            try w.writeAll(typeName(qtype, &type_buf));
        }
        try w.writeByte('\n');
    } else {
        const display_type = if (opts.bench_types.items.len == 1) opts.bench_types.items[0] else opts.qtype;
        try w.print("{s}\n", .{typeName(display_type, &type_buf)});
    }
    try w.print("Concurrency: {d}\n", .{opts.bench_concurrency});
    if (server_index == null) try writeBenchConfig(w, opts);
    if (opts.bench_warmup_count != 0) {
        try w.print("Warmup:      {d} requests\n", .{opts.bench_warmup_count});
    } else if (opts.bench_warmup_duration_ms) |ms| {
        try w.print("Warmup:      {d} ms\n", .{ms});
    }
    try w.print("Requests:    {d}\nDuration:    ", .{total});
    try writeSeconds2(w, elapsed_ns);
    try w.writeAll("\n\n");
    try w.print("Throughput:  {d} successful qps\n", .{(@as(u128, stats.success) * std.time.ns_per_s) / elapsed_ns});
    if (stats.failed != 0) try w.print("Attempt rate: {d} qps\n", .{(@as(u128, total) * std.time.ns_per_s) / elapsed_ns});
    try w.writeByte('\n');
    try w.writeAll("Latency (percentiles approximate)\n  min        ");
    try writeMillis2(w, if (stats.success == 0) 0 else stats.min_ns);
    try w.writeAll("\n  avg        ");
    try writeMillis2(w, if (stats.success == 0) 0 else stats.total_ns / stats.success);
    try w.writeAll("\n  p50        ");
    try writeMillis2(w, stats.percentileNs(50));
    try w.writeAll("\n  p90        ");
    try writeMillis2(w, stats.percentileNs(90));
    try w.writeAll("\n  p95        ");
    try writeMillis2(w, stats.percentileNs(95));
    try w.writeAll("\n  p99        ");
    try writeMillis2(w, stats.percentileNs(99));
    try w.writeAll("\n  max        ");
    try writeMillis2(w, stats.max_ns);
    try w.writeAll("\n\n");
    try writeLatencyHistogram(w, stats);
    try w.print(
        "Results\n  success       {d}\n  failed        {d}\n  timeout       {d}\n  network       {d}\n  id_mismatch   {d}\n  rcode_error   {d}\n  negative      {d}\n  validation    {d}\n  retry_count   {d}\n  retry_success {d}\n\nResponses\n  NOERROR       {d}\n  FORMERR       {d}\n  SERVFAIL      {d}\n  NXDOMAIN      {d}\n  NOTIMP        {d}\n  REFUSED       {d}\n  BADVERS       {d}\n  BADCOOKIE     {d}\n  other         {d}\n\nResponse Size\n  min           {d} B\n  avg           {d} B\n  max           {d} B\n",
        .{
            stats.success,
            stats.failed,
            stats.timeout_failed,
            stats.network_failed,
            stats.id_mismatch_failed,
            stats.rcode_failed,
            stats.negative_failed,
            stats.validation_failed,
            stats.retry_count,
            stats.retry_success,
            stats.rcode_counts[0],
            stats.rcode_counts[1],
            stats.rcode_counts[2],
            stats.rcode_counts[3],
            stats.rcode_counts[4],
            stats.rcode_counts[5],
            stats.badvers_failed,
            stats.badcookie_failed,
            otherRcodes(stats),
            if (stats.success == 0) 0 else stats.response_min_bytes,
            if (stats.success == 0) 0 else stats.response_bytes_total / stats.success,
            stats.response_max_bytes,
        },
    );
}

fn writeBenchConfig(w: *std.Io.Writer, opts: *const Options) !void {
    if (opts.bench_duration_ms) |ms| {
        try w.writeAll("Schedule:    duration ");
        try writeDurationMs(w, ms);
        try w.writeByte('\n');
    }
    if (opts.bench_connections) |connections| try w.print("Connections: {d}\n", .{connections});
    if (opts.bench_rate) |rate| try w.print("Rate:        {d} qps\n", .{rate});
    if (opts.query_file) |path| {
        try w.print("Workload:    file {s}, mode {s}", .{ path, @tagName(opts.bench_file_mode) });
        if (opts.bench_shuffle) try w.writeAll(", shuffle");
        if (opts.bench_seed) |seed| try w.print(", seed {d}", .{seed});
        try w.writeByte('\n');
    }
    if (opts.bench_random_label_len != 0) try w.print("Random:      left-label {d}\n", .{opts.bench_random_label_len});
    if (hasFailCondition(opts)) {
        try w.writeAll("Fail on:     ");
        try writeFailConditions(w, opts);
        try w.writeByte('\n');
    }
    if (opts.protocol == .doh) {
        const doh_path = if (opts.servers.items.len != 0) opts.servers.items[0].doh_path else opts.doh_path;
        try w.print("HTTP:        {s} {s} ({s})", .{ dohMethodName(opts.doh_method), doh_path, httpVersionName(opts.http_version) });
        if (opts.doh_headers.items.len != 0) {
            try w.print(", {d} custom {s}", .{
                opts.doh_headers.items.len,
                if (opts.doh_headers.items.len == 1) "header" else "headers",
            });
        }
        try w.writeByte('\n');
    }
    if ((opts.protocol == .dot or opts.protocol == .doh or opts.protocol == .doq) and (opts.tls_server_name != null or opts.insecure or opts.tls_ca_file != null)) {
        try w.print("TLS:         sni={s}, insecure={}, custom_ca={}\n", .{ opts.tls_server_name orelse "default", opts.insecure, opts.tls_ca_file != null });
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

fn writeLatencyHistogram(w: *std.Io.Writer, stats: *const Stats) !void {
    if (stats.success == 0) return;
    try w.writeAll("Latency Histogram\n");
    for (stats.latency_buckets, 0..) |count, i| {
        try writeHistogramLabel(w, &latency_bounds_ms, i);
        try w.print(" {d: >8}  ", .{count});
        try writePercent2(w, count, stats.success);
        try w.writeByte('\n');
    }
    try w.writeByte('\n');
}

fn writePercent2(w: *std.Io.Writer, count: u64, total: u64) !void {
    const scaled = if (total == 0) 0 else (@as(u128, count) * 10000) / total;
    try w.print("{d}.{d:0>2}%", .{ scaled / 100, scaled % 100 });
}

fn writeHistogramLabel(w: *std.Io.Writer, bounds_ms: []const u64, index: usize) !void {
    var buf: [32]u8 = undefined;
    const label = if (index == 0)
        try std.mem.print(&buf, "<{d}ms", .{bounds_ms[0]})
    else if (index == bounds_ms.len)
        try std.mem.print(&buf, ">={d}ms", .{bounds_ms[bounds_ms.len - 1]})
    else
        try std.mem.print(&buf, "{d}-{d}ms", .{ bounds_ms[index - 1], bounds_ms[index] });

    try w.writeAll("  ");
    try w.writeAll(label);
    for (label.len..10) |_| try w.writeByte(' ');
}

fn dohMethodName(method: DohMethod) []const u8 {
    return switch (method) {
        .post => "POST",
        .get => "GET",
    };
}

fn httpVersionName(version: HttpVersion) []const u8 {
    return switch (version) {
        .http1 => "HTTP/1.1",
        .http2 => "HTTP/2",
        .http3 => "HTTP/3",
    };
}

fn protocolName(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .udp => "UDP",
        .tcp => "TCP",
        .dot => "DoT",
        .doh => "DoH",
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
