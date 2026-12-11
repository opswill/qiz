// Benchmark response validation and statistics recording.
const std = @import("std");
const execute = @import("../query/execute.zig");
const dns = @import("../dns/wire.zig");
const bench_job = @import("job.zig");
const bench_stats = @import("stats.zig");
const bench_progress = @import("progress.zig");

pub fn validateResponseMatchesJob(job: *const bench_job.Job, response: []const u8) !dns.response_validation.ValidatedResponse {
    const validated = try execute.validateAndParseSkippingCookies(job.packet, response);
    if (job.local.cookie != null) try execute.validateCookieWithOptRdata(job.packet, validated.opt_rdata);
    return validated;
}

/// Validates and records a benchmark result. Returns true iff the response passed validation.
pub fn recordQueryResult(
    io: std.Io,
    job: *const bench_job.Job,
    result: *const bench_job.Result,
    stats: ?*bench_stats.Stats,
    server_stats: ?*bench_stats.Stats,
    jsonl: ?*std.Io.Writer,
    jsonl_mutex: ?*std.Io.Mutex,
    progress: ?*bench_progress.Progress,
) !bool {
    if (result.err) |err| {
        try recordFailure(io, job, result, stats, server_stats, jsonl, jsonl_mutex, progress, err);
        return false;
    }
    const response = result.response.?;
    const bytes = response.len;

    const validated = validateResponseMatchesJob(job, response) catch |err| {
        try recordFailure(io, job, result, stats, server_stats, jsonl, jsonl_mutex, progress, err);
        return false;
    };

    const rcode = validated.fullRcode();
    if (stats) |s| {
        bench_stats.recordSuccess(s, rcode, validated.header.ancount, result.ns, bytes, result.retries);
        if (server_stats) |ss| bench_stats.recordSuccess(ss, rcode, validated.header.ancount, result.ns, bytes, result.retries);
        if (progress) |p| p.recordSuccess();
        if (jsonl) |w| {
            if (jsonl_mutex) |mutex| {
                try mutex.lock(io);
                defer mutex.unlock(io);
                try bench_stats.writeJsonlSuccess(w, &job.local, result.server_index, result.protocol, job.token, rcode, result.ns, bytes, result.retries);
            } else {
                try bench_stats.writeJsonlSuccess(w, &job.local, result.server_index, result.protocol, job.token, rcode, result.ns, bytes, result.retries);
            }
        }
    }
    return true;
}

fn recordFailure(
    io: std.Io,
    job: *const bench_job.Job,
    result: *const bench_job.Result,
    stats: ?*bench_stats.Stats,
    server_stats: ?*bench_stats.Stats,
    jsonl: ?*std.Io.Writer,
    jsonl_mutex: ?*std.Io.Mutex,
    progress: ?*bench_progress.Progress,
    err: anyerror,
) !void {
    // Warmup runs pass `stats == null`; transient warmup failures must not abort the benchmark.
    const s = stats orelse return;
    bench_stats.recordFailure(s, err);
    if (server_stats) |ss| bench_stats.recordFailure(ss, err);
    if (progress) |p| p.recordFailure();
    if (jsonl) |w| {
        if (jsonl_mutex) |mutex| {
            try mutex.lock(io);
            defer mutex.unlock(io);
            try bench_stats.writeJsonlFailure(w, &job.local, job.server_index, job.token, result.ns, err);
        } else {
            try bench_stats.writeJsonlFailure(w, &job.local, job.server_index, job.token, result.ns, err);
        }
    }
}
