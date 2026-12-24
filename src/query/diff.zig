// Concurrent multi-server DNS query and response comparison engine for qiz diff.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const options_mod = @import("../options.zig");
const request = @import("request.zig");
const execute = @import("execute.zig");
const diff_types = @import("../diff_types.zig");

const Options = options_mod.Options;
const Server = options_mod.Server;
const Record = diff_types.Record;
const ServerResult = diff_types.ServerResult;
const DiffResult = diff_types.DiffResult;

const WorkerContext = struct {
    io: std.Io,
    opts: *const Options,
    server_index: usize,
    result: ?ServerResult = null,
    fatal: ?anyerror = null,
};

pub fn run(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !DiffResult {
    const server_count = opts.servers.items.len;
    if (server_count < 2) return error.MissingServer;

    const query_name = try allocator.dupe(u8, opts.name orelse return error.MissingName);
    errdefer allocator.free(query_name);

    const contexts = try allocator.alloc(WorkerContext, server_count);
    defer allocator.free(contexts);
    const threads = try allocator.alloc(std.Thread, server_count);
    defer allocator.free(threads);

    const worker_allocator = std.heap.smp_allocator;
    for (contexts, 0..) |*ctx, i| {
        ctx.* = .{
            .io = io,
            .opts = opts,
            .server_index = i,
        };
    }

    var spawned: usize = 0;
    errdefer {
        for (threads[0..spawned]) |thread| thread.join();
        for (contexts[0..spawned]) |*ctx| {
            if (ctx.result) |*res| res.deinit(worker_allocator);
        }
    }

    for (contexts, 0..) |*ctx, i| {
        threads[i] = try std.Thread.spawn(.{}, runWorker, .{ctx});
        spawned += 1;
    }
    for (threads) |thread| thread.join();
    spawned = 0;

    defer {
        for (contexts) |*ctx| {
            if (ctx.result) |*res| res.deinit(worker_allocator);
        }
    }

    for (contexts) |ctx| {
        if (ctx.fatal) |err| return err;
    }

    const servers = try allocator.alloc(ServerResult, server_count);
    var cloned: usize = 0;
    errdefer {
        for (servers[0..cloned]) |*srv| srv.deinit(allocator);
        allocator.free(servers);
    }

    for (contexts, 0..) |*ctx, i| {
        servers[i] = try cloneServerResult(allocator, &ctx.result.?);
        cloned += 1;
    }

    var diff: DiffResult = .{
        .query_name = query_name,
        .qtype = opts.qtype,
        .qclass = opts.qclass,
        .compare = opts.diff_compare,
        .ttl_tolerance = opts.diff_ttl_tolerance,
        .servers = servers,
    };
    evaluate(&diff);
    return diff;
}

fn runWorker(ctx: *WorkerContext) void {
    const allocator = std.heap.smp_allocator;
    ctx.result = executeSingleServer(ctx.io, allocator, ctx.opts, ctx.server_index) catch |err| {
        ctx.fatal = err;
        return;
    };
}

fn executeSingleServer(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, server_index: usize) !ServerResult {
    const server = opts.servers.items[server_index];
    const effective_proto = server.effectiveProtocol(opts.protocol);

    var eff = try options_mod.EffectiveServerOptions.init(allocator, opts, server);
    defer eff.deinit(allocator);
    eff.opts.servers = .empty;
    defer eff.opts.servers.deinit(allocator);
    try eff.opts.servers.append(allocator, server);

    var entry: ServerResult = .{
        .server_index = server_index,
        .host = try allocator.dupe(u8, server.host),
        .port = server.port,
        .protocol = effective_proto,
        .http_version = eff.opts.http_version,
    };
    errdefer entry.deinit(allocator);

    const packet = request.build(allocator, &eff.opts) catch |err| {
        if (err == error.OutOfMemory) return err;
        entry.err_name = @errorName(err);
        return entry;
    };
    defer allocator.free(packet);

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var failure: execute.FailureInfo = .{};
    var exec_res = execute.queryServerWithFailure(io, allocator, &eff.opts, packet, 0, &failure) catch |err| {
        if (err == error.OutOfMemory or err == error.Canceled) return err;
        entry.elapsed_ms = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
        entry.retries = failure.retries;
        entry.err_name = @errorName(err);
        return entry;
    };
    errdefer exec_res.deinit(allocator);

    entry.elapsed_ms = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
    entry.protocol = exec_res.protocol;
    entry.http_version = exec_res.http_version;
    entry.retries = exec_res.retries;
    entry.resolved_ip = exec_res.resolved_ip;
    exec_res.resolved_ip = null;
    entry.diagnostics = exec_res.diagnostics;
    exec_res.diagnostics = .{};
    entry.response = exec_res.response;
    exec_res.response = &.{};

    parseResponseIntoEntry(allocator, &entry, entry.response.?) catch |err| {
        if (err == error.OutOfMemory) return err;
        entry.err_name = @errorName(err);
        return entry;
    };
    return entry;
}

pub fn parseResponseIntoEntry(allocator: std.mem.Allocator, entry: *ServerResult, packet: []const u8) !void {
    const header = try dns.parseHeader(packet);
    const ext_rcode = (try dns.edns.extendedRcodeFromPacket(packet)) orelse 0;
    entry.rcode = (@as(u16, ext_rcode) << 4) | header.rcode;
    entry.flags = .{
        .aa = header.aa != 0,
        .tc = header.tc != 0,
        .rd = header.rd != 0,
        .ra = header.ra != 0,
        .ad = header.ad != 0,
        .cd = header.cd != 0,
    };

    var pos: usize = 12;
    try dns.skipQuestions(packet, &pos, header.qdcount);
    try parseSectionRecords(allocator, packet, &pos, header.ancount, &entry.answers, false);
    try parseSectionRecords(allocator, packet, &pos, header.nscount, &entry.authority, false);
    try parseSectionRecords(allocator, packet, &pos, header.arcount, &entry.additional, true);

    sortRecords(entry.answers.items);
    sortRecords(entry.authority.items);
    sortRecords(entry.additional.items);
}

fn parseSectionRecords(
    allocator: std.mem.Allocator,
    packet: []const u8,
    pos: *usize,
    count: u16,
    out: *std.ArrayList(Record),
    skip_opt: bool,
) !void {
    var i: u16 = 0;
    while (i < count) : (i += 1) {
        const raw = try dns.parseRawResourceRecord(packet, pos);
        if (skip_opt and raw.rtype == 41) continue;

        const owner = try formatLowerWireName(allocator, raw.owner.slice());
        errdefer allocator.free(owner);

        const canonical = try canonicalizeRdata(allocator, packet, raw.rtype, raw.rdata_offset, raw.rdata);
        errdefer allocator.free(canonical);

        try out.append(allocator, .{
            .owner = owner,
            .rtype = raw.rtype,
            .class = raw.class,
            .ttl = raw.ttl,
            .rdata_offset = raw.rdata_offset,
            .rdata_len = raw.rdata.len,
            .canonical_rdata = canonical,
        });
    }
}

fn formatLowerWireName(allocator: std.mem.Allocator, wire: []const u8) ![]u8 {
    if (wire.len == 0 or (wire.len == 1 and wire[0] == 0)) {
        return try allocator.dupe(u8, ".");
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var pos: usize = 0;
    while (pos < wire.len) {
        const label_len = wire[pos];
        pos += 1;
        if (label_len == 0) break;
        if (pos + label_len > wire.len) return error.InvalidDnsName;
        if (out.items.len != 0) try out.append(allocator, '.');
        for (wire[pos .. pos + label_len]) |ch| {
            try out.append(allocator, std.ascii.toLower(ch));
        }
        pos += label_len;
    }
    if (out.items.len == 0) try out.append(allocator, '.');
    return out.toOwnedSlice(allocator);
}

/// Expands DNS name compression pointers and lowercases domain names inside common RR types
/// so responses with different wire compression offsets compare equal.
/// Malformed rdata falls back to raw wire bytes so diff still reports the mismatch.
fn canonicalizeRdata(allocator: std.mem.Allocator, packet: []const u8, rtype: u16, rdata_offset: usize, rdata: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    const end = rdata_offset + rdata.len;
    const canonicalized = switch (rtype) {
        // Single domain name: NS(2), CNAME(5), PTR(12), DNAME(39)
        2, 5, 12, 39 => blk: {
            var pos = rdata_offset;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            break :blk pos == end;
        },
        // u16 + domain: MX(15), AFSDB(18), RT(21), KX(36)
        15, 18, 21, 36 => blk: {
            if (rdata.len < 3) break :blk false;
            try out.appendSlice(allocator, rdata[0..2]);
            var pos = rdata_offset + 2;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            break :blk pos == end;
        },
        // RP(17): mbox-dname + txt-dname
        17 => blk: {
            var pos = rdata_offset;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            break :blk pos == end;
        },
        // SOA(6): mname + rname + 20 bytes timers
        6 => blk: {
            var pos = rdata_offset;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            if (end - pos != 20) break :blk false;
            try out.appendSlice(allocator, packet[pos..end]);
            break :blk true;
        },
        // SRV(33): 6 bytes (priority, weight, port) + target domain
        33 => blk: {
            if (rdata.len < 7) break :blk false;
            try out.appendSlice(allocator, rdata[0..6]);
            var pos = rdata_offset + 6;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            break :blk pos == end;
        },
        // NAPTR(35): 4 bytes (order, preference) + 3 character-strings + replacement domain
        35 => blk: {
            if (rdata.len < 8) break :blk false;
            var pos = rdata_offset + 4;
            for (0..3) |_| {
                if (pos >= end) break :blk false;
                const slen = packet[pos];
                pos += 1;
                if (pos + slen > end) break :blk false;
                pos += slen;
            }
            try out.appendSlice(allocator, packet[rdata_offset..pos]);
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            break :blk pos == end;
        },
        // RRSIG(46): 18-byte fixed header + signer's name + signature
        46 => blk: {
            if (rdata.len < 19) break :blk false;
            try out.appendSlice(allocator, rdata[0..18]);
            var pos = rdata_offset + 18;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            try out.appendSlice(allocator, packet[pos..end]);
            break :blk true;
        },
        // NSEC(47): next domain name + type bit maps
        47 => blk: {
            var pos = rdata_offset;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            try out.appendSlice(allocator, packet[pos..end]);
            break :blk true;
        },
        // SVCB(64), HTTPS(65): 2-byte SvcPriority + TargetName + SvcParams
        64, 65 => blk: {
            if (rdata.len < 3) break :blk false;
            try out.appendSlice(allocator, rdata[0..2]);
            var pos = rdata_offset + 2;
            appendCanonicalDomain(allocator, &out, packet, &pos, end) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                break :blk false;
            };
            try out.appendSlice(allocator, packet[pos..end]);
            break :blk true;
        },
        else => false,
    };
    if (canonicalized) return out.toOwnedSlice(allocator);
    return allocator.dupe(u8, rdata);
}

fn appendCanonicalDomain(allocator: std.mem.Allocator, out: *std.ArrayList(u8), packet: []const u8, pos: *usize, end: usize) !void {
    if (pos.* >= end) return error.TruncatedPacket;
    const raw_name = try dns.decodeRawName(packet, pos, 0);
    if (pos.* > end) return error.TruncatedPacket;
    // Lowercasing all wire bytes is safe because valid DNS label lengths are 0..63 (< 'A' = 65).
    for (raw_name.slice()) |ch| {
        try out.append(allocator, std.ascii.toLower(ch));
    }
}

fn sortRecords(records: []Record) void {
    std.mem.sort(Record, records, {}, struct {
        fn lessThan(_: void, a: Record, b: Record) bool {
            const ord = a.keyOrder(&b);
            if (ord != .eq) return ord == .lt;
            return a.ttl < b.ttl;
        }
    }.lessThan);
}

pub fn evaluate(diff: *DiffResult) void {
    diff.all_succeeded = true;
    diff.rcode_equal = true;
    diff.flags_equal = true;
    diff.answer_equal = true;
    diff.authority_equal = true;
    diff.additional_equal = true;
    diff.ttl_equal = true;

    for (diff.servers) |srv| {
        if (srv.err_name != null) {
            diff.all_succeeded = false;
        }
    }
    if (!diff.all_succeeded or diff.servers.len < 2) {
        diff.equal = false;
        diff.rcode_equal = false;
        diff.flags_equal = false;
        diff.answer_equal = false;
        diff.authority_equal = false;
        diff.additional_equal = false;
        diff.ttl_equal = false;
        return;
    }

    const base = &diff.servers[0];
    const tol = diff.ttl_tolerance orelse 0;

    for (diff.servers[1..]) |*other| {
        if (other.rcode != base.rcode) diff.rcode_equal = false;
        if (diff.compare.flags and !other.flags.eql(base.flags)) diff.flags_equal = false;
        if (diff.compare.answer) {
            if (!sectionRecordsEqual(base.answers.items, other.answers.items)) {
                diff.answer_equal = false;
            } else if (diff.compare.ttl and !sectionTtlWithinTolerance(base.answers.items, other.answers.items, tol)) {
                diff.ttl_equal = false;
            }
        }
        if (diff.compare.authority) {
            if (!sectionRecordsEqual(base.authority.items, other.authority.items)) {
                diff.authority_equal = false;
            } else if (diff.compare.ttl and !sectionTtlWithinTolerance(base.authority.items, other.authority.items, tol)) {
                diff.ttl_equal = false;
            }
        }
        if (diff.compare.additional) {
            if (!sectionRecordsEqual(base.additional.items, other.additional.items)) {
                diff.additional_equal = false;
            } else if (diff.compare.ttl and !sectionTtlWithinTolerance(base.additional.items, other.additional.items, tol)) {
                diff.ttl_equal = false;
            }
        }
    }

    // For multi-server TTL tolerance (>2 servers), also verify pairwise max-min spread across all servers.
    if (diff.compare.ttl and diff.ttl_equal and diff.servers.len > 2) {
        if (diff.compare.answer and diff.answer_equal) {
            if (!allServersTtlWithinTolerance(diff.servers, .answer, tol)) diff.ttl_equal = false;
        }
        if (diff.compare.authority and diff.authority_equal) {
            if (!allServersTtlWithinTolerance(diff.servers, .authority, tol)) diff.ttl_equal = false;
        }
        if (diff.compare.additional and diff.additional_equal) {
            if (!allServersTtlWithinTolerance(diff.servers, .additional, tol)) diff.ttl_equal = false;
        }
    }

    diff.equal = diff.all_succeeded and
        diff.rcode_equal and
        (!diff.compare.flags or diff.flags_equal) and
        (!diff.compare.answer or diff.answer_equal) and
        (!diff.compare.authority or diff.authority_equal) and
        (!diff.compare.additional or diff.additional_equal) and
        (!diff.compare.ttl or diff.ttl_equal);
}

const SectionKind = enum { answer, authority, additional };

fn sectionSlice(srv: *const ServerResult, kind: SectionKind) []const Record {
    return switch (kind) {
        .answer => srv.answers.items,
        .authority => srv.authority.items,
        .additional => srv.additional.items,
    };
}

fn sectionRecordsEqual(a: []const Record, b: []const Record) bool {
    if (a.len != b.len) return false;
    for (a, b) |*ra, *rb| {
        if (!ra.keyEql(rb)) return false;
    }
    return true;
}

fn sectionTtlWithinTolerance(a: []const Record, b: []const Record, tolerance: u32) bool {
    if (a.len != b.len) return false;
    for (a, b) |ra, rb| {
        const delta = if (ra.ttl >= rb.ttl) ra.ttl - rb.ttl else rb.ttl - ra.ttl;
        if (delta > tolerance) return false;
    }
    return true;
}

fn allServersTtlWithinTolerance(servers: []const ServerResult, kind: SectionKind, tolerance: u32) bool {
    const count = sectionSlice(&servers[0], kind).len;
    for (0..count) |idx| {
        var min_ttl = sectionSlice(&servers[0], kind)[idx].ttl;
        var max_ttl = min_ttl;
        for (servers[1..]) |*srv| {
            const ttl = sectionSlice(srv, kind)[idx].ttl;
            if (ttl < min_ttl) min_ttl = ttl;
            if (ttl > max_ttl) max_ttl = ttl;
        }
        if (max_ttl - min_ttl > tolerance) return false;
    }
    return true;
}

fn cloneServerResult(allocator: std.mem.Allocator, src: *const ServerResult) !ServerResult {
    var dst: ServerResult = .{
        .server_index = src.server_index,
        .host = try allocator.dupe(u8, src.host),
        .port = src.port,
        .protocol = src.protocol,
        .http_version = src.http_version,
        .elapsed_ms = src.elapsed_ms,
        .retries = src.retries,
        .err_name = src.err_name,
        .rcode = src.rcode,
        .flags = src.flags,
    };
    errdefer dst.deinit(allocator);
    if (src.resolved_ip) |ip| dst.resolved_ip = try allocator.dupe(u8, ip);
    if (src.response) |resp| dst.response = try allocator.dupe(u8, resp);
    dst.diagnostics = try src.diagnostics.clone(allocator);
    try cloneRecords(allocator, src.answers.items, &dst.answers);
    try cloneRecords(allocator, src.authority.items, &dst.authority);
    try cloneRecords(allocator, src.additional.items, &dst.additional);
    return dst;
}

fn cloneRecords(allocator: std.mem.Allocator, src: []const Record, dst: *std.ArrayList(Record)) !void {
    try dst.ensureTotalCapacity(allocator, src.len);
    for (src) |rec| {
        const owner = try allocator.dupe(u8, rec.owner);
        errdefer allocator.free(owner);
        const canonical = try allocator.dupe(u8, rec.canonical_rdata);
        errdefer allocator.free(canonical);
        dst.appendAssumeCapacity(.{
            .owner = owner,
            .rtype = rec.rtype,
            .class = rec.class,
            .ttl = rec.ttl,
            .rdata_offset = rec.rdata_offset,
            .rdata_len = rec.rdata_len,
            .canonical_rdata = canonical,
        });
    }
}
