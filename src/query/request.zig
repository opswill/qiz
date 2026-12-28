// DNS query packet construction and query-file parsing from normalized options.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const Options = @import("../options.zig").Options;
const idn = @import("../dns/idn.zig");
const random = @import("../platform/compat/random.zig");

pub const QueryLine = struct {
    name: []const u8,
    qtype: u16,
    qclass: u16,
    has_type: bool,
};

pub const QueryFile = struct {
    input: ?std.Io.File = null,
    owns_input: bool = false,
    content: []u8 = &.{},
    queries: std.ArrayList(QueryLine) = .empty,
    line: usize = 0,

    pub fn deinit(self: *QueryFile, io: std.Io, allocator: std.mem.Allocator) void {
        if (self.owns_input) self.input.?.close(io);
        self.queries.deinit(allocator);
        allocator.free(self.content);
    }

    pub fn load(self: *QueryFile, io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !void {
        const path = opts.query_file orelse return;
        const stdin = std.mem.eql(u8, path, "-");
        self.input = if (stdin) std.Io.File.stdin() else try std.Io.Dir.cwd().openFile(io, path, .{});
        self.owns_input = !stdin;
        var buf: [4096]u8 = undefined;
        var reader = self.input.?.readerStreaming(io, &buf);
        self.content = reader.interface.allocRemaining(allocator, .limited(1024 * 1024)) catch |err| switch (err) {
            error.StreamTooLong => return error.FileTooBig,
            error.ReadFailed => return reader.err orelse error.ReadFailed,
            else => return err,
        };
        try parseLines(allocator, self.content, &self.queries, opts, &self.line);
        if (self.queries.items.len == 0) return error.EmptyQueryFile;
    }
};

pub fn parseQueryFile(allocator: std.mem.Allocator, content: []const u8, out: *std.ArrayList(QueryLine)) !void {
    var line: usize = 0;
    try parseLines(allocator, content, out, null, &line);
}

fn parseLines(allocator: std.mem.Allocator, content: []const u8, out: *std.ArrayList(QueryLine), options: ?*const Options, number: *usize) !void {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        number.* += 1;
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const name = fields.next() orelse continue;
        const qtype_text = fields.next();
        const qtype = if (qtype_text) |s| try dns.rr_types.parseType(s) else 1;
        const qclass = if (fields.next()) |s| try dns.rr_types.parseClass(s) else 1;
        if (fields.next() != null) return error.InvalidQueryFileLine;
        if (options) |opts| {
            if (qtype_text != null) {
                if (opts.bench_types.items.len != 0) return error.BenchFileTypeConflict;
                if (opts.query_types.items.len != 0) return error.QueryFileTypeConflict;
            }
            if (opts.ecs != null and qclass != 1) return error.EcsClassConflict;
            if (idn.hasNonAscii(name)) {
                if (!opts.idn_enabled) return error.UnsupportedFeature;
                if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidIdnName;
            }
        }
        try out.append(allocator, .{ .name = name, .qtype = qtype, .qclass = qclass, .has_type = qtype_text != null });
    }
}

pub fn build(allocator: std.mem.Allocator, opts: *const Options) ![]u8 {
    return buildWithEcs(allocator, opts, true);
}

pub fn buildWithEcs(allocator: std.mem.Allocator, opts: *const Options, send_ecs: bool) ![]u8 {
    const raw_name = opts.name orelse return error.MissingName;
    var builder = dns.DnsPacketBuilder.init(allocator);
    defer builder.deinit();

    builder.id = switch (opts.protocol) {
        .doh, .doq => 0,
        else => random.u16Value(),
    };
    builder.rd = @intFromBool(opts.rd);
    builder.cd = @intFromBool(opts.cd);
    builder.ad = @intFromBool(opts.ad);

    if (!opts.idn_enabled and idn.hasNonAscii(raw_name)) return error.UnsupportedFeature;
    const query_name = try idn.toAscii(allocator, raw_name);
    defer query_name.deinit(allocator);
    try builder.addQuestion(query_name.text, opts.qtype, opts.qclass);

    if (opts.edns) {
        const option_count = opts.raw_edns_options.items.len +
            @intFromBool(opts.ecs != null) + @intFromBool(opts.cookie != null) +
            @intFromBool(opts.nsid) + @intFromBool(opts.padding != null);
        var edns_options = try std.ArrayList(dns.edns.EdnsOption).initCapacity(allocator, option_count);
        defer {
            for (edns_options.items) |opt| allocator.free(opt.data);
            edns_options.deinit(allocator);
        }

        const ecs_input = if (send_ecs) opts.ecs else null;
        if (ecs_input) |ecs_text| {
            const cidr = try normalizeEcsCidr(allocator, ecs_text);
            defer if (cidr.owned) allocator.free(cidr.text);
            var ecs = try dns.edns.EcsOption.fromCidr(cidr.text, allocator);
            defer allocator.free(ecs.address);
            const data = try ecs.serialize(allocator);
            edns_options.appendAssumeCapacity(.{ .code = .CLIENT_SUBNET, .data = data });
        }
        if (opts.cookie) |cookie_text| {
            const data = if (cookie_text.len == 0) blk: {
                const bytes = try allocator.alloc(u8, 8);
                random.fill(bytes);
                break :blk bytes;
            } else try parseCookieHex(allocator, cookie_text);
            edns_options.appendAssumeCapacity(.{ .code = .COOKIE, .data = data });
        }
        if (opts.nsid) {
            edns_options.appendAssumeCapacity(.{ .code = .NSID, .data = &.{} });
        }
        if (opts.padding) |padding| {
            const data = try allocator.alloc(u8, padding);
            @memset(data, 0);
            edns_options.appendAssumeCapacity(.{ .code = .PADDING, .data = data });
        }
        for (opts.raw_edns_options.items) |raw| {
            if (!send_ecs and raw.code == @backingInt(dns.edns.OptionCode.CLIENT_SUBNET)) continue;
            edns_options.appendAssumeCapacity(.{
                .code = dns.edns.OptionCode.fromU16(raw.code),
                .data = try allocator.dupe(u8, raw.data),
            });
        }

        if (opts.padding != null) {
            if (packetLenWithEdns(builder.sections.items.len, edns_options.items) > opts.paddingLimit()) return error.PaddingTooLarge;
        }
        const edns = dns.edns.EdnsOpt{
            .udp_size = opts.udp_size,
            .extended_rcode = 0,
            .version = 0,
            .dnssec_ok = opts.dnssec_ok,
            .z = 0,
            .options = edns_options.items,
        };
        try builder.addEdnsOpt(&edns);
    }

    return builder.build();
}

const EcsCidr = struct { text: []const u8, owned: bool };

fn normalizeEcsCidr(allocator: std.mem.Allocator, text: []const u8) !EcsCidr {
    if (std.mem.eql(u8, text, "0")) return .{ .text = "0.0.0.0/0", .owned = false };
    if (std.mem.findScalar(u8, text, '/')) |_| return .{ .text = text, .owned = false };
    const prefix: u8 = if (std.mem.findScalar(u8, text, ':') == null) 24 else 56;
    return .{ .text = try allocator.print("{s}/{d}", .{ text, prefix }), .owned = true };
}

// RFC 7873 §4: client cookie is 8 bytes (16 hex chars), optional server cookie adds 8..32 bytes (32..80 hex chars total).
fn parseCookieHex(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    if (text.len % 2 != 0 or text.len > 80 or (text.len != 16 and text.len < 32)) return error.InvalidCookie;
    const out = try allocator.alloc(u8, text.len / 2);
    errdefer allocator.free(out);
    _ = std.fmt.hexToBytes(out, text) catch return error.InvalidCookie;
    return out;
}

fn packetLenWithEdns(section_len: usize, options: []const dns.edns.EdnsOption) usize {
    var len = @as(usize, 12) + section_len + 11;
    for (options) |opt| len += 4 + opt.data.len;
    return len;
}
