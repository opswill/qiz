// Local fake DNS server support for module tests.
const std = @import("std");
const builtin = @import("builtin");
const qiz = @import("qiz");
pub const net = @import("test_net");
const io = std.testing.io;

pub const FakeUdpDns = UdpDns(false);
pub const FakeUdpBenchDns = UdpDns(true);

pub fn initUdpTcpPair(udp: *FakeUdpDns, tcp: *FakeTcpDns) !void {
    const pair = try net.bindUdpTcpPair();

    udp.queries.store(0, .seq_cst);
    udp.socket = pair.udp;
    udp.port = pair.port;
    udp.bind_port = pair.port;
    errdefer udp.socket.close(io);

    tcp.accepts.store(0, .seq_cst);
    tcp.queries.store(0, .seq_cst);
    tcp.listener = pair.tcp;
    tcp.port = pair.port;
    tcp.bind_port = pair.port;
    errdefer tcp.listener.deinit(io);

    udp.task = try std.Io.concurrent(io, FakeUdpDns.serve, .{udp});
    errdefer net.stop(&udp.task);
    tcp.task = try std.Io.concurrent(io, FakeTcpDns.run, .{tcp});
}

fn UdpDns(comptime repeat: bool) type {
    return struct {
        const Self = @This();
        socket: std.Io.net.Socket = undefined,
        port: u16 = 0,
        bind_port: u16 = 0,
        response_padding_len: usize = 0,
        response_delay_ms: u64 = 0,
        truncated: bool = false,
        wrong_transaction_id: bool = false,
        wrong_question: bool = false,
        drop_every_n: u32 = 0,
        task: ?net.Task = null,
        queries: std.atomic.Value(u32) = .init(0),

        pub fn init(self: *Self) !void {
            self.queries.store(0, .seq_cst);
            self.socket = try net.bindUdp(self.bind_port);
            errdefer self.socket.close(io);
            self.port = self.socket.address.getPort();
            self.task = try std.Io.concurrent(io, serve, .{self});
        }

        pub fn deinit(self: *Self) void {
            net.stop(&self.task);
            self.socket.close(io);
        }

        fn serve(self: *Self) anyerror!void {
            const buffer = try std.heap.page_allocator.alloc(u8, 65536);
            defer std.heap.page_allocator.free(buffer);
            while (true) {
                const message = self.socket.receive(io, buffer) catch |err| {
                    if (net.isPeerGone(err)) continue;
                    return err;
                };
                const count = self.queries.fetchAdd(1, .seq_cst) + 1;
                if (self.drop_every_n != 0 and count % self.drop_every_n == 0) continue;
                const query = message.data;
                if (self.wrong_question and query.len > 13) query[13] ^= 1;
                const response = if (self.response_padding_len == 0)
                    try dnsTcpNoAnswerResponse(std.heap.page_allocator, query)
                else
                    try dnsUdpNoAnswerPaddingResponse(std.heap.page_allocator, query, self.response_padding_len);
                defer std.heap.page_allocator.free(response);
                if (self.truncated) response[2] |= 0x02;
                if (self.wrong_transaction_id) response[0] ^= 1;
                if (self.response_delay_ms != 0) try net.sleep(@intCast(self.response_delay_ms));
                self.socket.send(io, &message.from, response) catch |err| {
                    if (net.isPeerGone(err)) {
                        if (!repeat) return;
                        continue;
                    }
                    return err;
                };
                if (!repeat) return;
            }
        }
    };
}

pub const TempPath = struct {
    tmp: std.testing.TmpDir,
    path: []u8,

    pub fn init(name: []const u8, content: ?[]const u8) !TempPath {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(io, ".", std.testing.allocator);
        defer std.testing.allocator.free(root);
        const path = try std.fs.path.join(std.testing.allocator, &.{ root, name });
        errdefer std.testing.allocator.free(path);
        if (content) |data| try tmp.dir.writeFile(io, .{ .sub_path = name, .data = data });
        return .{ .tmp = tmp, .path = path };
    }

    pub fn hardLink(self: *const TempPath, name: []const u8) ![]u8 {
        const a = std.testing.allocator;
        const alias = try std.Io.Dir.path.join(a, &.{ std.Io.Dir.path.dirname(self.path).?, name });
        errdefer a.free(alias);
        if (builtin.os.tag == .windows) {
            // Zig 0.17.1 Dir.hardLink is unimplemented on Windows.
            const existing_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, self.path);
            defer a.free(existing_w);
            const alias_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, alias);
            defer a.free(alias_w);
            if (CreateHardLinkW(alias_w, existing_w, null) == 0)
                return std.os.windows.unexpectedError(std.os.windows.GetLastError());
        } else {
            try self.tmp.dir.hardLink(std.Io.Dir.path.basename(self.path), self.tmp.dir, name, io, .{});
        }
        return alias;
    }

    extern "kernel32" fn CreateHardLinkW(alias: [*:0]const u16, existing: [*:0]const u16, security: ?*anyopaque) callconv(.winapi) i32;

    pub fn deinit(self: *TempPath) void {
        std.testing.allocator.free(self.path);
        self.tmp.cleanup();
    }
};

pub const FakeTcpDns = struct {
    listener: std.Io.net.Server = undefined,
    port: u16 = 0,
    bind_port: u16 = 0,
    expected_accepts: u32 = 1,
    expected_queries: u32 = 1,
    response_server_cookie: []const u8 = &.{},
    response_header_rcode: u4 = 0,
    response_extended_rcode: u8 = 0,
    response_padding_len: usize = 0,
    response_delay_ms: u32 = 0,
    split_last_byte: bool = false,
    expected_cookie_lens: []const u8 = &.{},
    task: ?net.Task = null,
    accepts: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    queries: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn init(self: *FakeTcpDns) !void {
        self.accepts.store(0, .seq_cst);
        self.queries.store(0, .seq_cst);
        self.listener = try net.listen(self.bind_port);
        errdefer self.listener.deinit(io);
        self.port = self.listener.socket.address.getPort();
        self.task = try std.Io.concurrent(io, run, .{self});
    }

    pub fn deinit(self: *FakeTcpDns) void {
        net.stop(&self.task);
        self.listener.deinit(io);
    }

    fn run(self: *FakeTcpDns) anyerror!void {
        if (self.expected_accepts <= 1) {
            if (self.expected_accepts == 0) return;
            const conn = try self.listener.accept(io);
            defer conn.close(io);
            _ = self.accepts.fetchAdd(1, .seq_cst);
            try self.handleConn(conn);
            return;
        }

        const tasks = try std.heap.page_allocator.alloc(?net.Task, self.expected_accepts);
        defer std.heap.page_allocator.free(tasks);
        @memset(tasks, null);
        var spawned: usize = 0;
        defer for (tasks[0..spawned]) |*task| {
            if (task.*) |*running| running.cancel(io) catch {};
            task.* = null;
        };

        while (spawned < self.expected_accepts) {
            const conn = try self.listener.accept(io);
            errdefer conn.close(io);
            _ = self.accepts.fetchAdd(1, .seq_cst);
            tasks[spawned] = try std.Io.concurrent(io, handleConnAndClose, .{ self, conn });
            spawned += 1;
        }

        var first_err: ?anyerror = null;
        for (tasks[0..spawned]) |*task| {
            if (task.*) |*running| {
                running.await(io) catch |err| {
                    if (first_err == null and err != error.Canceled and !net.isPeerGone(err)) first_err = err;
                };
                task.* = null;
            }
        }
        if (first_err) |err| return err;
    }

    fn handleConnAndClose(self: *FakeTcpDns, conn: std.Io.net.Stream) anyerror!void {
        defer conn.close(io);
        try self.handleConn(conn);
    }

    fn handleConn(self: *FakeTcpDns, conn: std.Io.net.Stream) !void {
        return handle(
            conn,
            self.expected_queries,
            &self.queries,
            self.response_server_cookie,
            self.response_header_rcode,
            self.response_extended_rcode,
            self.response_padding_len,
            self.response_delay_ms,
            self.expected_cookie_lens,
            self.split_last_byte,
        );
    }

    fn handle(conn: std.Io.net.Stream, expected_queries: u32, queries: *std.atomic.Value(u32), response_server_cookie: []const u8, response_header_rcode: u4, response_extended_rcode: u8, response_padding_len: usize, response_delay_ms: u32, expected_cookie_lens: []const u8, split_last_byte: bool) !void {
        for (0..expected_queries) |i| {
            var len_buf: [2]u8 = undefined;
            recvExact(conn, &len_buf) catch |err| {
                if (net.isPeerGone(err)) return;
                return err;
            };
            const query_len = std.mem.readInt(u16, &len_buf, .big);
            const query = try std.heap.page_allocator.alloc(u8, query_len);
            defer std.heap.page_allocator.free(query);
            try recvExact(conn, query);

            if (i < expected_cookie_lens.len) {
                if (try dnsCookieLen(query) != expected_cookie_lens[i]) return error.CookieMismatch;
            }
            const response = if (response_padding_len != 0)
                try dnsUdpNoAnswerPaddingResponse(std.heap.page_allocator, query, response_padding_len)
            else if (response_header_rcode != 0 or response_extended_rcode != 0)
                try dnsTcpNoAnswerEdnsResponse(std.heap.page_allocator, query, response_header_rcode, response_extended_rcode)
            else if (response_server_cookie.len == 0)
                try dnsTcpNoAnswerResponse(std.heap.page_allocator, query)
            else
                try dnsTcpNoAnswerCookieResponse(std.heap.page_allocator, query, response_server_cookie);
            defer std.heap.page_allocator.free(response);
            _ = queries.fetchAdd(1, .seq_cst);
            if (response_delay_ms != 0) try net.sleep(response_delay_ms);
            if (split_last_byte) {
                std.mem.writeInt(u16, &len_buf, @intCast(response.len), .big);
                try sendAll(conn, &len_buf);
                try sendAll(conn, response[0 .. response.len - 1]);
                try net.sleep(50);
                try sendAll(conn, response[response.len - 1 ..]);
            } else {
                const framed = try std.heap.page_allocator.alloc(u8, 2 + response.len);
                defer std.heap.page_allocator.free(framed);
                std.mem.writeInt(u16, framed[0..2], @intCast(response.len), .big);
                @memcpy(framed[2..], response);
                try sendAll(conn, framed);
            }
        }
    }
};

pub fn dnsTcpNoAnswerResponse(allocator: std.mem.Allocator, query: []const u8) ![]u8 {
    const pos = try dnsQuestionEnd(query);
    const response = try allocator.dupe(u8, query[0..pos]);
    response[2] = 0x81;
    response[3] = 0x80;
    @memset(response[6..12], 0);
    return response;
}

pub fn dnsUdpNoAnswerPaddingResponse(allocator: std.mem.Allocator, query: []const u8, padding_len: usize) ![]u8 {
    const rdlen = 4 + padding_len;
    if (rdlen > std.math.maxInt(u16)) return error.PacketTooLarge;

    const pos = try dnsQuestionEnd(query);
    var response: std.ArrayList(u8) = .empty;
    errdefer response.deinit(allocator);
    try response.appendSlice(allocator, query[0..pos]);
    response.items[2] = 0x81;
    response.items[3] = 0x80;
    @memset(response.items[6..12], 0);
    response.items[11] = 1;

    try response.append(allocator, 0);
    try appendIntAlloc(allocator, &response, u16, 41);
    try appendIntAlloc(allocator, &response, u16, 65535);
    try appendIntAlloc(allocator, &response, u32, 0);
    try appendIntAlloc(allocator, &response, u16, @intCast(rdlen));
    try appendIntAlloc(allocator, &response, u16, 12);
    try appendIntAlloc(allocator, &response, u16, @intCast(padding_len));
    try response.appendNTimes(allocator, 0, padding_len);
    return response.toOwnedSlice(allocator);
}

fn dnsTcpNoAnswerCookieResponse(allocator: std.mem.Allocator, query: []const u8, server_cookie: []const u8) ![]u8 {
    const pos = try dnsQuestionEnd(query);
    const client_cookie = try dnsCookieData(query) orelse return error.InvalidCookie;
    if (client_cookie.len < 8) return error.InvalidCookie;

    var response: std.ArrayList(u8) = .empty;
    errdefer response.deinit(allocator);
    try response.appendSlice(allocator, query[0..pos]);
    response.items[2] = 0x81;
    response.items[3] = 0x80;
    @memset(response.items[6..12], 0);
    response.items[11] = 1;

    try response.append(allocator, 0);
    try appendIntAlloc(allocator, &response, u16, 41);
    try appendIntAlloc(allocator, &response, u16, 1232);
    try appendIntAlloc(allocator, &response, u32, 0);
    try appendIntAlloc(allocator, &response, u16, @intCast(4 + 8 + server_cookie.len));
    try appendIntAlloc(allocator, &response, u16, 10);
    try appendIntAlloc(allocator, &response, u16, @intCast(8 + server_cookie.len));
    try response.appendSlice(allocator, client_cookie[0..8]);
    try response.appendSlice(allocator, server_cookie);
    return try response.toOwnedSlice(allocator);
}

fn dnsTcpNoAnswerEdnsResponse(allocator: std.mem.Allocator, query: []const u8, header_rcode: u4, extended_rcode: u8) ![]u8 {
    const pos = try dnsQuestionEnd(query);
    var response: std.ArrayList(u8) = .empty;
    errdefer response.deinit(allocator);
    try response.appendSlice(allocator, query[0..pos]);
    response.items[2] = 0x81;
    response.items[3] = 0x80 | @as(u8, header_rcode);
    @memset(response.items[6..12], 0);
    response.items[11] = 1;

    try response.append(allocator, 0);
    try appendIntAlloc(allocator, &response, u16, 41);
    try appendIntAlloc(allocator, &response, u16, 1232);
    try appendIntAlloc(allocator, &response, u32, @as(u32, extended_rcode) << 24);
    try appendIntAlloc(allocator, &response, u16, 0);
    return try response.toOwnedSlice(allocator);
}

fn dnsQuestionEnd(query: []const u8) !usize {
    if (query.len < 12) return error.PacketTooShort;
    var pos: usize = 12;
    while (true) {
        if (pos >= query.len) return error.PacketTooShort;
        const len = query[pos];
        pos += 1;
        if (len == 0) break;
        pos += len;
    }
    if (pos + 4 > query.len) return error.PacketTooShort;
    pos += 4;
    return pos;
}

fn dnsCookieLen(packet: []const u8) !u8 {
    const cookie = try dnsCookieData(packet) orelse return 0;
    return @intCast(cookie.len);
}

fn dnsCookieData(packet: []const u8) !?[]const u8 {
    return qiz.dns.edns.findOptionData(packet, .COOKIE);
}

fn appendIntAlloc(allocator: std.mem.Allocator, packet: *std.ArrayList(u8), comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, buf[0..], value, .big);
    try packet.appendSlice(allocator, buf[0..]);
}

pub const recvExact = net.readAll;
pub const sendAll = net.writeAll;

pub fn appendEdnsOption(packet: *std.ArrayList(u8), code: u16, data: []const u8) !void {
    try appendInt(packet, u16, code);
    try appendInt(packet, u16, @intCast(data.len));
    try packet.appendSlice(std.testing.allocator, data);
}

pub fn questionPacket(id: u16, flags: u16, name: []const u8, qtype: u16) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, id);
    try appendInt(&packet, u16, flags);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, name);
    try appendInt(&packet, u16, qtype);
    try appendInt(&packet, u16, 1);
    return try packet.toOwnedSlice(std.testing.allocator);
}

pub fn questionPacketWithCookie(id: u16, flags: u16, name: []const u8, cookie: []const u8) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(std.testing.allocator);
    try appendInt(&packet, u16, id);
    try appendInt(&packet, u16, flags);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 0);
    try appendInt(&packet, u16, 1);
    const dns = qiz.dns;
    try dns.name.appendWire(&packet, std.testing.allocator, name);
    try appendInt(&packet, u16, 1);
    try appendInt(&packet, u16, 1);
    try packet.append(std.testing.allocator, 0);
    try appendInt(&packet, u16, 41);
    try appendInt(&packet, u16, 1232);
    try appendInt(&packet, u32, 0);
    try appendInt(&packet, u16, @as(u16, @intCast(cookie.len + 4)));
    try appendEdnsOption(&packet, 10, cookie);
    return try packet.toOwnedSlice(std.testing.allocator);
}

pub fn closedTcpPort() !u16 {
    var listener = try net.listen(0);
    const port = listener.socket.address.getPort();
    listener.deinit(io);
    return port;
}

pub fn readTestFile(path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, std.testing.allocator, .limited(4 * 1024 * 1024));
}

pub fn appendInt(packet: *std.ArrayList(u8), comptime T: type, value: T) !void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, buf[0..], value, .big);
    try packet.appendSlice(std.testing.allocator, buf[0..]);
}
