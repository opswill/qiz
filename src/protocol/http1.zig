// Shared HTTP/1.1 over TLS response parsing and streaming chunked decoding.
const std = @import("std");
const net = @import("../platform/compat/net.zig");
const tls = @import("../transport/tls.zig");
const diag_types = @import("../query_diagnostics.zig");

pub const ReadOptions = struct {
    max_header_len: usize = 64 * 1024,
    max_body_len: usize,
    allow_empty_body: bool = false,
    capture_location: bool = false,
    capture_headers: bool = false,
};

pub const Response = struct {
    status: u16,
    body: []u8,
    location: ?[]u8 = null,
    headers: std.ArrayListUnmanaged(diag_types.HttpHeader) = .empty,
    close_after: bool = false,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        if (self.location) |loc| allocator.free(loc);
        for (self.headers.items) |*h| h.deinit(allocator);
        self.headers.deinit(allocator);
        self.* = undefined;
    }
};

pub fn readResponse(
    scratch_allocator: std.mem.Allocator,
    body_allocator: std.mem.Allocator,
    fd: net.Socket,
    ssl: *tls.SSL,
    raw: *std.ArrayListUnmanaged(u8),
    read_opts: ReadOptions,
    deadline: net.Deadline,
) !Response {
    raw.clearRetainingCapacity();

    // Incremental search for header terminator prevents O(N^2) rescanning on trickled headers.
    const header_cap = read_opts.max_header_len + 4096;
    var scan_from: usize = 0;
    const header_end: usize = while (true) {
        if (std.mem.find(u8, raw.items[scan_from..], "\r\n\r\n")) |rel| {
            break scan_from + rel;
        }
        scan_from = raw.items.len -| 3;
        if (raw.items.len > header_cap) return error.PayloadTooLarge;
        try readMore(scratch_allocator, fd, ssl, raw, header_cap + 4096, deadline);
    };
    if (header_end > read_opts.max_header_len) return error.PayloadTooLarge;

    const body_start = header_end + 4;
    const head = raw.items[0..header_end];
    var lines = std.mem.splitScalar(u8, head, '\n');
    const status_line = std.mem.trimEnd(u8, lines.next() orelse return error.HttpProtocolError, "\r");
    const status_info = try parseStatusLine(status_line);

    var content_len: ?usize = null;
    var chunked = false;
    var connection_close = status_info.http10;
    var location: ?[]u8 = null;
    errdefer if (location) |loc| body_allocator.free(loc);
    var http_info: diag_types.HttpInfo = .{};
    errdefer http_info.deinit(body_allocator);

    while (lines.next()) |line_raw| {
        const line = std.mem.trimEnd(u8, line_raw, "\r");
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (read_opts.capture_headers) {
            try http_info.recordHeader(body_allocator, name, value);
        }
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const parsed = parseStrictDecimal(value) orelse return error.HttpProtocolError;
            if (content_len) |prev| {
                if (prev != parsed) return error.HttpProtocolError;
            } else {
                content_len = parsed;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            // Only pure `chunked` transfer coding is supported (RFC 9112 §6.3).
            if (!isSoleHeaderToken(value, "chunked")) return error.HttpProtocolError;
            chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "connection") and hasHeaderToken(value, "close")) {
            connection_close = true;
        } else if (read_opts.capture_location and std.ascii.eqlIgnoreCase(name, "location")) {
            const next_loc = try body_allocator.dupe(u8, value);
            if (location) |old| body_allocator.free(old);
            location = next_loc;
        }
    }

    if (chunked) {
        // RFC 9112 §6.3: close connection if both Transfer-Encoding and Content-Length were received.
        if (content_len != null) connection_close = true;
        var extra_trailing = false;
        const body = try decodeChunkedStreaming(
            scratch_allocator,
            body_allocator,
            fd,
            ssl,
            raw,
            body_start,
            read_opts.max_body_len,
            &extra_trailing,
            deadline,
        );
        errdefer body_allocator.free(body);
        if (body.len == 0 and !read_opts.allow_empty_body) return error.EmptyResponse;
        return .{
            .status = status_info.status,
            .body = body,
            .location = location,
            .headers = http_info.headers,
            .close_after = connection_close or extra_trailing,
        };
    }

    if (content_len) |len| {
        if (len > read_opts.max_body_len) return error.PayloadTooLarge;
        if (len == 0 and !read_opts.allow_empty_body) return error.EmptyResponse;
        const end = std.math.add(usize, body_start, len) catch return error.PayloadTooLarge;
        const raw_limit = std.math.add(usize, end, 4096) catch end;
        while (raw.items.len < end) {
            try readMore(scratch_allocator, fd, ssl, raw, raw_limit, deadline);
        }
        const extra_trailing = raw.items.len > end;
        const body = try body_allocator.dupe(u8, raw.items[body_start..end]);
        return .{
            .status = status_info.status,
            .body = body,
            .location = location,
            .headers = http_info.headers,
            .close_after = connection_close or extra_trailing,
        };
    }

    const raw_limit = std.math.add(usize, body_start, read_opts.max_body_len) catch return error.PayloadTooLarge;
    while (true) {
        readMore(scratch_allocator, fd, ssl, raw, raw_limit, deadline) catch |err| switch (err) {
            error.ConnectionClosed => break,
            else => return err,
        };
    }
    const body_slice = raw.items[body_start..];
    if (body_slice.len == 0 and !read_opts.allow_empty_body) return error.EmptyResponse;
    if (body_slice.len > read_opts.max_body_len) return error.PayloadTooLarge;
    return .{
        .status = status_info.status,
        .body = try body_allocator.dupe(u8, body_slice),
        .location = location,
        .headers = http_info.headers,
        .close_after = true,
    };
}

const StatusInfo = struct {
    status: u16,
    http10: bool,
};

fn parseStatusLine(line: []const u8) !StatusInfo {
    const http10 = if (std.mem.startsWith(u8, line, "HTTP/1.1 "))
        false
    else if (std.mem.startsWith(u8, line, "HTTP/1.0 "))
        true
    else
        return error.HttpProtocolError;
    if (line.len < 12) return error.HttpProtocolError;
    if (line.len > 12 and line[12] != ' ') return error.HttpProtocolError;
    const digits = line[9..12];
    for (digits) |ch| {
        if (!std.ascii.isDigit(ch)) return error.HttpProtocolError;
    }
    const status: u16 = (@as(u16, digits[0] - '0') * 100) + (@as(u16, digits[1] - '0') * 10) + (digits[2] - '0');
    return .{ .status = status, .http10 = http10 };
}

fn readMore(allocator: std.mem.Allocator, fd: net.Socket, ssl: *tls.SSL, raw: *std.ArrayListUnmanaged(u8), max_raw_len: usize, deadline: net.Deadline) !void {
    var buf: [4096]u8 = undefined;
    const n = try tls.readWaitDeadline(fd, ssl, deadline, &buf);
    if (n == 0) return error.ConnectionClosed;
    const new_len = std.math.add(usize, raw.items.len, n) catch return error.PayloadTooLarge;
    if (new_len > max_raw_len) return error.PayloadTooLarge;
    try raw.appendSlice(allocator, buf[0..n]);
}

fn decodeChunkedStreaming(
    scratch_allocator: std.mem.Allocator,
    body_allocator: std.mem.Allocator,
    fd: net.Socket,
    ssl: *tls.SSL,
    raw: *std.ArrayListUnmanaged(u8),
    body_start: usize,
    max_body_len: usize,
    extra_trailing: *bool,
    deadline: net.Deadline,
) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(body_allocator);
    // Drop already-parsed headers from `raw` so chunk framing does not count against body limits.
    compactPrefix(raw, body_start);
    var pos: usize = 0;
    const scratch_cap = std.math.add(usize, max_body_len, 64 * 1024) catch max_body_len;

    while (true) {
        const line_end = try findCrlfIncremental(scratch_allocator, fd, ssl, raw, pos, scratch_cap, deadline);
        const size_text = std.mem.trim(u8, std.mem.sliceTo(raw.items[pos..line_end], ';'), " \t");
        const size = parseStrictHex(size_text) orelse return error.HttpProtocolError;
        pos = line_end + 2;

        if (size == 0) {
            while (true) {
                const trailer_end = try findCrlfIncremental(scratch_allocator, fd, ssl, raw, pos, scratch_cap, deadline);
                const trailer_len = trailer_end - pos;
                pos = trailer_end + 2;
                if (trailer_len == 0) {
                    extra_trailing.* = pos < raw.items.len;
                    return out.toOwnedSlice(body_allocator);
                }
            }
        }

        if (size > max_body_len or out.items.len > max_body_len - size) return error.PayloadTooLarge;
        const chunk_need = std.math.add(usize, size, 2) catch return error.PayloadTooLarge;
        while (raw.items.len - pos < chunk_need) {
            if (pos >= 8192) {
                compactPrefix(raw, pos);
                pos = 0;
            }
            const limit = @max(scratch_cap, pos + chunk_need + 4096);
            try readMore(scratch_allocator, fd, ssl, raw, limit, deadline);
        }
        try out.appendSlice(body_allocator, raw.items[pos .. pos + size]);
        pos += size;
        if (!std.mem.eql(u8, raw.items[pos .. pos + 2], "\r\n")) return error.HttpProtocolError;
        pos += 2;
        if (pos >= 8192) {
            compactPrefix(raw, pos);
            pos = 0;
        }
    }
}

fn findCrlfIncremental(
    allocator: std.mem.Allocator,
    fd: net.Socket,
    ssl: *tls.SSL,
    raw: *std.ArrayListUnmanaged(u8),
    start: usize,
    max_raw_len: usize,
    deadline: net.Deadline,
) !usize {
    var scan_from = start;
    while (true) {
        if (std.mem.find(u8, raw.items[scan_from..], "\r\n")) |rel| {
            return scan_from + rel;
        }
        scan_from = if (raw.items.len > start) raw.items.len - 1 else start;
        try readMore(allocator, fd, ssl, raw, max_raw_len, deadline);
    }
}

fn compactPrefix(raw: *std.ArrayListUnmanaged(u8), consumed: usize) void {
    if (consumed == 0) return;
    const remaining = raw.items.len - consumed;
    if (remaining != 0) {
        std.mem.copyForwards(u8, raw.items[0..remaining], raw.items[consumed..]);
    }
    raw.items.len = remaining;
}

fn parseStrictDecimal(text: []const u8) ?usize {
    if (text.len == 0) return null;
    var value: usize = 0;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
        value = std.math.mul(usize, value, 10) catch return null;
        value = std.math.add(usize, value, ch - '0') catch return null;
    }
    return value;
}

fn parseStrictHex(text: []const u8) ?usize {
    if (text.len == 0) return null;
    var value: usize = 0;
    for (text) |ch| {
        const digit: usize = switch (ch) {
            '0'...'9' => ch - '0',
            'a'...'f' => ch - 'a' + 10,
            'A'...'F' => ch - 'A' + 10,
            else => return null,
        };
        value = std.math.mul(usize, value, 16) catch return null;
        value = std.math.add(usize, value, digit) catch return null;
    }
    return value;
}

fn hasHeaderToken(value: []const u8, token: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, value, ", \t");
    while (it.next()) |item| {
        if (std.ascii.eqlIgnoreCase(item, token)) return true;
    }
    return false;
}

fn isSoleHeaderToken(value: []const u8, token: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, value, ", \t");
    const first = it.next() orelse return false;
    if (!std.ascii.eqlIgnoreCase(first, token)) return false;
    return it.next() == null;
}
