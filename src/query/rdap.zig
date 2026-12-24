// RDAP bootstrap lookup over HTTPS for IP, CIDR, ASN, and domain targets.
const std = @import("std");
const build_options = @import("build_options");
const dns = @import("../dns/wire.zig");
const idn = @import("../dns/idn.zig");
const Options = @import("../options.zig").Options;
const rdap_types = @import("../rdap_types.zig");
const net = @import("../platform/compat/net.zig");
const tcp = @import("../transport/tcp.zig");
const tls = @import("../transport/tls.zig");
const http1 = @import("../protocol/http1.zig");
const doh_request = @import("../protocol/doh/request.zig");

const max_body_len = 2 * 1024 * 1024;
const max_redirects = 6;

pub const Kind = rdap_types.Kind;
pub const Target = rdap_types.Target;
pub const Attempt = rdap_types.Attempt;
pub const Result = rdap_types.Result;

pub const FailureInfo = struct {
    target_kind: Kind = .domain,
    last_status: u16 = 0,
    attempts: std.ArrayList(Attempt) = .empty,

    pub fn deinit(self: *FailureInfo, allocator: std.mem.Allocator) void {
        for (self.attempts.items) |attempt| attempt.deinit(allocator);
        self.attempts.deinit(allocator);
        self.* = .{};
    }
};

const Bootstrap = struct {
    name: []const u8,
    base: []const u8,
};

const bootstraps = [_]Bootstrap{
    .{ .name = "ARIN Bootstrap", .base = "https://rdap-bootstrap.arin.net/bootstrap" },
    .{ .name = "RDAP.org", .base = "https://rdap.org" },
    .{ .name = "RDAP.net", .base = "https://rdap.net" },
};

const Url = struct {
    host: []const u8,
    port: u16,
    path: []const u8,
};

const Done = struct {
    final_url: []u8,
    status: u16,
    body: []u8,
};

pub fn lookup(io: std.Io, allocator: std.mem.Allocator, opts: *const Options) !Result {
    return lookupWithFailure(io, allocator, opts, null);
}

pub fn lookupWithFailure(io: std.Io, allocator: std.mem.Allocator, opts: *const Options, failure_out: ?*FailureInfo) !Result {
    const target = try classify(allocator, opts.name.?);
    errdefer target.deinit(allocator);
    if (failure_out) |f| f.target_kind = target.kind;

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var attempts: std.ArrayList(Attempt) = .empty;
    var failure_status: u16 = 0;
    errdefer {
        if (failure_out) |f| {
            f.deinit(allocator);
            f.target_kind = target.kind;
            f.last_status = failure_status;
            f.attempts = attempts;
            attempts = .empty;
        } else {
            for (attempts.items) |attempt| attempt.deinit(allocator);
            attempts.deinit(allocator);
        }
    }

    const custom = [_]Bootstrap{.{ .name = "RDAP base", .base = opts.rdap_base orelse "" }};
    const targets: []const Bootstrap = if (opts.rdap_base != null) &custom else &bootstraps;

    var last_err: ?anyerror = null;
    var saw_404 = false;
    var last_http_status: ?u16 = null;
    var saw_too_many_redirects = false;
    for (targets) |bootstrap| {
        const first_url = try buildUrl(allocator, bootstrap.base, target);
        defer allocator.free(first_url);
        const deadline = net.Deadline.init(opts.timeout_ms);
        const outcome = fetchFollow(allocator, opts, bootstrap, first_url, &attempts, deadline) catch |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            last_err = err;
            continue;
        };
        switch (outcome) {
            .done => |result| {
                const elapsed_ms: u64 = @intCast(@max(0, started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds()));
                return .{
                    .target = target,
                    .service = bootstrap.name,
                    .final_url = result.final_url,
                    .status = result.status,
                    .body = result.body,
                    .elapsed_ms = elapsed_ms,
                    .attempts = attempts,
                };
            },
            .not_found => saw_404 = true,
            .http_status => |status| last_http_status = status,
            .too_many_redirects => saw_too_many_redirects = true,
        }
    }
    if (saw_too_many_redirects) {
        failure_status = 0;
        return error.TooManyRedirects;
    }
    if (last_http_status) |status| {
        failure_status = status;
        return error.RdapHttpStatus;
    }
    if (saw_404) {
        failure_status = 404;
        return error.RdapNotFound;
    }
    failure_status = 0;
    if (last_err) |err| return err;
    return error.RdapLookupFailed;
}

const FollowOutcome = union(enum) {
    done: Done,
    not_found,
    http_status: u16,
    too_many_redirects,
};

fn fetchFollow(allocator: std.mem.Allocator, opts: *const Options, bootstrap: Bootstrap, first_url: []const u8, attempts: *std.ArrayList(Attempt), deadline: net.Deadline) !FollowOutcome {
    var current = try allocator.dupe(u8, first_url);
    defer allocator.free(current);

    for (0..max_redirects + 1) |_| {
        var response = fetch(allocator, opts, current, deadline) catch |err| {
            if (err != error.OutOfMemory) {
                try appendAttempt(allocator, attempts, bootstrap.name, current, 0, null, @errorName(err));
            }
            return err;
        };
        defer response.deinit(allocator);

        try appendAttempt(allocator, attempts, bootstrap.name, current, response.status, response.location, null);

        if (response.status >= 200 and response.status < 300) {
            const final_url = try allocator.dupe(u8, current);
            const body = response.body;
            response.body = &.{};
            return .{ .done = .{
                .final_url = final_url,
                .status = response.status,
                .body = body,
            } };
        }
        if (!isRedirect(response.status)) {
            return if (response.status == 404) .not_found else .{ .http_status = response.status };
        }
        const location = response.location orelse return .{ .http_status = response.status };
        const next = try resolveLocation(allocator, current, location);
        allocator.free(current);
        current = next;
    }
    return .too_many_redirects;
}

fn appendAttempt(
    allocator: std.mem.Allocator,
    attempts: *std.ArrayList(Attempt),
    service: []const u8,
    url: []const u8,
    status: u16,
    location: ?[]const u8,
    error_name: ?[]const u8,
) !void {
    const url_copy = try allocator.dupe(u8, url);
    errdefer allocator.free(url_copy);
    const location_copy = if (location) |loc| try allocator.dupe(u8, loc) else null;
    errdefer if (location_copy) |loc| allocator.free(loc);
    try attempts.append(allocator, .{
        .service = service,
        .url = url_copy,
        .status = status,
        .location = location_copy,
        .error_name = error_name,
    });
}

pub fn classify(allocator: std.mem.Allocator, raw: []const u8) !Target {
    const text = std.mem.trim(u8, raw, " \t\r\n");
    if (text.len == 0) return error.InvalidRdapTarget;
    if (std.mem.findScalar(u8, text, '/')) |slash| {
        const prefix = text[0..slash];
        const bits_text = text[slash + 1 ..];
        if (bits_text.len == 0 or std.mem.findScalar(u8, bits_text, '/') != null) return error.InvalidRdapTarget;
        const parsed = dns.ip_literal.parse(prefix) catch return error.InvalidRdapTarget;
        const bits = std.fmt.parseInt(u8, bits_text, 10) catch return error.InvalidRdapTarget;
        const max_bits: u8 = switch (parsed) {
            .ip4 => 32,
            .ip6 => 128,
        };
        if (bits > max_bits) return error.InvalidRdapTarget;
        return .{ .kind = .ip, .value = try allocator.dupe(u8, text) };
    }
    if (dns.ip_literal.parse(text)) |_| {
        return .{ .kind = .ip, .value = try allocator.dupe(u8, text) };
    } else |_| {}

    switch (parseAsn(text)) {
        .valid => |asn| return .{ .kind = .autnum, .value = try allocator.print("{d}", .{asn}) },
        .overflow => return error.InvalidRdapTarget,
        .not_asn => {},
    }

    const trimmed_dot = if (std.mem.endsWith(u8, text, ".")) text[0 .. text.len - 1] else text;
    if (trimmed_dot.len == 0 or trimmed_dot[0] == '.' or trimmed_dot[trimmed_dot.len - 1] == '.') return error.InvalidRdapTarget;
    var prev_dot = false;
    for (trimmed_dot) |c| {
        if (c <= 0x20 or c == 0x7f or c == '/') return error.InvalidRdapTarget;
        if (c == '.') {
            if (prev_dot) return error.InvalidRdapTarget;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    const ascii = try idn.toAscii(allocator, trimmed_dot);
    defer ascii.deinit(allocator);
    return .{ .kind = .domain, .value = try allocator.dupe(u8, ascii.text) };
}

const AsnParse = union(enum) {
    valid: u32,
    overflow,
    not_asn,
};

fn parseAsn(text: []const u8) AsnParse {
    const has_prefix = text.len > 2 and (text[0] == 'A' or text[0] == 'a') and (text[1] == 'S' or text[1] == 's');
    const digits = if (has_prefix) text[2..] else text;
    if (digits.len == 0) return .not_asn;
    for (digits) |c| if (!std.ascii.isDigit(c)) return .not_asn;
    const asn = std.fmt.parseInt(u32, digits, 10) catch return .overflow;
    return .{ .valid = asn };
}

fn buildUrl(allocator: std.mem.Allocator, base: []const u8, target: Target) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    try out.writer.writeAll(base);
    if (!std.mem.endsWith(u8, base, "/")) try out.writer.writeByte('/');
    try out.writer.print("{s}/", .{target.kind.text()});
    if (target.kind == .ip) {
        if (std.mem.findScalar(u8, target.value, '/')) |slash| {
            try writePathSegment(&out.writer, target.value[0..slash]);
            try out.writer.writeByte('/');
            try out.writer.writeAll(target.value[slash + 1 ..]);
        } else {
            try writePathSegment(&out.writer, target.value);
        }
    } else {
        try writePathSegment(&out.writer, target.value);
    }
    return out.toOwnedSlice();
}

fn writePathSegment(w: *std.Io.Writer, text: []const u8) !void {
    const hex = "0123456789ABCDEF";
    for (text) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~' or c == ':') {
            try w.writeByte(c);
        } else {
            try w.writeByte('%');
            try w.writeByte(hex[c >> 4]);
            try w.writeByte(hex[c & 0x0f]);
        }
    }
}

fn fetch(allocator: std.mem.Allocator, opts: *const Options, url_text: []const u8, deadline: net.Deadline) !http1.Response {
    const url = try parseUrl(url_text);
    var local = opts.*;
    local.tls_server_name = null;
    const fd = try tcp.connectQuerySocketDeadline(url.host, url.port, opts.address_family, opts.bind_addr, opts.bind_port, opts.proxy, deadline);
    defer net.close(fd);
    const ssl = try tls.connectDeadline(allocator, &local, url.host, fd, "\x08http/1.1", deadline);
    defer tls.close(ssl);

    const authority = try doh_request.authorityForHost(allocator, url.host, url.port);
    defer allocator.free(authority);

    var header: std.Io.Writer.Allocating = .init(allocator);
    defer header.deinit();
    try header.writer.print(
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nAccept: application/rdap+json, application/json\r\nUser-Agent: qiz/{s}\r\nConnection: close\r\n\r\n",
        .{ url.path, authority, build_options.version },
    );
    try tls.writeAllDeadline(fd, ssl, deadline, header.written());

    var scratch: std.ArrayListUnmanaged(u8) = .empty;
    defer scratch.deinit(allocator);
    return http1.readResponse(allocator, allocator, fd, ssl, &scratch, .{
        .max_body_len = max_body_len,
        .allow_empty_body = true,
        .capture_location = true,
    }, deadline);
}

fn parseUrl(text: []const u8) !Url {
    for (text) |c| if (c <= ' ' or c >= 0x7f or c == '#') return error.UnsupportedRdapUrl;
    if (text.len < "https://".len or !std.ascii.eqlIgnoreCase(text[0.."https://".len], "https://")) {
        return error.UnsupportedRdapUrl;
    }
    const rest = text["https://".len..];
    const path_start = std.mem.findAny(u8, rest, "/?") orelse rest.len;
    const authority = rest[0..path_start];
    if (authority.len == 0 or std.mem.findScalar(u8, authority, '@') != null) return error.UnsupportedRdapUrl;
    const path = if (path_start == rest.len)
        "/"
    else if (rest[path_start] == '?')
        // Normalize `https://host?q=1` to path `/?q=1` via caller or accept bare query only after `/`.
        return error.UnsupportedRdapUrl
    else
        rest[path_start..];

    var host = authority;
    var port: u16 = 443;
    if (authority[0] == '[') {
        const close = std.mem.findScalar(u8, authority, ']') orelse return error.UnsupportedRdapUrl;
        host = authority[1..close];
        const parsed = dns.ip_literal.parse(host) catch return error.UnsupportedRdapUrl;
        if (parsed != .ip6) return error.UnsupportedRdapUrl;
        if (close + 1 < authority.len) {
            if (authority[close + 1] != ':') return error.UnsupportedRdapUrl;
            port = std.fmt.parseInt(u16, authority[close + 2 ..], 10) catch return error.UnsupportedRdapUrl;
        }
    } else {
        if (std.mem.findScalarLast(u8, authority, ':')) |colon| {
            if (std.mem.findScalar(u8, authority, ':') != colon) return error.UnsupportedRdapUrl;
            host = authority[0..colon];
            port = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch return error.UnsupportedRdapUrl;
        }
        if (std.mem.findAny(u8, host, "[]\\") != null) return error.UnsupportedRdapUrl;
    }
    if (host.len == 0 or port == 0) return error.UnsupportedRdapUrl;
    return .{ .host = host, .port = port, .path = path };
}

fn isRedirect(status: u16) bool {
    return status == 301 or status == 302 or status == 303 or status == 307 or status == 308;
}

pub fn resolveLocation(allocator: std.mem.Allocator, current: []const u8, raw_location: []const u8) ![]u8 {
    // Strip any RFC 9110 fragment component before resolving the next HTTP request target.
    const location = std.mem.sliceTo(raw_location, '#');
    if (location.len == 0) return error.UnsupportedRdapUrl;
    if (hasSchemePrefix(location)) {
        if (location.len >= "https://".len and std.ascii.eqlIgnoreCase(location[0.."https://".len], "https://")) {
            _ = try parseUrl(location);
            return allocator.dupe(u8, location);
        }
        return error.UnsupportedRdapUrl;
    }
    if (std.mem.startsWith(u8, location, "//")) {
        const resolved = try allocator.print("https:{s}", .{location});
        errdefer allocator.free(resolved);
        _ = try parseUrl(resolved);
        return resolved;
    }
    const current_url = try parseUrl(current);
    const authority = try doh_request.authorityForHost(allocator, current_url.host, current_url.port);
    defer allocator.free(authority);
    const resolved = if (location[0] == '/')
        try allocator.print("https://{s}{s}", .{ authority, location })
    else blk: {
        const base_path = std.mem.sliceTo(current_url.path, '?');
        if (location[0] == '?') {
            break :blk try allocator.print("https://{s}{s}{s}", .{ authority, base_path, location });
        }
        const slash = std.mem.findScalarLast(u8, base_path, '/') orelse 0;
        break :blk try allocator.print("https://{s}{s}/{s}", .{ authority, base_path[0..slash], location });
    };
    errdefer allocator.free(resolved);
    _ = try parseUrl(resolved);
    return resolved;
}

fn hasSchemePrefix(text: []const u8) bool {
    if (text.len == 0 or !std.ascii.isAlphabetic(text[0])) return false;
    for (text[1..]) |c| {
        if (c == ':') return true;
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '-' and c != '.') return false;
    }
    return false;
}
