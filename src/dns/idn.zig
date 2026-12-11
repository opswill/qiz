// Internationalized domain-name conversion and display helpers (RFC 3492 / RFC 5891).
const std = @import("std");

const base = 36;
const tmin = 1;
const tmax = 26;
const skew = 38;
const damp = 700;
const initial_bias = 72;
const initial_n = 128;

pub const Name = struct {
    text: []const u8,
    owned: bool,

    pub fn deinit(self: Name, allocator: std.mem.Allocator) void {
        if (self.owned) allocator.free(self.text);
    }
};

pub fn hasNonAscii(text: []const u8) bool {
    for (text) |c| if (c >= 0x80) return true;
    return false;
}

pub fn toAscii(allocator: std.mem.Allocator, name: []const u8) !Name {
    if (!hasNonAscii(name)) return .{ .text = name, .owned = false };

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var start: usize = 0;
    var first = true;
    var i: usize = 0;
    while (i <= name.len) : (i += 1) {
        if (i < name.len and name[i] != '.') continue;
        const label = name[start..i];
        if (!first) try out.append(allocator, '.');
        first = false;
        if (hasNonAscii(label)) {
            try encodeLabel(allocator, label, &out);
        } else {
            try out.appendSlice(allocator, label);
        }
        start = i + 1;
    }

    return .{ .text = try out.toOwnedSlice(allocator), .owned = true };
}

pub fn toUnicode(allocator: std.mem.Allocator, name: []const u8) !Name {
    if (!hasPunycodeLabel(name)) return .{ .text = name, .owned = false };

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var decoded_any = false;
    var start: usize = 0;
    var first = true;
    var i: usize = 0;
    while (i <= name.len) : (i += 1) {
        if (i < name.len and name[i] != '.') continue;
        const label = name[start..i];
        if (!first) try out.append(allocator, '.');
        first = false;
        if (try decodeLabel(allocator, label, &out)) {
            decoded_any = true;
        } else {
            try out.appendSlice(allocator, label);
        }
        start = i + 1;
    }

    if (!decoded_any) {
        out.deinit(allocator);
        return .{ .text = name, .owned = false };
    }
    return .{ .text = try out.toOwnedSlice(allocator), .owned = true };
}

fn hasPunycodeLabel(name: []const u8) bool {
    var start: usize = 0;
    var i: usize = 0;
    while (i <= name.len) : (i += 1) {
        if (i < name.len and name[i] != '.') continue;
        if (std.ascii.startsWithIgnoreCase(name[start..i], "xn--")) return true;
        start = i + 1;
    }
    return false;
}

fn encodeLabel(allocator: std.mem.Allocator, label: []const u8, out: *std.ArrayList(u8)) !void {
    const before = out.items.len;
    try out.appendSlice(allocator, "xn--");

    var codepoints: [59]u21 = undefined;
    var cp_len: usize = 0;

    var view = std.unicode.Utf8View.init(label) catch return error.InvalidIdnName;
    var it = view.iterator();
    var basic_count: usize = 0;
    while (it.nextCodepoint()) |raw_cp| {
        // An encoded `xn--` DNS label cannot exceed 63 octets, so >59 codepoints can never fit.
        if (cp_len >= codepoints.len) return error.InvalidIdnName;
        const cp: u21 = if (raw_cp < 0x80) std.ascii.toLower(@intCast(raw_cp)) else raw_cp;
        if (cp < 0x20 or cp == 0x7f) return error.InvalidIdnName;
        codepoints[cp_len] = cp;
        cp_len += 1;
        if (cp < 0x80) {
            try out.append(allocator, @intCast(cp));
            basic_count += 1;
        }
    }
    if (basic_count > 0) try out.append(allocator, '-');

    var n: u21 = initial_n;
    var delta: usize = 0;
    var bias: usize = initial_bias;
    var handled = basic_count;
    const cps = codepoints[0..cp_len];

    while (handled < cps.len) {
        var m: u21 = std.math.maxInt(u21);
        for (cps) |cp| {
            if (cp >= n and cp < m) m = cp;
        }
        const step = std.math.mul(usize, @as(usize, @intCast(m - n)), handled + 1) catch return error.InvalidIdnName;
        delta = std.math.add(usize, delta, step) catch return error.InvalidIdnName;
        n = m;

        for (cps) |cp| {
            if (cp < n) {
                delta = std.math.add(usize, delta, 1) catch return error.InvalidIdnName;
            } else if (cp == n) {
                var q = delta;
                var k: usize = base;
                while (true) : (k += base) {
                    const t = threshold(k, bias);
                    if (q < t) break;
                    try out.append(allocator, encodeDigit(t + ((q - t) % (base - t))));
                    q = (q - t) / (base - t);
                }
                try out.append(allocator, encodeDigit(q));
                bias = adapt(delta, handled + 1, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta = std.math.add(usize, delta, 1) catch return error.InvalidIdnName;
        if (n == std.math.maxInt(u21)) return error.InvalidIdnName;
        n += 1;
    }

    if (out.items.len - before > 63) return error.InvalidIdnName;
}

fn threshold(k: usize, bias: usize) usize {
    if (k <= bias) return tmin;
    if (k >= bias + tmax) return tmax;
    return k - bias;
}

fn adapt(delta_in: usize, numpoints: usize, first_time: bool) usize {
    var delta = if (first_time) delta_in / damp else delta_in / 2;
    delta += delta / numpoints;
    var k: usize = 0;
    while (delta > ((base - tmin) * tmax) / 2) {
        delta /= base - tmin;
        k += base;
    }
    return k + (((base - tmin + 1) * delta) / (delta + skew));
}

fn encodeDigit(digit: usize) u8 {
    return if (digit < 26) @intCast('a' + digit) else @intCast('0' + (digit - 26));
}

fn decodeLabel(allocator: std.mem.Allocator, label: []const u8, out: *std.ArrayList(u8)) !bool {
    if (label.len > 63 or !std.ascii.startsWithIgnoreCase(label, "xn--")) return false;
    const payload = label[4..];
    if (payload.len == 0) return false;

    var codepoints: std.ArrayList(u21) = .empty;
    defer codepoints.deinit(allocator);

    var input_i: usize = 0;
    if (std.mem.findScalarLast(u8, payload, '-')) |dash| {
        // RFC 3492 forbids a leading delimiter with zero basic codepoints (`xn---`).
        if (dash == 0) return false;
        for (payload[0..dash]) |c| {
            if (c < 0x20 or c >= 0x7f) return false;
            try codepoints.append(allocator, c);
        }
        input_i = dash + 1;
    }
    // RFC 5891 requires an A-label to encode at least one non-ASCII codepoint.
    if (input_i >= payload.len) return false;

    var n: u21 = initial_n;
    var i: usize = 0;
    var bias: usize = initial_bias;
    while (input_i < payload.len) {
        const old_i = i;
        var w: usize = 1;
        var k: usize = base;
        while (true) : (k += base) {
            if (input_i >= payload.len) return false;
            const digit = decodeDigit(payload[input_i]) orelse return false;
            input_i += 1;
            if (digit > (std.math.maxInt(usize) - i) / w) return false;
            i += digit * w;
            const t = threshold(k, bias);
            if (digit < t) break;
            if (w > std.math.maxInt(usize) / (base - t)) return false;
            w *= base - t;
        }
        const count = codepoints.items.len + 1;
        bias = adapt(i - old_i, count, old_i == 0);
        const inc = i / count;
        if (inc > std.math.maxInt(u21) - n) return false;
        n += @intCast(inc);
        if (!std.unicode.utf8ValidCodepoint(n)) return false;
        try codepoints.insert(allocator, i % count, n);
        i = i % count + 1;
    }

    for (codepoints.items) |cp| {
        var buf: [4]u8 = undefined;
        const len = std.unicode.utf8Encode(cp, &buf) catch return false;
        try out.appendSlice(allocator, buf[0..len]);
    }
    return true;
}

fn decodeDigit(c: u8) ?usize {
    if (c >= 'a' and c <= 'z') return c - 'a';
    if (c >= 'A' and c <= 'Z') return c - 'A';
    if (c >= '0' and c <= '9') return 26 + c - '0';
    return null;
}
