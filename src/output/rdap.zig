// Human and JSON output for RDAP lookup results.
const std = @import("std");
const rdap_types = @import("../rdap_types.zig");
const Options = @import("../options.zig").Options;
const dns_text = @import("dns_text.zig");

const compact_limit = 8;

pub fn print(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, result: *const rdap_types.Result) !void {
    if (opts.output == .json) {
        return printJson(w, allocator, result.body);
    }
    try printHuman(w, allocator, opts, result);
}

pub fn printFailure(
    w: *std.Io.Writer,
    opts: *const Options,
    err: anyerror,
    target_kind: rdap_types.Kind,
    last_status: u16,
    attempts: []const rdap_types.Attempt,
) !void {
    const target = opts.name orelse "";
    switch (err) {
        error.RdapNotFound => {
            if (opts.rdap_base != null) {
                try w.print("qiz: RdapNotFound: RDAP server returned HTTP 404 for '{s}'\n", .{target});
            } else if (target_kind == .domain) {
                try w.print("qiz: RdapNotFound: no RDAP record found for '{s}' via ARIN Bootstrap, RDAP.org, RDAP.net (TLD may not publish RDAP; try --rdap-base <https-url>)\n", .{target});
            } else {
                try w.print("qiz: RdapNotFound: no RDAP record found for '{s}' via ARIN Bootstrap, RDAP.org, RDAP.net\n", .{target});
            }
        },
        error.RdapHttpStatus => {
            if (last_status != 0) {
                try w.print("qiz: RdapHttpStatus: RDAP server returned HTTP {d} for '{s}'\n", .{ last_status, target });
            } else {
                try w.print("qiz: RdapHttpStatus: RDAP server returned a non-2xx HTTP status for '{s}'\n", .{target});
            }
        },
        error.InvalidRdapTarget => try w.print("qiz: InvalidRdapTarget: invalid RDAP target '{s}' (expected IP, CIDR, ASN, or domain); see 'qiz whois -h'\n", .{target}),
        error.Timeout => try w.print("qiz: Timeout: RDAP lookup for '{s}' timed out after {d} ms (try increasing --timeout)\n", .{ target, opts.timeout_ms }),
        error.TooManyRedirects => try w.print("qiz: TooManyRedirects: RDAP lookup for '{s}' exceeded redirect limit\n", .{target}),
        else => try w.print("qiz: {s}: RDAP lookup for '{s}' failed\n", .{ @errorName(err), target }),
    }
    if (opts.verbose and attempts.len != 0) {
        try printNavigation(w, attempts);
    }
}

pub fn printJsonFailure(
    w: *std.Io.Writer,
    opts: *const Options,
    err: anyerror,
    target_kind: rdap_types.Kind,
    last_status: u16,
    attempts: []const rdap_types.Attempt,
) !void {
    const target = opts.name orelse "";
    try w.writeAll("{\"target\":{\"value\":");
    try dns_text.writeJsonString(w, target);
    try w.print(",\"kind\":\"{s}\"}},\"status\":", .{target_kind.text()});
    if (last_status != 0) {
        try w.print("{d}", .{last_status});
    } else {
        try w.writeAll("null");
    }
    try w.writeAll(",\"error\":{\"code\":");
    try dns_text.writeJsonString(w, @errorName(err));
    try w.writeAll(",\"message\":");
    try dns_text.writeJsonString(w, rdapErrorMessage(opts, err, target_kind));
    try w.writeByte('}');
    if (opts.verbose and attempts.len != 0) {
        try w.writeAll(",\"attempts\":[");
        for (attempts, 0..) |attempt, i| {
            if (i != 0) try w.writeByte(',');
            try w.writeAll("{\"service\":");
            try dns_text.writeJsonString(w, attempt.service);
            try w.writeAll(",\"url\":");
            try dns_text.writeJsonString(w, attempt.url);
            try w.writeAll(",\"status\":");
            if (attempt.status != 0) {
                try w.print("{d}", .{attempt.status});
            } else {
                try w.writeAll("null");
            }
            if (attempt.location) |loc| {
                try w.writeAll(",\"location\":");
                try dns_text.writeJsonString(w, loc);
            }
            if (attempt.error_name) |err_name| {
                try w.writeAll(",\"error\":");
                try dns_text.writeJsonString(w, err_name);
            }
            try w.writeByte('}');
        }
        try w.writeByte(']');
    }
    try w.writeAll("}\n");
}

fn rdapErrorMessage(opts: *const Options, err: anyerror, target_kind: rdap_types.Kind) []const u8 {
    return switch (err) {
        error.RdapNotFound => if (opts.rdap_base != null)
            "RDAP server returned HTTP 404"
        else if (target_kind == .domain)
            "no RDAP record found via ARIN Bootstrap, RDAP.org, RDAP.net (TLD may not publish RDAP; try --rdap-base <https-url>)"
        else
            "no RDAP record found via ARIN Bootstrap, RDAP.org, RDAP.net",
        error.RdapHttpStatus => "RDAP server returned a non-2xx HTTP status",
        error.InvalidRdapJson => "RDAP server returned invalid JSON",
        error.Timeout => "RDAP lookup timed out",
        error.TooManyRedirects => "RDAP lookup exceeded redirect limit",
        else => dns_text.errorDescription(err),
    };
}

fn printJson(w: *std.Io.Writer, allocator: std.mem.Allocator, body: []const u8) !void {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch return error.InvalidRdapJson;
    defer parsed.deinit();

    var out: std.json.Stringify = .{ .writer = w, .options = .{ .whitespace = .minified } };
    try out.write(parsed.value);
    try w.writeByte('\n');
}

fn printHuman(w: *std.Io.Writer, allocator: std.mem.Allocator, opts: *const Options, result: *const rdap_types.Result) !void {
    try w.print("RDAP {s} {s} -> HTTP {d} via {s}, {d} ms\n\n", .{
        result.target.kind.text(),
        result.target.value,
        result.status,
        result.service,
        result.elapsed_ms,
    });

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, result.body, .{}) catch {
        try w.writeAll(result.body);
        try w.writeByte('\n');
        return;
    };
    defer parsed.deinit();
    const root = parsed.value;

    try printField(w, "Object", string(root, "objectClassName"));
    try printField(w, "Handle", string(root, "handle"));
    try printField(w, "Name", firstString(root, &.{ "name", "ldhName", "unicodeName" }));
    try printField(w, "Parent", string(root, "parentHandle"));
    try printRange(w, root);
    try printField(w, "IP version", string(root, "ipVersion"));
    try printField(w, "Country", string(root, "country"));
    try printField(w, "Type", string(root, "type"));
    try printField(w, "Port43", string(root, "port43"));
    try printStringArrayField(w, "Status", array(root, "status"));
    try printCidrs(w, root);
    try printSecureDns(w, root);
    try printNameservers(w, root, opts.verbose);
    try printEvents(w, root);
    try printEntities(w, root, opts.verbose);
    if (opts.verbose) try printVerbose(w, root, result);
}

fn printField(w: *std.Io.Writer, label: []const u8, value: ?[]const u8) !void {
    if (value) |text| try w.print("{s}: {s}\n", .{ label, text });
}

fn printRange(w: *std.Io.Writer, root: std.json.Value) !void {
    if (string(root, "startAddress")) |start| {
        if (string(root, "endAddress")) |end| {
            try w.print("Range: {s} - {s}\n", .{ start, end });
            return;
        }
    }
    if (integer(root, "startAutnum")) |start| {
        if (integer(root, "endAutnum")) |end| {
            if (start == end) {
                try w.print("ASN: {d}\n", .{start});
            } else {
                try w.print("ASN Range: {d} - {d}\n", .{ start, end });
            }
        }
    }
}

fn printCidrs(w: *std.Io.Writer, root: std.json.Value) !void {
    const values = array(root, "cidr0_cidrs") orelse return;
    var wrote = false;
    for (values.items) |item| {
        if (item != .object) continue;
        const prefix = string(item, "v4prefix") orelse string(item, "v6prefix") orelse continue;
        const len = integer(item, "length") orelse continue;
        if (!wrote) {
            try w.writeAll("CIDR: ");
            wrote = true;
        } else {
            try w.writeAll(", ");
        }
        try w.print("{s}/{d}", .{ prefix, len });
    }
    if (wrote) try w.writeByte('\n');
}

fn printSecureDns(w: *std.Io.Writer, root: std.json.Value) !void {
    const secure_dns = object(root, "secureDNS") orelse return;
    if (boolean(secure_dns, "delegationSigned")) |signed| {
        try w.print("DNSSEC: {s}\n", .{if (signed) "signed" else "unsigned"});
    }
}

fn printNameservers(w: *std.Io.Writer, root: std.json.Value, verbose: bool) !void {
    const values = array(root, "nameservers") orelse return;
    if (values.items.len == 0) return;
    const limit = if (verbose) values.items.len else @min(values.items.len, compact_limit);
    try w.print("\nNameservers ({d})\n", .{values.items.len});
    try w.writeAll("NAME\n");
    for (values.items[0..limit]) |item| {
        if (item != .object) continue;
        try w.writeAll(firstString(item, &.{ "ldhName", "unicodeName" }) orelse string(item, "handle") orelse "-");
        try w.writeByte('\n');
    }
    if (values.items.len > limit) {
        try w.print("... and {d} more (use -v to show all)\n", .{values.items.len - limit});
    }
}

fn printEvents(w: *std.Io.Writer, root: std.json.Value) !void {
    const values = array(root, "events") orelse return;
    if (values.items.len == 0) return;
    try w.print("\nEvents ({d})\n", .{values.items.len});
    try w.writeAll("ACTION             DATE\n");
    for (values.items) |item| {
        if (item != .object) continue;
        try dns_text.printPadded(w, string(item, "eventAction") orelse "-", 18);
        try w.writeAll(" ");
        try w.writeAll(string(item, "eventDate") orelse "-");
        try w.writeByte('\n');
    }
}

fn printEntities(w: *std.Io.Writer, root: std.json.Value, verbose: bool) !void {
    const values = array(root, "entities") orelse return;
    if (values.items.len == 0) return;
    const limit = if (verbose) values.items.len else @min(values.items.len, compact_limit);
    try w.print("\nEntities ({d})\n", .{values.items.len});
    try w.writeAll("ROLES                 HANDLE        NAME                     CONTACT\n");
    for (values.items[0..limit]) |item| {
        if (item != .object) continue;
        var roles_buf: [128]u8 = undefined;
        const roles = joinStrings(&roles_buf, array(item, "roles"));
        const contact = vcardProp(item, "email") orelse vcardProp(item, "tel") orelse "-";
        try dns_text.printPadded(w, roles, 21);
        try w.writeAll(" ");
        try dns_text.printPadded(w, string(item, "handle") orelse "-", 13);
        try w.writeAll(" ");
        try dns_text.printPadded(w, vcardProp(item, "fn") orelse string(item, "name") orelse "-", 24);
        try w.writeAll(" ");
        try w.writeAll(contact);
        try w.writeByte('\n');
    }
    if (values.items.len > limit) {
        try w.print("... and {d} more (use -v to show all)\n", .{values.items.len - limit});
    }
}

fn printTextBlocks(w: *std.Io.Writer, root: std.json.Value, key: []const u8, label: []const u8) !void {
    const values = array(root, key) orelse return;
    if (values.items.len == 0) return;
    try w.print("\n{s} ({d})\n", .{ label, values.items.len });
    for (values.items) |item| {
        if (item != .object) continue;
        try w.print("- {s}\n", .{string(item, "title") orelse "untitled"});
        const descriptions = array(item, "description") orelse continue;
        for (descriptions.items) |line| {
            const text = valueString(line) orelse continue;
            try w.print("  {s}\n", .{text});
        }
    }
}

fn printLinks(w: *std.Io.Writer, root: std.json.Value) !void {
    const values = array(root, "links") orelse return;
    if (values.items.len == 0) return;
    try w.print("\nLinks ({d})\n", .{values.items.len});
    try w.writeAll("REL        HREF\n");
    for (values.items) |item| {
        if (item != .object) continue;
        try dns_text.printPadded(w, string(item, "rel") orelse "-", 10);
        try w.writeAll(" ");
        try w.writeAll(string(item, "href") orelse "-");
        try w.writeByte('\n');
    }
}

fn printVerbose(w: *std.Io.Writer, root: std.json.Value, result: *const rdap_types.Result) !void {
    try w.writeAll("\nRDAP metadata\n");
    try printField(w, "Lang", string(root, "lang"));
    try printStringArrayField(w, "Conformance", array(root, "rdapConformance"));
    try printPublicIds(w, root);
    try printTextBlocks(w, root, "notices", "All notices");
    try printTextBlocks(w, root, "remarks", "All remarks");
    try printLinks(w, root);
    try w.print("\nRDAP\nFinal URL: {s}\nBody: {d} B\n", .{ result.final_url, result.body.len });
    try printNavigation(w, result.attempts.items);
}

fn printNavigation(w: *std.Io.Writer, attempts: []const rdap_types.Attempt) !void {
    try w.print("\nNavigation ({d})\n", .{attempts.len});
    try w.writeAll("SERVICE          STATUS  URL\n");
    for (attempts) |attempt| {
        try dns_text.printPadded(w, attempt.service, 16);
        try w.writeByte(' ');
        if (attempt.status == 0) {
            try w.writeAll("failed  ");
        } else {
            try w.print("{d:<6}  ", .{attempt.status});
        }
        try w.writeAll(attempt.url);
        if (attempt.error_name) |error_name| try w.print(" ({s})", .{error_name});
        try w.writeByte('\n');
        if (attempt.location) |location| try w.print("                 -> {s}\n", .{location});
    }
}

fn printStringArrayField(w: *std.Io.Writer, label: []const u8, values: ?std.json.Array) !void {
    const items = if (values) |v| v.items else return;
    var wrote = false;
    for (items) |item| {
        const text = valueString(item) orelse continue;
        if (!wrote) {
            try w.print("{s}: ", .{label});
            wrote = true;
        } else {
            try w.writeAll(", ");
        }
        try w.writeAll(text);
    }
    if (wrote) try w.writeByte('\n');
}

fn printPublicIds(w: *std.Io.Writer, root: std.json.Value) !void {
    const values = array(root, "publicIds") orelse return;
    if (values.items.len == 0) return;
    try w.print("\nPublic IDs ({d})\n", .{values.items.len});
    try w.writeAll("TYPE       IDENTIFIER\n");
    for (values.items) |item| {
        if (item != .object) continue;
        try dns_text.printPadded(w, string(item, "type") orelse "-", 10);
        try w.writeAll(" ");
        try w.writeAll(string(item, "identifier") orelse "-");
        try w.writeByte('\n');
    }
}

fn string(value: std.json.Value, key: []const u8) ?[]const u8 {
    if (value != .object) return null;
    return valueString(value.object.get(key) orelse return null);
}

fn integer(value: std.json.Value, key: []const u8) ?i64 {
    if (value != .object) return null;
    const item = value.object.get(key) orelse return null;
    return switch (item) {
        .integer => |n| n,
        else => null,
    };
}

fn array(value: std.json.Value, key: []const u8) ?std.json.Array {
    if (value != .object) return null;
    const item = value.object.get(key) orelse return null;
    return switch (item) {
        .array => |items| items,
        else => null,
    };
}

fn object(value: std.json.Value, key: []const u8) ?std.json.Value {
    if (value != .object) return null;
    const item = value.object.get(key) orelse return null;
    return switch (item) {
        .object => item,
        else => null,
    };
}

fn boolean(value: std.json.Value, key: []const u8) ?bool {
    if (value != .object) return null;
    const item = value.object.get(key) orelse return null;
    return switch (item) {
        .bool => |b| b,
        else => null,
    };
}

fn firstString(value: std.json.Value, keys: []const []const u8) ?[]const u8 {
    for (keys) |key| if (string(value, key)) |text| return text;
    return null;
}

fn valueString(value: std.json.Value) ?[]const u8 {
    return switch (value) {
        .string => |text| text,
        else => null,
    };
}

fn joinStrings(buf: []u8, values: ?std.json.Array) []const u8 {
    const items = if (values) |v| v.items else return "-";
    var out = std.Io.Writer.fixed(buf);
    var first = true;
    for (items) |item| {
        const text = valueString(item) orelse continue;
        if (!first) out.writeAll(",") catch return buf[0..out.end];
        first = false;
        out.writeAll(text) catch return buf[0..out.end];
    }
    return if (out.end == 0) "-" else buf[0..out.end];
}

fn vcardProp(entity: std.json.Value, wanted: []const u8) ?[]const u8 {
    if (entity != .object) return null;
    const vcard = entity.object.get("vcardArray") orelse return null;
    if (vcard != .array or vcard.array.items.len < 2) return null;
    const props = vcard.array.items[1];
    if (props != .array) return null;
    for (props.array.items) |prop| {
        if (prop != .array or prop.array.items.len < 4) continue;
        const name = valueString(prop.array.items[0]) orelse continue;
        if (!std.ascii.eqlIgnoreCase(name, wanted)) continue;
        return valueString(prop.array.items[3]);
    }
    return null;
}
