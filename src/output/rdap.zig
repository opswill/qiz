// Human and JSON output for RDAP lookup results.
const std = @import("std");
const rdap_types = @import("../rdap_types.zig");
const Options = @import("../options.zig").Options;
const dns_text = @import("dns_text.zig");
const style_mod = @import("style.zig");
const Style = style_mod.Style;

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
    const s = Style.init(opts.stderr_color_enabled);
    const target = opts.name orelse "";
    try s.write(w, .err_bold, "qiz:");
    try w.writeByte(' ');
    try s.write(w, .err, @errorName(err));
    switch (err) {
        error.RdapNotFound => {
            if (opts.rdap_base != null) {
                try w.print(": RDAP server returned HTTP 404 for '{s}'\n", .{target});
            } else if (target_kind == .domain) {
                try w.print(": no RDAP record found for '{s}' via ARIN Bootstrap, RDAP.org, RDAP.net (TLD may not publish RDAP; try --rdap-base <https-url>)\n", .{target});
            } else {
                try w.print(": no RDAP record found for '{s}' via ARIN Bootstrap, RDAP.org, RDAP.net\n", .{target});
            }
        },
        error.RdapHttpStatus => {
            if (last_status != 0) {
                try w.print(": RDAP server returned HTTP {d} for '{s}'\n", .{ last_status, target });
            } else {
                try w.print(": RDAP server returned a non-2xx HTTP status for '{s}'\n", .{target});
            }
        },
        error.InvalidRdapTarget => {
            try w.print(": invalid RDAP target '{s}' (expected IP, CIDR, ASN, or domain)", .{target});
            try s.write(w, .muted, "; see 'qiz whois -h'");
            try w.writeByte('\n');
        },
        error.InvalidIdnName => {
            try w.print(": invalid internationalized domain name '{s}'", .{target});
            try s.write(w, .muted, "; see 'qiz whois -h'");
            try w.writeByte('\n');
        },
        error.InvalidRdapJson => try w.print(": RDAP server returned invalid JSON for '{s}'\n", .{target}),
        error.Timeout => try w.print(": RDAP lookup for '{s}' timed out after {d} ms per service including redirects (try increasing --timeout)\n", .{ target, opts.timeout_ms }),
        error.TooManyRedirects => try w.print(": RDAP lookup for '{s}' exceeded redirect limit\n", .{target}),
        else => try w.print(": RDAP lookup for '{s}' failed ({s})\n", .{ target, dns_text.errorDescription(err) }),
    }
    if (opts.verbose and attempts.len != 0) {
        try printNavigation(w, s, attempts);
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
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, result.body, .{}) catch return error.InvalidRdapJson;
    defer parsed.deinit();
    const root = parsed.value;

    const s = Style.init(opts.color_enabled);
    try s.write(w, .label, "RDAP");
    try w.writeByte(' ');
    try s.write(w, .info, result.target.kind.text());
    try w.writeByte(' ');
    try s.write(w, .primary, result.target.value);
    try w.writeByte(' ');
    try s.write(w, .muted, "->");
    try w.writeByte(' ');
    try s.print(w, style_mod.httpStatusRole(result.status), "HTTP {d}", .{result.status});
    try w.writeByte(' ');
    try s.write(w, .muted, "via");
    try w.print(" {s}", .{result.service});
    try s.print(w, .muted, ", {d} ms", .{result.elapsed_ms});
    try w.writeAll("\n\n");

    try printField(w, s, "Object", string(root, "objectClassName"));
    try printField(w, s, "Handle", string(root, "handle"));
    try printField(w, s, "Name", firstString(root, &.{ "name", "ldhName", "unicodeName" }));
    try printField(w, s, "Parent", string(root, "parentHandle"));
    try printRange(w, s, root);
    try printField(w, s, "IP version", string(root, "ipVersion"));
    try printField(w, s, "Country", string(root, "country"));
    try printField(w, s, "Type", string(root, "type"));
    try printField(w, s, "Port43", string(root, "port43"));
    try printStringArrayField(w, s, "Status", array(root, "status"));
    try printCidrs(w, s, root);
    try printSecureDns(w, s, root);
    try printNameservers(w, s, root, opts.verbose);
    try printEvents(w, s, root);
    try printEntities(w, s, root, opts.verbose);
    if (opts.verbose) try printVerbose(w, s, root, result);
}

fn printField(w: *std.Io.Writer, s: Style, label: []const u8, value: ?[]const u8) !void {
    if (value) |text| {
        try s.print(w, .label, "{s}:", .{label});
        try w.print(" {s}\n", .{text});
    }
}

fn printRange(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    if (string(root, "startAddress")) |start| {
        if (string(root, "endAddress")) |end| {
            try s.write(w, .label, "Range:");
            try w.print(" {s} - {s}\n", .{ start, end });
            return;
        }
    }
    if (integer(root, "startAutnum")) |start| {
        if (integer(root, "endAutnum")) |end| {
            if (start == end) {
                try s.write(w, .label, "ASN:");
                try w.print(" {d}\n", .{start});
            } else {
                try s.write(w, .label, "ASN Range:");
                try w.print(" {d} - {d}\n", .{ start, end });
            }
        }
    }
}

fn printCidrs(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    const values = array(root, "cidr0_cidrs") orelse return;
    var wrote = false;
    for (values.items) |item| {
        if (item != .object) continue;
        const prefix = string(item, "v4prefix") orelse string(item, "v6prefix") orelse continue;
        const len = integer(item, "length") orelse continue;
        if (!wrote) {
            try s.write(w, .label, "CIDR:");
            try w.writeByte(' ');
            wrote = true;
        } else {
            try w.writeAll(", ");
        }
        try w.print("{s}/{d}", .{ prefix, len });
    }
    if (wrote) try w.writeByte('\n');
}

fn printSecureDns(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    const secure_dns = object(root, "secureDNS") orelse return;
    if (boolean(secure_dns, "delegationSigned")) |signed| {
        try s.write(w, .label, "DNSSEC:");
        try w.writeByte(' ');
        try s.write(w, if (signed) .ok else .warn, if (signed) "signed" else "unsigned");
        try w.writeByte('\n');
    }
}

fn printNameservers(w: *std.Io.Writer, s: Style, root: std.json.Value, verbose: bool) !void {
    const values = array(root, "nameservers") orelse return;
    if (values.items.len == 0) return;
    const limit = if (verbose) values.items.len else @min(values.items.len, compact_limit);
    try w.writeByte('\n');
    try s.sectionHeading(w, "Nameservers", values.items.len);
    try s.write(w, .table_header, "NAME");
    try w.writeByte('\n');
    for (values.items[0..limit]) |item| {
        if (item != .object) continue;
        try w.writeAll(firstString(item, &.{ "ldhName", "unicodeName" }) orelse string(item, "handle") orelse "-");
        try w.writeByte('\n');
    }
    if (values.items.len > limit) {
        try s.print(w, .muted, "... and {d} more (use -v to show all)", .{values.items.len - limit});
        try w.writeByte('\n');
    }
}

fn printEvents(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    const values = array(root, "events") orelse return;
    if (values.items.len == 0) return;
    try w.writeByte('\n');
    try s.sectionHeading(w, "Events", values.items.len);
    try s.write(w, .table_header, "ACTION             DATE");
    try w.writeByte('\n');
    for (values.items) |item| {
        if (item != .object) continue;
        try s.printPadded(w, .info, string(item, "eventAction") orelse "-", 18);
        try w.writeAll(" ");
        try w.writeAll(string(item, "eventDate") orelse "-");
        try w.writeByte('\n');
    }
}

fn printEntities(w: *std.Io.Writer, s: Style, root: std.json.Value, verbose: bool) !void {
    const values = array(root, "entities") orelse return;
    if (values.items.len == 0) return;
    const limit = if (verbose) values.items.len else @min(values.items.len, compact_limit);
    try w.writeByte('\n');
    try s.sectionHeading(w, "Entities", values.items.len);
    try s.write(w, .table_header, "ROLES                 HANDLE        NAME                     CONTACT");
    try w.writeByte('\n');
    for (values.items[0..limit]) |item| {
        if (item != .object) continue;
        var roles_buf: [128]u8 = undefined;
        const roles = joinStrings(&roles_buf, array(item, "roles"));
        const contact = vcardProp(item, "email") orelse vcardProp(item, "tel") orelse "-";
        try s.printPadded(w, .info, roles, 21);
        try w.writeAll(" ");
        try dns_text.printPadded(w, string(item, "handle") orelse "-", 13);
        try w.writeAll(" ");
        try dns_text.printPadded(w, vcardProp(item, "fn") orelse string(item, "name") orelse "-", 24);
        try w.writeAll(" ");
        try w.writeAll(contact);
        try w.writeByte('\n');
    }
    if (values.items.len > limit) {
        try s.print(w, .muted, "... and {d} more (use -v to show all)", .{values.items.len - limit});
        try w.writeByte('\n');
    }
}

fn printTextBlocks(w: *std.Io.Writer, s: Style, root: std.json.Value, key: []const u8, label: []const u8) !void {
    const values = array(root, key) orelse return;
    if (values.items.len == 0) return;
    try w.writeByte('\n');
    try s.sectionHeading(w, label, values.items.len);
    for (values.items) |item| {
        if (item != .object) continue;
        try s.print(w, .primary, "- {s}", .{string(item, "title") orelse "untitled"});
        try w.writeByte('\n');
        const descriptions = array(item, "description") orelse continue;
        for (descriptions.items) |line| {
            const text = valueString(line) orelse continue;
            try w.print("  {s}\n", .{text});
        }
    }
}

fn printLinks(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    const values = array(root, "links") orelse return;
    if (values.items.len == 0) return;
    try w.writeByte('\n');
    try s.sectionHeading(w, "Links", values.items.len);
    try s.write(w, .table_header, "REL        HREF");
    try w.writeByte('\n');
    for (values.items) |item| {
        if (item != .object) continue;
        try s.printPadded(w, .info, string(item, "rel") orelse "-", 10);
        try w.writeAll(" ");
        try w.writeAll(string(item, "href") orelse "-");
        try w.writeByte('\n');
    }
}

fn printVerbose(w: *std.Io.Writer, s: Style, root: std.json.Value, result: *const rdap_types.Result) !void {
    try w.writeByte('\n');
    try s.write(w, .heading, "RDAP metadata");
    try w.writeByte('\n');
    try printField(w, s, "Lang", string(root, "lang"));
    try printStringArrayField(w, s, "Conformance", array(root, "rdapConformance"));
    try printPublicIds(w, s, root);
    try printTextBlocks(w, s, root, "notices", "All notices");
    try printTextBlocks(w, s, root, "remarks", "All remarks");
    try printLinks(w, s, root);
    try w.writeByte('\n');
    try s.write(w, .heading, "RDAP");
    try w.writeByte('\n');
    try s.write(w, .label, "Final URL:");
    try w.print(" {s}\n", .{result.final_url});
    try s.write(w, .label, "Body:");
    try w.print(" {d} B\n", .{result.body.len});
    try printNavigation(w, s, result.attempts.items);
}

fn printNavigation(w: *std.Io.Writer, s: Style, attempts: []const rdap_types.Attempt) !void {
    try w.writeByte('\n');
    try s.sectionHeading(w, "Navigation", attempts.len);
    try s.write(w, .table_header, "SERVICE          STATUS  URL");
    try w.writeByte('\n');
    for (attempts) |attempt| {
        try dns_text.printPadded(w, attempt.service, 16);
        try w.writeByte(' ');
        if (attempt.status == 0) {
            try s.printPadded(w, .err, "failed", 6);
            try w.writeAll("  ");
        } else {
            var st_buf: [16]u8 = undefined;
            const st_str = std.fmt.bufPrint(&st_buf, "{d}", .{attempt.status}) catch "0";
            try s.printPadded(w, style_mod.httpStatusRole(attempt.status), st_str, 6);
            try w.writeAll("  ");
        }
        try w.writeAll(attempt.url);
        if (attempt.error_name) |error_name| {
            try w.writeByte(' ');
            try s.print(w, .err, "({s})", .{error_name});
        }
        try w.writeByte('\n');
        if (attempt.location) |location| {
            try w.writeAll("                 ");
            try s.write(w, .muted, "->");
            try w.print(" {s}\n", .{location});
        }
    }
}

fn printStringArrayField(w: *std.Io.Writer, s: Style, label: []const u8, values: ?std.json.Array) !void {
    const items = if (values) |v| v.items else return;
    var wrote = false;
    for (items) |item| {
        const text = valueString(item) orelse continue;
        if (!wrote) {
            try s.print(w, .label, "{s}:", .{label});
            try w.writeByte(' ');
            wrote = true;
        } else {
            try w.writeAll(", ");
        }
        try w.writeAll(text);
    }
    if (wrote) try w.writeByte('\n');
}

fn printPublicIds(w: *std.Io.Writer, s: Style, root: std.json.Value) !void {
    const values = array(root, "publicIds") orelse return;
    if (values.items.len == 0) return;
    try w.writeByte('\n');
    try s.sectionHeading(w, "Public IDs", values.items.len);
    try s.write(w, .table_header, "TYPE       IDENTIFIER");
    try w.writeByte('\n');
    for (values.items) |item| {
        if (item != .object) continue;
        try s.printPadded(w, .info, string(item, "type") orelse "-", 10);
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
