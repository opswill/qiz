// RDAP output formatter tests.
const std = @import("std");
const qiz = @import("qiz");

const sample =
    \\{
    \\  "rdapConformance": ["rdap_level_0"],
    \\  "objectClassName": "ip network",
    \\  "handle": "NET-8-8-8-0-1",
    \\  "name": "GOGL",
    \\  "parentHandle": "NET-8-0-0-0-0",
    \\  "startAddress": "8.8.8.0",
    \\  "endAddress": "8.8.8.255",
    \\  "ipVersion": "v4",
    \\  "country": "US",
    \\  "type": "DIRECT ALLOCATION",
    \\  "lang": "en",
    \\  "status": ["active"],
    \\  "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    \\  "secureDNS": {"delegationSigned": true},
    \\  "nameservers": [{"ldhName": "ns1.example.net"}],
    \\  "events": [{"eventAction": "registration", "eventDate": "2023-01-01T00:00:00Z"}],
    \\  "entities": [{
    \\    "handle": "GOGL",
    \\    "roles": ["registrant"],
    \\    "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"], ["email", {}, "text", "netops@example.com"]]]
    \\  }],
    \\  "notices": [{"title": "Terms of Use", "description": ["Use is subject to policy.", "Second line."]}],
    \\  "remarks": [{"title": "Privacy", "description": ["Some contact data may be redacted."]}],
    \\  "publicIds": [{"type": "IANA", "identifier": "1"}],
    \\  "links": [{"rel": "self", "href": "https://rdap.example/ip/8.8.8.8"}]
    \\}
;

test "rdap human output summarizes common fields" {
    var result = try makeResult("8.8.8.8", "ARIN Bootstrap", "https://rdap.example/ip/8.8.8.8", sample, 12);
    defer result.deinit(std.testing.allocator);
    try appendAttempt(&result.attempts, "ARIN Bootstrap", "https://rdap-bootstrap.arin.net/bootstrap/ip/8.8.8.8", 302, "https://rdap.example/ip/8.8.8.8");
    try appendAttempt(&result.attempts, "ARIN Bootstrap", "https://rdap.example/ip/8.8.8.8", 200, null);

    var opts: qiz.options.Options = .{ .command = .rdap, .name = "8.8.8.8", .verbose = true };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.rdap_output.print(&out.writer, std.testing.allocator, &opts, &result);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "RDAP ip 8.8.8.8 -> HTTP 200 via ARIN Bootstrap, 12 ms") != null);
    try std.testing.expect(std.mem.find(u8, text, "Object: ip network") != null);
    try std.testing.expect(std.mem.find(u8, text, "Parent: NET-8-0-0-0-0") != null);
    try std.testing.expect(std.mem.find(u8, text, "IP version: v4") != null);
    try std.testing.expect(std.mem.find(u8, text, "Range: 8.8.8.0 - 8.8.8.255") != null);
    try std.testing.expect(std.mem.find(u8, text, "CIDR: 8.8.8.0/24") != null);
    try std.testing.expect(std.mem.find(u8, text, "DNSSEC: signed") != null);
    try std.testing.expect(std.mem.find(u8, text, "ns1.example.net") != null);
    try std.testing.expect(std.mem.find(u8, text, "registration") != null);
    try std.testing.expect(std.mem.find(u8, text, "Google LLC") != null);
    try std.testing.expect(std.mem.find(u8, text, "netops@example.com") != null);
    try std.testing.expect(std.mem.find(u8, text, "Terms of Use") != null);
    try std.testing.expect(std.mem.find(u8, text, "Second line.") != null);
    try std.testing.expect(std.mem.find(u8, text, "Privacy") != null);
    try std.testing.expect(std.mem.find(u8, text, "Lang: en") != null);
    try std.testing.expect(std.mem.find(u8, text, "Conformance: rdap_level_0") != null);
    try std.testing.expect(std.mem.find(u8, text, "Public IDs (1)") != null);
    try std.testing.expect(std.mem.find(u8, text, "Links (1)") != null);
    try std.testing.expect(std.mem.find(u8, text, "Navigation (2)") != null);
    try std.testing.expect(std.mem.find(u8, text, "-> https://rdap.example/ip/8.8.8.8") != null);
}

test "rdap default output omits verbose links" {
    var result = try makeResult("8.8.8.8", "ARIN Bootstrap", "https://rdap.example/ip/8.8.8.8", sample, 12);
    defer result.deinit(std.testing.allocator);

    var opts: qiz.options.Options = .{ .command = .rdap, .name = "8.8.8.8" };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.rdap_output.print(&out.writer, std.testing.allocator, &opts, &result);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "Links (1)") == null);
    try std.testing.expect(std.mem.find(u8, text, "Navigation") == null);
    try std.testing.expect(std.mem.find(u8, text, "Conformance:") == null);
    try std.testing.expect(std.mem.find(u8, text, "Public IDs") == null);
    try std.testing.expect(std.mem.find(u8, text, "Terms of Use") == null);
    try std.testing.expect(std.mem.find(u8, text, "Privacy") == null);
    try std.testing.expect(std.mem.find(u8, text, "Second line.") == null);
}

test "rdap json output formats original body" {
    var result = try makeResult("AS15169", "RDAP.org", "https://rdap.example/autnum/15169", "{\"objectClassName\":\"autnum\",\"handle\":\"AS15169\"}", 1);
    defer result.deinit(std.testing.allocator);

    var opts: qiz.options.Options = .{ .command = .rdap, .name = "AS15169", .output = .json, .json_requested = true };
    defer opts.deinit(std.testing.allocator);
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try qiz.rdap_output.print(&out.writer, std.testing.allocator, &opts, &result);
    const text = try out.toOwnedSlice();
    defer std.testing.allocator.free(text);

    try std.testing.expectEqualStrings("{\"objectClassName\":\"autnum\",\"handle\":\"AS15169\"}\n", text);
}

test "rdap json and human output reject a non json success body" {
    var result = try makeResult("AS15169", "RDAP.org", "https://rdap.example/autnum/15169", "upstream error", 1);
    defer result.deinit(std.testing.allocator);

    var json_opts: qiz.options.Options = .{ .command = .rdap, .name = "AS15169", .output = .json, .json_requested = true };
    defer json_opts.deinit(std.testing.allocator);
    var json_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_out.deinit();
    try std.testing.expectError(error.InvalidRdapJson, qiz.rdap_output.print(&json_out.writer, std.testing.allocator, &json_opts, &result));
    try std.testing.expectEqual(@as(usize, 0), json_out.written().len);

    var human_opts: qiz.options.Options = .{ .command = .rdap, .name = "AS15169" };
    defer human_opts.deinit(std.testing.allocator);
    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    try std.testing.expectError(error.InvalidRdapJson, qiz.rdap_output.print(&human_out.writer, std.testing.allocator, &human_opts, &result));
    try std.testing.expectEqual(@as(usize, 0), human_out.written().len);

    var invalid_json_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer invalid_json_err.deinit();
    try qiz.rdap_output.printFailure(&invalid_json_err.writer, &human_opts, error.InvalidRdapJson, .autnum, 200, &.{});
    try std.testing.expect(std.mem.find(u8, invalid_json_err.written(), "returned invalid JSON") != null);

    var idn_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer idn_err.deinit();
    try qiz.rdap_output.printFailure(&idn_err.writer, &human_opts, error.InvalidIdnName, .domain, 0, &.{});
    try std.testing.expect(std.mem.find(u8, idn_err.written(), "invalid internationalized domain name") != null);
}

test "rdap failure output explains 404, HTTP status, timeout, and verbose navigation" {
    var attempts: std.ArrayList(qiz.rdap.Attempt) = .empty;
    defer {
        for (attempts.items) |attempt| attempt.deinit(std.testing.allocator);
        attempts.deinit(std.testing.allocator);
    }
    try appendAttempt(&attempts, "RDAP.org", "https://rdap.org/domain/example.invalid", 404, null);

    var opts: qiz.options.Options = .{ .command = .rdap, .name = "example.invalid", .timeout_ms = 3000, .verbose = true };
    defer opts.deinit(std.testing.allocator);

    var not_found: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer not_found.deinit();
    try qiz.rdap_output.printFailure(&not_found.writer, &opts, error.RdapNotFound, .domain, 404, attempts.items);
    try std.testing.expect(std.mem.find(u8, not_found.written(), "RdapNotFound:") != null);
    try std.testing.expect(std.mem.find(u8, not_found.written(), "TLD may not publish RDAP") != null);
    try std.testing.expect(std.mem.find(u8, not_found.written(), "Navigation (1)") != null);

    var status_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer status_err.deinit();
    opts.verbose = false;
    try qiz.rdap_output.printFailure(&status_err.writer, &opts, error.RdapHttpStatus, .domain, 429, attempts.items);
    try std.testing.expect(std.mem.find(u8, status_err.written(), "HTTP 429") != null);
    try std.testing.expect(std.mem.find(u8, status_err.written(), "Navigation") == null);

    var timeout_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer timeout_err.deinit();
    try qiz.rdap_output.printFailure(&timeout_err.writer, &opts, error.Timeout, .domain, 0, attempts.items);
    try std.testing.expect(std.mem.find(u8, timeout_err.written(), "timed out after 3000 ms") != null);
    try std.testing.expect(std.mem.find(u8, timeout_err.written(), "--timeout") != null);

    var json_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_err.deinit();
    opts.output = .json;
    opts.verbose = true;
    try qiz.rdap_output.printJsonFailure(&json_err.writer, &opts, error.RdapNotFound, .domain, 404, attempts.items);
    try std.testing.expect(std.mem.endsWith(u8, json_err.written(), "\n"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, json_err.written(), "\n"));
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json_err.written(), .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("example.invalid", obj.get("target").?.object.get("value").?.string);
    try std.testing.expectEqualStrings("domain", obj.get("target").?.object.get("kind").?.string);
    try std.testing.expectEqual(@as(i64, 404), obj.get("status").?.integer);
    try std.testing.expectEqualStrings("RdapNotFound", obj.get("error").?.object.get("code").?.string);
    try std.testing.expectEqual(@as(usize, 1), obj.get("attempts").?.array.items.len);
}

fn makeResult(raw_target: []const u8, service: []const u8, final_url: []const u8, body: []const u8, elapsed_ms: u64) !qiz.rdap.Result {
    const target = try qiz.rdap.classify(std.testing.allocator, raw_target);
    errdefer target.deinit(std.testing.allocator);
    const url_copy = try std.testing.allocator.dupe(u8, final_url);
    errdefer std.testing.allocator.free(url_copy);
    const body_copy = try std.testing.allocator.dupe(u8, body);
    return .{
        .target = target,
        .service = service,
        .final_url = url_copy,
        .status = 200,
        .body = body_copy,
        .elapsed_ms = elapsed_ms,
        .attempts = .empty,
    };
}

fn appendAttempt(attempts: *std.ArrayList(qiz.rdap.Attempt), service: []const u8, url: []const u8, status: u16, location: ?[]const u8) !void {
    const url_copy = try std.testing.allocator.dupe(u8, url);
    errdefer std.testing.allocator.free(url_copy);
    const loc_copy = if (location) |loc| try std.testing.allocator.dupe(u8, loc) else null;
    errdefer if (loc_copy) |loc| std.testing.allocator.free(loc);
    try attempts.append(std.testing.allocator, .{
        .service = service,
        .url = url_copy,
        .status = status,
        .location = loc_copy,
    });
}
