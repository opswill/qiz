// CLI validation, check evaluation rules, and output formatting tests for qiz check.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

test "check cli accepts delegation options and rejects unsupported flags" {
    const a = std.testing.allocator;

    {
        var opts = try qiz.cli.parse(a, &.{ "check", "example.com", "--root", "198.41.0.4", "--parent", "192.5.6.30:53", "--max-queries=200", "--no-tcp-check", "--no-edns-check", "--json" });
        defer opts.deinit(a);
        try qiz.validate.options(&opts);
        try std.testing.expectEqual(qiz.options.Command.check, opts.command);
        try std.testing.expectEqual(@as(u32, 200), opts.max_queries);
        try std.testing.expect(!opts.check_tcp);
        try std.testing.expect(!opts.check_edns);
        try std.testing.expectEqual(@as(usize, 1), opts.trace_roots.items.len);
        try std.testing.expectEqual(@as(usize, 1), opts.check_parents.items.len);
    }

    try std.testing.expectError(error.TooManyPositionals, qiz.cli.parse(a, &.{ "check", "example.com", "A" }));

    const forbidden = [_]struct { args: []const []const u8, err: anyerror }{
        .{ .args = &.{ "check", "@1.1.1.1", "example.com" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "check", "example.com", "--tcp" }, .err = error.ProtocolConflict },
        .{ .args = &.{ "check", "example.com", "-t", "AAAA" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "check", "example.com", "--short" }, .err = error.OutputConflict },
        .{ .args = &.{ "check", "example.com", "-V" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "check", "example.com", "--max-queries=0" }, .err = error.InvalidCount },
        .{ .args = &.{ "check", "example.com", "--parent", "127.0.0.1", "-6" }, .err = error.AddressFamilyConflict },
        .{ .args = &.{ "check", "example.com", "--bind", "127.0.0.1", "--parent", "2001:db8::1" }, .err = error.AddressFamilyConflict },
        .{ .args = &.{ "check", "example.com", "--bind", "127.0.0.1", "--root", "2001:db8::1" }, .err = error.AddressFamilyConflict },
        .{ .args = &.{ "check", "example.com", "--doh-path", "/dns-query" }, .err = error.ProtocolConflict },
        .{ .args = &.{ "@1.1.1.1", "example.com", "--parent", "192.5.6.30" }, .err = error.UnsupportedFeature },
        .{ .args = &.{ "diff", "@1.1.1.1", "@8.8.8.8", "example.com", "--no-tcp-check" }, .err = error.UnsupportedFeature },
    };
    for (forbidden) |tc| {
        var opts = try qiz.cli.parse(a, tc.args);
        defer opts.deinit(a);
        try std.testing.expectError(tc.err, qiz.validate.options(&opts));
    }
}

test "check evaluation passes healthy delegation and exits 0 on warn-only" {
    const a = std.testing.allocator;

    // Healthy 2-NS delegation -> PASS, exit 0.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "example.com"),
            .parent_zone = try a.dupe(u8, "com"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.example.com"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.example.com"));
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.example.com"), .ip = try a.dupe(u8, "192.0.2.1"), .family = 4 });
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns2.example.com"), .ip = try a.dupe(u8, "192.0.2.2"), .family = 4 });

        for ([_][2][]const u8{
            .{ "ns1.example.com", "192.0.2.1" },
            .{ "ns2.example.com", "192.0.2.2" },
        }) |pair| {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, pair[0]),
                .ip = try a.dupe(u8, pair[1]),
                .from_glue = true,
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = 2026122001,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.example.com"));
            try p.child_ns.append(a, try a.dupe(u8, "ns2.example.com"));
            p.glue_ipv4_checked = true;
            p.glue_ipv6_checked = true;
            try p.authoritative_glue_ips.append(a, try a.dupe(u8, pair[1]));
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.pass, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());

        var json_out: std.Io.Writer.Allocating = .init(a);
        defer json_out.deinit();
        var opts: qiz.options.Options = .{ .command = .check, .output = .json, .json_requested = true };
        try qiz.check_output.print(&json_out.writer, &opts, &res);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, json_out.written(), .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("pass", parsed.value.object.get("check").?.object.get("status").?.string);
    }

    // Single NS (insufficient redundancy) -> WARN, exit 0.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "single.example"),
            .parent_zone = try a.dupe(u8, "example"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.external.test"));
        var p: qiz.check_types.NsProbeResult = .{
            .ns_name = try a.dupe(u8, "ns1.external.test"),
            .ip = try a.dupe(u8, "198.51.100.1"),
            .reachable = true,
            .aa = true,
            .rcode = 0,
            .soa_serial = 100,
            .tcp_ok = true,
            .edns_ok = true,
        };
        try p.child_ns.append(a, try a.dupe(u8, "ns1.external.test"));
        try res.probes.append(a, p);

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.warn, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
    }
}

test "check evaluation flags lame delegation, glue mismatch, and TCP failure as FAIL" {
    const a = std.testing.allocator;
    var res: qiz.check_types.CheckResult = .{
        .zone = try a.dupe(u8, "broken.example"),
        .parent_zone = try a.dupe(u8, "example"),
    };
    defer res.deinit(a);
    try res.parent_ns.append(a, try a.dupe(u8, "ns1.broken.example"));
    try res.parent_ns.append(a, try a.dupe(u8, "ns2.broken.example"));
    try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.broken.example"), .ip = try a.dupe(u8, "192.0.2.10"), .family = 4 });
    try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns2.broken.example"), .ip = try a.dupe(u8, "192.0.2.20"), .family = 4 });

    // Probe 1: authoritative but glue IP differs and serial=10.
    {
        var p: qiz.check_types.NsProbeResult = .{
            .ns_name = try a.dupe(u8, "ns1.broken.example"),
            .ip = try a.dupe(u8, "192.0.2.10"),
            .from_glue = true,
            .reachable = true,
            .aa = true,
            .rcode = 0,
            .soa_serial = 10,
            .tcp_ok = true,
            .edns_ok = true,
        };
        try p.child_ns.append(a, try a.dupe(u8, "ns1.broken.example"));
        try p.child_ns.append(a, try a.dupe(u8, "ns2.broken.example"));
        p.glue_ipv4_checked = true;
        try p.authoritative_glue_ips.append(a, try a.dupe(u8, "192.0.2.99"));
        try res.probes.append(a, p);
    }
    // Probe 2: lame (AA=0) and TCP failed.
    {
        const p: qiz.check_types.NsProbeResult = .{
            .ns_name = try a.dupe(u8, "ns2.broken.example"),
            .ip = try a.dupe(u8, "192.0.2.20"),
            .from_glue = true,
            .reachable = true,
            .aa = false,
            .rcode = 0,
            .soa_serial = 20,
            .tcp_ok = false,
            .tcp_err = "ConnectionRefused",
            .edns_ok = true,
        };
        try res.probes.append(a, p);
    }

    try qiz.check_query.evaluateChecks(a, &res);
    try std.testing.expectEqual(qiz.check_types.CheckStatus.fail, res.status);
    try std.testing.expectEqual(@as(u8, 1), res.exitCode());

    var found_authority_fail = false;
    var found_glue_fail = false;
    var found_tcp_fail = false;
    for (res.checks.items) |item| {
        if (std.mem.eql(u8, item.id, "ns_authority") and item.status == .fail) found_authority_fail = true;
        if (std.mem.eql(u8, item.id, "glue_consistency") and item.status == .fail) found_glue_fail = true;
        if (std.mem.eql(u8, item.id, "tcp_connectivity") and item.status == .fail) found_tcp_fail = true;
    }
    try std.testing.expect(found_authority_fail);
    try std.testing.expect(found_glue_fail);
    try std.testing.expect(found_tcp_fail);
}

test "check evaluation warns on SOA serial divergence and IPv6-only missing family addresses" {
    const a = std.testing.allocator;

    // Different SOA serials across healthy authoritative NS -> WARN, exit 0.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "multi.example"),
            .parent_zone = try a.dupe(u8, "example"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.vendor-a.test"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.vendor-b.test"));

        for ([_]struct { ns: []const u8, ip: []const u8, serial: u32 }{
            .{ .ns = "ns1.vendor-a.test", .ip = "198.51.100.1", .serial = 2026010101 },
            .{ .ns = "ns2.vendor-b.test", .ip = "198.51.100.2", .serial = 2026010102 },
        }) |item| {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, item.ns),
                .ip = try a.dupe(u8, item.ip),
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = item.serial,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.vendor-a.test"));
            try p.child_ns.append(a, try a.dupe(u8, "ns2.vendor-b.test"));
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.warn, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
    }

    // IPv6-only mode where some in-bailiwick NS only have IPv4 glue -> no false glue FAIL.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "dual.example"),
            .parent_zone = try a.dupe(u8, "example"),
            .address_family = .ipv6,
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.dual.example"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.dual.example"));
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.dual.example"), .ip = try a.dupe(u8, "2001:db8::1"), .family = 6 });
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.dual.example"), .ip = try a.dupe(u8, "192.0.2.1"), .family = 4 });
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns2.dual.example"), .ip = try a.dupe(u8, "192.0.2.2"), .family = 4 });

        {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, "ns1.dual.example"),
                .ip = try a.dupe(u8, "2001:db8::1"),
                .family = 6,
                .from_glue = true,
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = 1,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.dual.example"));
            try p.child_ns.append(a, try a.dupe(u8, "ns2.dual.example"));
            p.glue_ipv6_checked = true;
            try p.authoritative_glue_ips.append(a, try a.dupe(u8, "2001:db8::1"));
            try res.probes.append(a, p);
        }
        {
            const p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, "ns2.dual.example"),
                .ip = try a.dupe(u8, ""),
                .family = 6,
                .err_name = "NoAddressForFamily",
            };
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.warn, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
    }
}

test "check evaluation detects deleted authoritative glue, parent glue omissions, and deduplicates NS mismatches" {
    const a = std.testing.allocator;

    // 1. Authoritative zone deleted A record for in-bailiwick NS (glue_checked=true, empty ips) -> FAIL.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "deleted-glue.example"),
            .parent_zone = try a.dupe(u8, "example"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.deleted-glue.example"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.deleted-glue.example"));
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.deleted-glue.example"), .ip = try a.dupe(u8, "192.0.2.1"), .family = 4 });
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns2.deleted-glue.example"), .ip = try a.dupe(u8, "192.0.2.2"), .family = 4 });

        for ([_][2][]const u8{
            .{ "ns1.deleted-glue.example", "192.0.2.1" },
            .{ "ns2.deleted-glue.example", "192.0.2.2" },
        }) |pair| {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, pair[0]),
                .ip = try a.dupe(u8, pair[1]),
                .from_glue = true,
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = 1,
                .glue_ipv4_checked = true,
                .glue_ipv6_checked = true,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.deleted-glue.example"));
            try p.child_ns.append(a, try a.dupe(u8, "ns2.deleted-glue.example"));
            // ns1 has no authoritative A record (deleted); ns2 matches.
            if (std.mem.eql(u8, pair[0], "ns2.deleted-glue.example")) {
                try p.authoritative_glue_ips.append(a, try a.dupe(u8, pair[1]));
            }
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.fail, res.status);
        var found_glue_fail = false;
        for (res.checks.items) |item| {
            if (std.mem.eql(u8, item.id, "glue_consistency") and item.status == .fail) found_glue_fail = true;
        }
        try std.testing.expect(found_glue_fail);
    }

    // 2. Child authoritative zone has extra IP not present in parent glue -> WARN (exit 0).
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "extra-glue.example"),
            .parent_zone = try a.dupe(u8, "example"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.extra-glue.example"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.extra-glue.example"));
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns1.extra-glue.example"), .ip = try a.dupe(u8, "192.0.2.1"), .family = 4 });
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, "ns2.extra-glue.example"), .ip = try a.dupe(u8, "192.0.2.2"), .family = 4 });

        for ([_][2][]const u8{
            .{ "ns1.extra-glue.example", "192.0.2.1" },
            .{ "ns2.extra-glue.example", "192.0.2.2" },
        }) |pair| {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, pair[0]),
                .ip = try a.dupe(u8, pair[1]),
                .from_glue = true,
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = 1,
                .glue_ipv4_checked = true,
                .glue_ipv6_checked = true,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.extra-glue.example"));
            try p.child_ns.append(a, try a.dupe(u8, "ns2.extra-glue.example"));
            try p.authoritative_glue_ips.append(a, try a.dupe(u8, pair[1]));
            if (std.mem.eql(u8, pair[0], "ns1.extra-glue.example")) {
                try p.authoritative_glue_ips.append(a, try a.dupe(u8, "192.0.2.99"));
            }
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        try std.testing.expectEqual(qiz.check_types.CheckStatus.warn, res.status);
        try std.testing.expectEqual(@as(u8, 0), res.exitCode());
        var found_glue_warn = false;
        for (res.checks.items) |item| {
            if (std.mem.eql(u8, item.id, "glue_consistency") and item.status == .warn) found_glue_warn = true;
        }
        try std.testing.expect(found_glue_warn);
    }

    // 3. Missing child NS across multiple probes is deduplicated to 1 missing NS.
    {
        var res: qiz.check_types.CheckResult = .{
            .zone = try a.dupe(u8, "dedup.example"),
            .parent_zone = try a.dupe(u8, "example"),
        };
        defer res.deinit(a);
        try res.parent_ns.append(a, try a.dupe(u8, "ns1.ext.test"));
        try res.parent_ns.append(a, try a.dupe(u8, "ns2.ext.test"));

        for ([_][2][]const u8{
            .{ "ns1.ext.test", "198.51.100.1" },
            .{ "ns1.ext.test", "2001:db8::1" },
            .{ "ns2.ext.test", "198.51.100.2" },
        }) |pair| {
            var p: qiz.check_types.NsProbeResult = .{
                .ns_name = try a.dupe(u8, pair[0]),
                .ip = try a.dupe(u8, pair[1]),
                .reachable = true,
                .aa = true,
                .rcode = 0,
                .soa_serial = 1,
                .tcp_ok = true,
                .edns_ok = true,
            };
            try p.child_ns.append(a, try a.dupe(u8, "ns1.ext.test"));
            try res.probes.append(a, p);
        }

        try qiz.check_query.evaluateChecks(a, &res);
        var found = false;
        for (res.checks.items) |item| {
            if (std.mem.eql(u8, item.id, "ns_consistency")) {
                found = true;
                try std.testing.expectEqual(qiz.check_types.CheckStatus.fail, item.status);
                try std.testing.expect(std.mem.find(u8, item.message, "(1 missing)") != null);
            }
        }
        try std.testing.expect(found);
    }
}

test "glue does not claim agreement or disagreement for untested address families" {
    const a = std.testing.allocator;
    for ([_]bool{ false, true }) |tested_v4| {
        var res: qiz.check_types.CheckResult = .{ .zone = try a.dupe(u8, "example") };
        defer res.deinit(a);
        const ns = "ns.example";
        try res.parent_ns.append(a, try a.dupe(u8, ns));
        try res.parent_glue.append(a, .{ .ns_name = try a.dupe(u8, ns), .ip = try a.dupe(u8, "2001:db8::1"), .family = 6 });
        try res.probes.append(a, .{ .ns_name = try a.dupe(u8, ns), .ip = try a.dupe(u8, "2001:db8::1"), .family = 6, .reachable = true, .aa = true, .glue_ipv4_checked = tested_v4 });
        try qiz.check_query.evaluateChecks(a, &res);
        for (res.checks.items) |c| {
            if (!std.mem.eql(u8, c.id, "glue_consistency")) continue;
            try std.testing.expectEqual(qiz.check_types.CheckStatus.warn, c.status);
            break;
        } else return error.MissingGlueCheck;
    }
}

test "check derives the direct probe family from bind without changing caller options" {
    const a = std.testing.allocator;
    var srv: fake_dns.FakeUdpDns = .{};
    try srv.init();
    defer srv.deinit();
    const parent = try a.print("127.0.0.1:{d}", .{srv.port});
    defer a.free(parent);
    var opts = try qiz.cli.parse(a, &.{ "check", "x.test", "--parent", parent, "--bind=127.0.0.1", "--max-queries=1" });
    defer opts.deinit(a);
    try qiz.validate.options(&opts);
    var result = try qiz.check_query.run(std.testing.io, a, &opts);
    defer result.deinit(a);
    try std.testing.expectEqual(qiz.options.AddressFamily.ipv4, result.address_family);
    try std.testing.expectEqual(qiz.options.AddressFamily.any, opts.address_family);
}
