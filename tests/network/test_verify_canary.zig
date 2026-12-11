// Public network canary tests for `qiz verify` across SECURE, BOGUS, NXDOMAIN, and encrypted transports.
const std = @import("std");
const canary = @import("support/canary.zig");

const Candidate = canary.Candidate;

const VerifyJsonExpect = struct {
    status: []const u8,
    rcode: ?[]const u8 = null,
    min_chain: usize = 1,
    min_answers: usize = 0,
};

fn expectVerifyJson(expected: VerifyJsonExpect, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, canary.allocator, stdout, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ExpectedJsonObject;
    const root = parsed.value.object;
    if ((try canary.requireInt(root, "schema_version")) != 1) return error.UnexpectedSchemaVersion;

    const status = try canary.requireString(root, "status");
    if (!std.mem.eql(u8, status, expected.status)) return error.UnexpectedVerifyStatus;

    if (expected.rcode) |want_rcode| {
        const response = try canary.requireObject(root, "response");
        const rcode = try canary.requireString(response, "rcode");
        if (!std.mem.eql(u8, rcode, want_rcode)) return error.UnexpectedRcode;
    }

    const validation = try canary.requireObject(root, "validation");
    const chain = try canary.requireArray(validation, "chain");
    if (chain.items.len < expected.min_chain) return error.EmptyTrustChain;

    const answers = try canary.requireArray(root, "answer");
    if (answers.items.len < expected.min_answers) return error.TooFewAnswers;
}

test "network verify cloudflare.com A via DoH returns SECURE" {
    const candidates = [_]Candidate{
        .{ .label = "verify-secure-doh-1111", .args = &.{ "verify", "@https://1.1.1.1/dns-query", "cloudflare.com", "A", "--json" } },
        .{ .label = "verify-secure-doh-8888", .args = &.{ "verify", "@https://8.8.8.8/dns-query", "cloudflare.com", "A", "--json" } },
        .{ .label = "verify-secure-doh-9999", .args = &.{ "verify", "@https://9.9.9.9/dns-query", "cloudflare.com", "A", "--json" } },
    };
    try canary.runCandidates("verify-secure-doh", &candidates, VerifyJsonExpect{
        .status = "SECURE",
        .rcode = "NOERROR",
        .min_chain = 2,
        .min_answers = 1,
    }, expectVerifyJson);
}

test "network verify dnssec-failed.org A via DoT returns BOGUS" {
    const candidates = [_]Candidate{
        .{ .label = "verify-bogus-dot-1111", .args = &.{ "verify", "@tls://1.1.1.1", "dnssec-failed.org", "A", "--json" }, .expected_exit = 1 },
        .{ .label = "verify-bogus-dot-8888", .args = &.{ "verify", "@tls://8.8.8.8", "dnssec-failed.org", "A", "--json" }, .expected_exit = 1 },
        .{ .label = "verify-bogus-dot-9999", .args = &.{ "verify", "@tls://9.9.9.9", "dnssec-failed.org", "A", "--json" }, .expected_exit = 1 },
    };
    try canary.runCandidates("verify-bogus-dot", &candidates, VerifyJsonExpect{
        .status = "BOGUS",
        .min_chain = 1,
    }, expectVerifyJson);
}

test "network verify nonexistent.isc.org A via DoH returns SECURE NXDOMAIN" {
    const candidates = [_]Candidate{
        .{ .label = "verify-nxdomain-doh-1111", .args = &.{ "verify", "@https://1.1.1.1/dns-query", "nonexistent-qiz-verify-canary.isc.org", "A", "--json" } },
        .{ .label = "verify-nxdomain-doh-8888", .args = &.{ "verify", "@https://8.8.8.8/dns-query", "nonexistent-qiz-verify-canary.isc.org", "A", "--json" } },
        .{ .label = "verify-nxdomain-doh-9999", .args = &.{ "verify", "@https://9.9.9.9/dns-query", "nonexistent-qiz-verify-canary.isc.org", "A", "--json" } },
    };
    try canary.runCandidates("verify-nxdomain-doh", &candidates, VerifyJsonExpect{
        .status = "SECURE",
        .rcode = "NXDOMAIN",
        .min_chain = 2,
    }, expectVerifyJson);
}

test "network verify unsigned domain via DoH returns INSECURE" {
    const candidates = [_]Candidate{
        .{ .label = "verify-insecure-doh-1111", .args = &.{ "verify", "@https://1.1.1.1/dns-query", "baidu.com", "A", "--json" } },
        .{ .label = "verify-insecure-doh-8888", .args = &.{ "verify", "@https://8.8.8.8/dns-query", "baidu.com", "A", "--json" } },
        .{ .label = "verify-insecure-doh-9999", .args = &.{ "verify", "@https://9.9.9.9/dns-query", "baidu.com", "A", "--json" } },
    };
    try canary.runCandidates("verify-insecure-doh", &candidates, VerifyJsonExpect{
        .status = "INSECURE",
        .min_chain = 2,
    }, expectVerifyJson);
}
