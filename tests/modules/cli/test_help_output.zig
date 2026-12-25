// Command-scoped CLI help output contract tests.
const std = @import("std");
const qiz = @import("qiz");

test "help long alias is not supported" {
    try std.testing.expectError(error.UnknownOption, qiz.cli.parse(std.testing.allocator, &.{"--help-long"}));
}

test "default help describes query and navigates to commands" {
    const text = try appHelp(&.{"--help"});
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz [@server] --file <path>") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz trace -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz whois -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz bench -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "Other commands:").? < std.mem.find(u8, text, "Target:").?);
    try std.testing.expect(std.mem.find(u8, text, "name that matches a command") != null);
    try std.testing.expect(std.mem.find(u8, text, "--count, --duration, --concurrency") != null);
    try std.testing.expect(std.mem.find(u8, text, "--tls-server-name") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server, --server <server>            DNS server (single server; defaults to system resolver)") != null);
    try std.testing.expect(std.mem.find(u8, text, "<scheme>://host[:port][/path][#opts]") != null);
    try std.testing.expect(std.mem.find(u8, text, "e.g. @tls://1.1.1.1, @https://dns.google/dns-query#http2") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server URI schemes select transport automatically: udp/tcp://, tls:// (DoT), https:// (DoH), quic:// (DoQ).") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-proxy") == null);
    try std.testing.expect(std.mem.find(u8, text, "DoH only (implies --doh):") != null);
    try std.testing.expect(std.mem.find(u8, text, "--doh-header <name:value>             Custom HTTP header; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "-s, --short                           Answer RDATA only") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-short") == null);
    try std.testing.expect(std.mem.find(u8, text, "-j, --json") != null);
    try std.testing.expect(std.mem.find(u8, text, "--edns-option <code[:hex]>            Raw EDNS option; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "--http-version <1.1|2|3>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-r, --reverse <ip>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-4, --ipv4") != null);
    try std.testing.expect(std.mem.find(u8, text, "-6, --ipv6") != null);
    try std.testing.expect(std.mem.find(u8, text, "--dnssec                              Set EDNS DO bit") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-dnssec") == null);
    try std.testing.expect(std.mem.find(u8, text, "--concurrency <n>") == null);
    try std.testing.expect(std.mem.find(u8, text, "+short") == null);
    try std.testing.expect(std.mem.find(u8, text, "+trace") == null);
}

test "trace help is scoped to iterative queries" {
    const text = try appHelp(&.{ "trace", "-h" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz trace <name>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-R, --root <server>                   Custom root (<ip|host>[:port]); repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "--edns-option") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "-j, --json                            Structured delegation chain in JSON") != null);
    try std.testing.expect(std.mem.find(u8, text, "--max-queries") != null);
    try std.testing.expect(std.mem.find(u8, text, "-P, --protocol <udp|tcp>") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-rd, --dnssec") != null);
    try std.testing.expect(std.mem.find(u8, text, "RD=0") != null);
    try std.testing.expect(std.mem.find(u8, text, "DO=1 (request DNSSEC records) is fixed with EDNS") != null);
    try std.testing.expect(std.mem.find(u8, text, "does not validate a DNSSEC chain") != null);
    try std.testing.expect(std.mem.find(u8, text, "--rdap-base <https-url>") == null);
    try std.testing.expect(std.mem.find(u8, text, "--concurrency <n>") == null);
}

test "whois help is scoped to RDAP" {
    const text = try appHelp(&.{ "whois", "--help" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz whois <ip|cidr|asn|domain>") != null);
    try std.testing.expect(std.mem.find(u8, text, "--rdap-base <https-url>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Network timeout, default 3000") != null);
    try std.testing.expect(std.mem.find(u8, text, "--proxy") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-proxy") == null);
    try std.testing.expect(std.mem.find(u8, text, "--doh-method <post|get>") == null);
}

test "bench help lists workload and shared option groups" {
    const text = try appHelp(&.{ "bench", "-h" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz bench [@server]") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server, --server <server>, -p/--port <n>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-t, --type <type>                     Query type, default A; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "-C, --concurrency <n>") != null);
    try std.testing.expect(std.mem.find(u8, text, "--fail <condition>") != null);
    try std.testing.expect(std.mem.find(u8, text, "repeatable or comma-separated") != null);
    try std.testing.expect(std.mem.find(u8, text, "-c, --count <n>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-d, --duration <n><ms|s|m|h>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Default auto-sized from concurrency") != null);
    try std.testing.expect(std.mem.find(u8, text, "-P, --protocol <udp|tcp|dot|doh|doq>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Typed file lines conflict with --type") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server accepts URI schemes (udp/tcp/tls/https/quic://)") != null);
    try std.testing.expect(std.mem.find(u8, text, "DoH defaults to HTTP/1.1") != null);
    try std.testing.expect(std.mem.find(u8, text, "Run qiz -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "--server-strategy <") == null);
    try std.testing.expect(std.mem.find(u8, text, "--rdap-base <https-url>") == null);
}

test "validation and parse errors report actionable reason and command help" {
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();

        try std.testing.expectError(error.UnsupportedFeature, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "trace", "example.com", "--no-rd" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "UnsupportedFeature:") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "RD=0") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "see 'qiz trace -h'") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();

        try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "--bogus-flag", "example.com" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "UnknownOption: unrecognized option '--bogus-flag'") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "see 'qiz -h'") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();

        try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "@1.1.1.1", "example.com", "--udp", "--insecure" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "ProtocolConflict: TLS options") != null);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "see 'qiz -h'") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();

        try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "--protocol", "bogus", "example.com" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "UnknownProtocol: unknown protocol 'bogus'") != null);
    }
}

fn appHelp(args: []const []const u8) ![]u8 {
    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();
    try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, args, &stdout.writer, &stderr.writer));
    return stdout.toOwnedSlice();
}
