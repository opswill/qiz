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
    try std.testing.expect(std.mem.find(u8, text, "qiz <command> [options]") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz trace -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz whois -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "qiz bench -h") != null);
    try std.testing.expect(std.mem.find(u8, text, "Examples:") != null);
    try std.testing.expect(std.mem.find(u8, text, "Commands:").? < std.mem.find(u8, text, "Target:").?);
    try std.testing.expect(std.mem.find(u8, text, "name that matches a command") != null);
    try std.testing.expect(std.mem.find(u8, text, "subcommand-specific options for diff, check, verify, trace, whois") != null);
    try std.testing.expect(std.mem.find(u8, text, "--tls-server-name") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server, --server <server>            DNS server (single server; UDP/TCP default to system") != null);
    try std.testing.expect(std.mem.find(u8, text, "DoT/DoH/DoQ require explicit @server") != null);
    try std.testing.expect(std.mem.find(u8, text, "<scheme>://host[:port][/path][#opts]") != null);
    try std.testing.expect(std.mem.find(u8, text, "e.g. @tls://1.1.1.1, @https://dns.google/dns-query#http2") != null);
    try std.testing.expect(std.mem.find(u8, text, "#opts (#<opt>[=<val>][&...], scheme:// only, %XX):") != null);
    try std.testing.expect(std.mem.find(u8, text, "flags: insecure, http1, http2, http3") != null);
    try std.testing.expect(std.mem.find(u8, text, "Reverse PTR lookup (excludes positional name/type/class") != null);
    try std.testing.expect(std.mem.find(u8, text, "Skipped for FQDN (trailing '.') and -r/--reverse") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server URI schemes select transport automatically:") != null);
    try std.testing.expect(std.mem.find(u8, text, "default: ALPN h2, http/1.1") != null);
    try std.testing.expect(std.mem.find(u8, text, "--proxy <socks5://[u:p@]host:port>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Exit codes:") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-proxy") == null);
    try std.testing.expect(std.mem.find(u8, text, "DoH only (implies --doh when no protocol/scheme is set):") != null);
    try std.testing.expect(std.mem.find(u8, text, "--cookie[=hex]                        DNS Cookie (no value=auto; =<16|32..80 hex>)") != null);
    try std.testing.expect(std.mem.find(u8, text, "--doh-header <name:value>             Custom HTTP header; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "-s, --short                           Answer RDATA only") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-short") == null);
    try std.testing.expect(std.mem.find(u8, text, "-j, --json") != null);
    try std.testing.expect(std.mem.find(u8, text, "Full DNS/transport details and wire hex") != null);
    try std.testing.expect(std.mem.find(u8, text, "With --json, adds diagnostics") != null);
    try std.testing.expect(std.mem.find(u8, text, "--edns-option <code[:hex]>            Raw EDNS option; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "--http-version <1.1|2|3>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-r, --reverse <ip>                    Reverse PTR lookup (excludes positional name/type/class") != null);
    try std.testing.expect(std.mem.find(u8, text, "-4, --ipv4") != null);
    try std.testing.expect(std.mem.find(u8, text, "-6, --ipv6") != null);
    try std.testing.expect(std.mem.find(u8, text, "--dnssec                              Set EDNS DO bit") != null);
    try std.testing.expect(std.mem.find(u8, text, "--padding <n>                         Fixed EDNS padding length in bytes") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-dnssec") == null);
    try std.testing.expect(std.mem.find(u8, text, "--concurrency <n>") == null);
    try std.testing.expect(std.mem.find(u8, text, "+short") == null);
    try std.testing.expect(std.mem.find(u8, text, "+trace") == null);
}

test "trace help is scoped to iterative queries" {
    const text = try appHelp(&.{ "trace", "-h" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz trace <name>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-R, --root <server>                   Custom root (<ip|host>[:port], [ipv6]:port); repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "--edns-option") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "-j, --json                            Structured delegation chain in JSON") != null);
    try std.testing.expect(std.mem.find(u8, text, "With --json, adds bootstrap servers and hop timing") != null);
    try std.testing.expect(std.mem.find(u8, text, "--max-queries") != null);
    try std.testing.expect(std.mem.find(u8, text, "-P, --protocol <udp|tcp>              Select transport (UDP or TCP only; default: udp)") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-rd, --dnssec") != null);
    try std.testing.expect(std.mem.find(u8, text, "RD=0") != null);
    try std.testing.expect(std.mem.find(u8, text, "DO=1 (request DNSSEC records) is fixed with EDNS") != null);
    try std.testing.expect(std.mem.find(u8, text, "system resolver (RD=1)") != null);
    try std.testing.expect(std.mem.find(u8, text, "omit a non-loopback --bind") != null);
    try std.testing.expect(std.mem.find(u8, text, "does not validate a DNSSEC chain") != null);
    try std.testing.expect(std.mem.find(u8, text, "--rdap-base <https-url>") == null);
    try std.testing.expect(std.mem.find(u8, text, "--concurrency <n>") == null);
}

test "whois help is scoped to RDAP" {
    const text = try appHelp(&.{ "whois", "--help" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz whois <ip|cidr|asn|domain>") != null);
    try std.testing.expect(std.mem.find(u8, text, "--rdap-base <https-url>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Network timeout per endpoint, default 3s") != null);
    try std.testing.expect(std.mem.find(u8, text, "Raw RDAP JSON document") != null);
    try std.testing.expect(std.mem.find(u8, text, "--proxy") != null);
    try std.testing.expect(std.mem.find(u8, text, "--no-proxy") == null);
    try std.testing.expect(std.mem.find(u8, text, "--doh-method <post|get>") == null);
}

test "bench help lists workload and shared option groups" {
    const text = try appHelp(&.{ "bench", "-h" });
    defer std.testing.allocator.free(text);

    try std.testing.expect(std.mem.find(u8, text, "qiz bench [@server]") != null);
    try std.testing.expect(std.mem.find(u8, text, "@server, --server, -p/--port, --no-idn") != null);
    try std.testing.expect(std.mem.find(u8, text, "-r, --reverse <ip>                    Reverse PTR lookup (excludes positional name/type/class") != null);
    try std.testing.expect(std.mem.find(u8, text, "-t, --type <type>                     Query type, default A; repeatable") != null);
    try std.testing.expect(std.mem.find(u8, text, "may be repeated") == null);
    try std.testing.expect(std.mem.find(u8, text, "-C, --concurrency <n>") != null);
    try std.testing.expect(std.mem.find(u8, text, "--fail <condition>") != null);
    try std.testing.expect(std.mem.find(u8, text, "repeatable or comma-separated") != null);
    try std.testing.expect(std.mem.find(u8, text, "-f, --file <path>                     Query file or '-' for stdin (lines: name [type] [class];") != null);
    try std.testing.expect(std.mem.find(u8, text, "-c, --count <n>") != null);
    try std.testing.expect(std.mem.find(u8, text, "-d, --duration <n><ms|s|m|h>") != null);
    try std.testing.expect(std.mem.find(u8, text, "Default auto-sized from concurrency") != null);
    try std.testing.expect(std.mem.find(u8, text, "-P/--protocol <udp|tcp|dot|doh|doq>") != null);
    try std.testing.expect(std.mem.find(u8, text, "typed file lines conflict with --type") != null);
    try std.testing.expect(std.mem.find(u8, text, "URI schemes (udp/tcp/tls/https/quic://) and #opts overrides are supported on @server.") != null);
    try std.testing.expect(std.mem.find(u8, text, "DoH negotiates HTTP/2 or HTTP/1.1 via ALPN by default;") != null);
    try std.testing.expect(std.mem.find(u8, text, "Using --bind with an explicit port requires --connections 1 (or default with --concurrency 1).") != null);
    try std.testing.expect(std.mem.find(u8, text, "Warmup count or duration (<n><ms|s|m|h>) before stats") != null);
    try std.testing.expect(std.mem.find(u8, text, "Excluded from --count/--duration and stats") != null);
    try std.testing.expect(std.mem.find(u8, text, "--random-label <1..63>") != null);
    try std.testing.expect(std.mem.find(u8, text, "requires --file-mode random") != null);
    try std.testing.expect(std.mem.find(u8, text, "-v, --verbose") != null);
    try std.testing.expect(std.mem.find(u8, text, "validation (malformed") != null);
    try std.testing.expect(std.mem.find(u8, text, "DNS response), all/any") != null);
    try std.testing.expect(std.mem.find(u8, text, "130  Interrupted") != null);
    try std.testing.expect(std.mem.find(u8, text, "Not supported: -s/--short, -V/--version, --proxy,") != null);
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

test "all command helps include Exit codes and keep line width within 100 columns" {
    const cases = [_][]const []const u8{
        &.{"-h"},
        &.{ "diff", "-h" },
        &.{ "check", "-h" },
        &.{ "verify", "-h" },
        &.{ "trace", "-h" },
        &.{ "whois", "-h" },
        &.{ "bench", "-h" },
    };
    for (cases) |argv| {
        const text = try appHelp(argv);
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "Examples:") != null);
        try std.testing.expect(std.mem.find(u8, text, "Exit codes:") != null);
        var lines = std.mem.splitScalar(u8, text, '\n');
        var in_examples = false;
        while (lines.next()) |line| {
            try std.testing.expect(line.len <= 100);
            if (std.mem.eql(u8, line, "Examples:")) {
                in_examples = true;
                continue;
            }
            if (in_examples) {
                if (line.len == 0) {
                    in_examples = false;
                } else {
                    try std.testing.expect(std.mem.startsWith(u8, line, "  qiz "));
                    try std.testing.expect(std.mem.find(u8, line[2..], "  ") != null);
                }
            }
        }
    }
    {
        const text = try appHelp(&.{ "diff", "-h" });
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "--bind, --proxy,") != null);
        try std.testing.expect(std.mem.find(u8, text, "With --json, adds diagnostics per server") != null);
    }
    {
        const text = try appHelp(&.{ "verify", "-h" });
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "(+|-)<n><s|m|h|d>") != null);
        try std.testing.expect(std.mem.find(u8, text, "qiz verify -i [-R <server>] -r <ip> [options]") != null);
        try std.testing.expect(std.mem.find(u8, text, "Requires --trust-anchor or --trust-anchor-file") != null);
        try std.testing.expect(std.mem.find(u8, text, "anchors match longest suffix (no fallback)") != null);
        try std.testing.expect(std.mem.find(u8, text, "With --json, adds queries array") != null);
    }
    {
        const text = try appHelp(&.{ "check", "-h" });
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "--no-tcp-fallback") != null);
        try std.testing.expect(std.mem.find(u8, text, "Run qiz -h for network and runtime argument details.") != null);
    }
    for ([_][]const []const u8{ &.{ "diff", "-h" }, &.{ "verify", "-h" }, &.{ "trace", "-h" } }) |argv| {
        const text = try appHelp(argv);
        defer std.testing.allocator.free(text);
        try std.testing.expect(std.mem.find(u8, text, "-t/--type <type> (single)") != null);
        try std.testing.expect(std.mem.find(u8, text, "multiple --type values") != null);
    }
}
