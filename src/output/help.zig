// Command-scoped user-facing help for the qiz CLI.
const std = @import("std");
const Command = @import("../options.zig").Command;
const style_mod = @import("style.zig");
const Style = style_mod.Style;

pub fn print(w: *std.Io.Writer, command: Command) !void {
    return printStyled(w, command, false);
}

pub fn printStyled(w: *std.Io.Writer, command: Command, color_enabled: bool) !void {
    const s = Style.init(color_enabled);
    const text = switch (command) {
        .query => query_help,
        .diff => diff_help,
        .check => check_help,
        .verify => verify_help,
        .trace => trace_help,
        .rdap => whois_help,
        .bench => bench_help,
    };
    if (!s.enabled) {
        try w.writeAll(text);
        return;
    }
    var in_not_supported = false;
    var in_note = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (lines.rest().len == 0 and line.len == 0) break;
        try writeStyledHelpLine(w, s, line, &in_not_supported, &in_note);
        try w.writeByte('\n');
    }
}

fn writeStyledHelpLine(w: *std.Io.Writer, s: Style, line: []const u8, in_not_supported: *bool, in_note: *bool) !void {
    if (line.len == 0) {
        in_not_supported.* = false;
        in_note.* = false;
        return;
    }
    if (std.mem.startsWith(u8, line, "Not supported")) {
        in_not_supported.* = true;
        in_note.* = false;
        try s.write(w, .muted, line);
        return;
    }
    if (in_not_supported.* and std.mem.startsWith(u8, line, "  ")) {
        try s.write(w, .muted, line);
        return;
    }
    in_not_supported.* = false;
    if (line[0] != ' ' and std.mem.endsWith(u8, line, ":")) {
        in_note.* = false;
        try s.write(w, .heading, line);
        return;
    }
    if (std.mem.startsWith(u8, line, "  ") and line.len > 2) {
        const rest = line[2..];
        if (std.mem.startsWith(u8, rest, "Note: ")) {
            in_note.* = true;
            try s.write(w, .muted, line);
            return;
        }
        if (std.mem.startsWith(u8, rest, "To query ") or
            std.mem.startsWith(u8, rest, "Run qiz -h "))
        {
            in_note.* = false;
            try s.write(w, .muted, line);
            return;
        }
        if (in_note.* and rest[0] != '-' and rest[0] != '@') {
            try s.write(w, .muted, line);
            return;
        }
        in_note.* = false;
        if (rest[0] == '-' or rest[0] == '@') {
            try w.writeAll("  ");
            if (std.mem.find(u8, rest, "  ")) |gap| {
                try s.write(w, .info, rest[0..gap]);
                try w.writeAll(rest[gap..]);
            } else {
                try s.write(w, .info, rest);
            }
            return;
        }
        if (std.mem.startsWith(u8, rest, "qiz ")) {
            if (std.mem.find(u8, rest, "  ")) |gap| {
                try w.writeAll("  ");
                try s.write(w, .info, rest[0..gap]);
                try w.writeAll(rest[gap..]);
                return;
            }
        }
        if (rest.len >= 3 and rest[1] == ' ' and rest[2] == ' ') {
            if (rest[0] == '0' or rest[0] == '1' or rest[0] == '2') {
                const role: style_mod.Role = switch (rest[0]) {
                    '0' => .ok,
                    '1' => .err,
                    else => .warn,
                };
                try w.writeAll("  ");
                try s.write(w, role, rest[0..1]);
                try w.writeAll(rest[1..]);
                return;
            }
        }
        if (std.mem.startsWith(u8, rest, "130  ")) {
            try w.writeAll("  ");
            try s.write(w, .warn, "130");
            try w.writeAll(rest[3..]);
            return;
        }
    }
    try w.writeAll(line);
}

const query_help =
    \\Usage:
    \\  qiz [@server] <name> [type] [class] [options]
    \\  qiz [@server] -r <ip> [options]
    \\  qiz [@server] --file <path> [options]
    \\  qiz <command> [options]
    \\
    \\Query DNS using the system resolver unless a server is supplied (DoT/DoH/DoQ require @server).
    \\
    \\Examples:
    \\  qiz example.com AAAA                  Query AAAA via system resolver
    \\  qiz @https://dns.google example.com   Query A over DoH (ALPN h2/h1)
    \\  qiz @tls://1.1.1.1 -r 8.8.8.8 -s      Reverse PTR lookup over DoT
    \\
    \\Commands:
    \\  qiz diff -h                           Compare DNS responses across servers
    \\  qiz check -h                          Check zone delegation and authoritative NS health
    \\  qiz verify -h                         Local DNSSEC chain validation
    \\  qiz trace -h                          Iterative DNS trace
    \\  qiz whois -h                          RDAP Whois lookup
    \\  qiz bench -h                          DNS benchmark
    \\  To query a name that matches a command, add a trailing dot: qiz trace. A
    \\
    \\Target:
    \\  @server, --server <server>            DNS server (single server; UDP/TCP default to system
    \\                                        resolver; DoT/DoH/DoQ require explicit @server)
    \\                                        Format: host[:port], [ipv6]:port, or
    \\                                        <scheme>://host[:port][/path][#opts]
    \\                                        e.g. @tls://1.1.1.1, @https://dns.google/dns-query#http2
    \\                                        #opts (#<opt>[=<val>][&...], scheme:// only, %XX):
    \\                                        tls-server-name=<v>, tls-ca-file=<v>, doh-method=<v>,
    \\                                        http-version=<v>, doh-header=<k:v> (repeatable),
    \\                                        flags: insecure, http1, http2, http3
    \\  -p, --port <n>                        Override server port
    \\  -t, --type <type>                     Query type, default A; repeatable or comma-separated
    \\                                        Deduplicated; with --file, supplies types for untyped
    \\                                        lines (typed file lines conflict with --type)
    \\  --class <class>                       Query class, default IN; not with --file
    \\  -r, --reverse <ip>                    Reverse PTR lookup (excludes positional name/type/class
    \\                                        and --file)
    \\  -f, --file <path>                     Query file or '-' for stdin (lines: name [type] [class];
    \\                                        1 MiB limit, excludes name/class/-r)
    \\  --search                              Order by ndots, continue on NXDOMAIN (default off)
    \\                                        Skipped for FQDN (trailing '.') and -r/--reverse
    \\  --ndots <n>                           Dot threshold (0..15; default system/1); implies --search
    \\  --no-idn                              Disable Punycode conversion (IDN enabled by default)
    \\
    \\Transport:
    \\  -P, --protocol <udp|tcp|dot|doh|doq>  Select DNS transport (default: udp)
    \\  --udp, --tcp, --dot, --doh, --doq     Transport shortcuts
    \\  --no-tcp-fallback                     Disable UDP truncation fallback; UDP only
    \\  Note: @server URI schemes select transport automatically:
    \\  udp/tcp://, tls:// (DoT), https:// (DoH), quic:// (DoQ).
    \\
    \\Network:
    \\  -4, --ipv4                            Force IPv4
    \\  -6, --ipv6                            Force IPv6
    \\  --bind <addr>                         Bind source address (addr[#port], ipv4:port, [ipv6]:port)
    \\  --proxy <socks5://[u:p@]host:port>    SOCKS5 proxy (port required; optional user:pass@)
    \\
    \\TLS (DoT, DoH, DoQ only):
    \\  --tls-server-name <name>              TLS SNI and verification name
    \\  --tls-ca-file <path>                  Custom CA bundle
    \\  --insecure                            Disable certificate verification (ignores CA file)
    \\
    \\DoH only (implies --doh when no protocol/scheme is set):
    \\  --doh-path <path>                     Endpoint path, default /dns-query
    \\  --doh-method <post|get>               HTTP method, default post
    \\  --doh-header <name:value>             Custom HTTP header; repeatable
    \\  --http-version <1.1|2|3>              Force HTTP version (default: ALPN h2, http/1.1)
    \\  --http1, --http2, --http3             HTTP/1.1, HTTP/2, HTTP/3 shortcuts
    \\
    \\DNS flags:
    \\  --no-rd                               Clear RD (Recursion Desired; enabled by default)
    \\  --cd                                  Set CD (Checking Disabled)
    \\  --ad                                  Set AD (Authentic Data)
    \\  --dnssec                              Set EDNS DO bit
    \\
    \\EDNS:
    \\  --no-edns                             Disable EDNS (enabled by default)
    \\  --bufsize <n>                         UDP payload size, default 1232
    \\  --edns-option <code[:hex]>            Raw EDNS option; repeatable
    \\  --ecs <cidr|ip|0>                     Client Subnet (IP -> /24 or /56; 0 = 0.0.0.0/0; IN only)
    \\  --cookie[=hex]                        DNS Cookie (no value=auto; =<16|32..80 hex>)
    \\  --nsid                                Request NSID
    \\  --padding <n>                         Fixed EDNS padding length in bytes
    \\
    \\Output:
    \\  -s, --short                           Answer RDATA only (excludes --json and --verbose)
    \\  -j, --json                            JSON document
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Full DNS/transport details and wire hex
    \\                                        With --json, adds diagnostics
    \\
    \\Runtime:
    \\  -T, --timeout <n><ms|s|m|h>           Timeout per attempt, default 5s (unit required)
    \\                                        Excludes host lookup. Retries can extend total time.
    \\  --retries <n>                         Retry count, default 2
    \\  -h, --help                            Show query help
    \\  -V, --version                         Show version
    \\
    \\Exit codes:
    \\  0  Query succeeded (including DNS error RCODE responses)
    \\  1  Network, TLS/QUIC, timeout, or query failure
    \\  2  Invalid arguments
    \\  Note: Repeating non-repeatable options or combining conflicting options/URI overrides
    \\  fails with exit code 2.
    \\
    \\Not supported: subcommand-specific options for diff, check, verify, trace, whois,
    \\  and bench (run 'qiz <command> -h' for command-scoped options).
    \\
;

const diff_help =
    \\Usage:
    \\  qiz diff @server1 @server2 [@server3...] <name> [type] [class] [options]
    \\  qiz diff @server1 @server2 [@server3...] -r <ip> [options]
    \\
    \\Query two or more DNS servers concurrently and compare their responses.
    \\By default compares RCODE and normalized Answer RRsets (ignoring TTL and order).
    \\
    \\Examples:
    \\  qiz diff @1.1.1.1 @8.8.8.8 example.com A                       Compare A records over UDP
    \\  qiz diff @udp://1.1.1.1 @https://dns.google#http2 example.com  Compare UDP vs DoH (HTTP/2)
    \\
    \\Comparison:
    \\  @server, --server <server>            DNS server; repeatable (at least 2 required)
    \\                                        Supports URI schemes and #<opt>[=<val>][&...] overrides
    \\  --compare <field>                     answer, authority, additional, flags, ttl, or all
    \\                                        all covers the first four (excluding ttl); ttl requires
    \\                                        at least one RR section (alone implies answer);
    \\                                        repeatable or comma-separated; default answer
    \\  --ttl-tolerance <sec|duration>        Max TTL spread (seconds or <n><s|m|h|d>, e.g. 60, 5m)
    \\                                        Implies ttl comparison
    \\
    \\Target, transport, DNS, EDNS, and runtime:
    \\  -p/--port, -t/--type <type> (single), --class, -r/--reverse, --no-idn
    \\  -P/--protocol <udp|tcp|dot|doh|doq>, --udp/--tcp/--dot/--doh/--doq, --no-tcp-fallback
    \\  -4/--ipv4, -6/--ipv6, --bind, --proxy, -T/--timeout <n><ms|s|m|h>, --retries
    \\  --tls-server-name, --tls-ca-file, --insecure
    \\  --doh-path, --doh-method, --doh-header, --http-version, --http1/--http2/--http3
    \\  --no-rd, --cd, --ad, --dnssec, --no-edns, --bufsize, --edns-option
    \\  --ecs, --cookie[=hex], --nsid, --padding
    \\  Note: Either all servers omit URI schemes, or all specify a URI scheme (no mixing):
    \\    Plain servers: share global transport/TLS/DoH flags (DoH flags imply --doh;
    \\    -p conflicts with explicit @host:port).
    \\    Fixed --bind port: at most one UDP and one TCP socket. SOCKS5 also needs TCP.
    \\    URI servers: disallow global protocol/port/TLS/DoH/--no-tcp-fallback flags;
    \\    configure each via <scheme>://host[:port][/path][#opts].
    \\  URI fragments accept #<opt>[=<val>][&...] (RFC 3986 %XX decoding):
    \\    tls-server-name=<v>, tls-ca-file=<v>, doh-method=<v>, http-version=<v>,
    \\    doh-header=<k:v> (repeatable), flags: insecure, http1, http2, http3.
    \\  Run qiz -h for full option details.
    \\
    \\Output:
    \\  -j, --json                            Structured comparison report in JSON
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Show all sections, resolved IPs, flags, and diagnostics
    \\                                        With --json, adds diagnostics per server
    \\  -h, --help                            Show diff help
    \\
    \\Exit codes:
    \\  0  All servers responded and matched under the selected comparison rules
    \\  1  Responses differed or one or more servers failed
    \\  2  Invalid arguments
    \\
    \\Not supported: -f/--file, multiple --type values, -s/--short, -V/--version,
    \\  --search/--ndots, check, trace, verify, whois, and bench options.
    \\
;

const check_help =
    \\Usage:
    \\  qiz check <zone> [options]
    \\
    \\Check zone delegation consistency and authoritative nameserver health.
    \\Walks from built-in root hints (or --root/--parent) to discover parent delegation (NS + glue)
    \\and probes every NS IP for reachability, AA=1, NS/glue match, SOA serial, TCP, and EDNS.
    \\
    \\Examples:
    \\  qiz check example.com                         Full delegation and NS health check
    \\  qiz check example.com --parent 192.5.6.30 -v  Check directly from a parent server
    \\
    \\Delegation check:
    \\  -R, --root <server>                   Custom root (<ip|host>[:port], [ipv6]:port); repeatable
    \\                                        Defaults to built-in root hints
    \\  --parent <server>                     Direct parent (<ip|host>[:port], [ipv6]:port); repeatable
    \\                                        Skips root walk; --root still resolves out-of-bailiwick NS
    \\  --max-queries <n>                     Maximum DNS requests including retries and TCP fallback
    \\                                        Default 128. Exhausting the budget stops checks with exit 1.
    \\  --no-tcp-check                        Skip TCP SOA connectivity check
    \\  --no-edns-check                       Skip EDNS0 compatibility check
    \\
    \\Network and runtime:
    \\  -4/--ipv4, -6/--ipv6, --bind, --proxy, --no-idn
    \\  Use --bind without a fixed port. Direct probes inherit its IP family.
    \\  -T/--timeout <n><ms|s|m|h>, --retries
    \\  Run qiz -h for network and runtime argument details.
    \\
    \\Output:
    \\  -j, --json                            Structured health report in JSON
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Show query counts and per-probe timing details
    \\  -h, --help                            Show check help
    \\
    \\Exit codes:
    \\  0  PASS or WARN (no FAIL checks)
    \\  1  One or more FAIL checks or runtime error
    \\  2  Invalid arguments
    \\
    \\Not supported: @server/--server, -p/--port, -t/--type, --class, -r/--reverse, -f/--file,
    \\  -s/--short, -V/--version, -P/--protocol, --no-tcp-fallback, TLS/DoH options, DNS flags,
    \\  EDNS overrides, --search/--ndots, diff, trace, verify, whois, and bench options.
    \\
;

const verify_help =
    \\Usage:
    \\  qiz verify [@server] <name> [type] [options]
    \\  qiz verify [@server] -r <ip> [options]
    \\  qiz verify -i [-R <server>] <name> [type] [options]
    \\  qiz verify -i [-R <server>] -r <ip> [options]
    \\
    \\Validate DNS responses locally using DNSSEC trust chains.
    \\EDNS and DO=1 are enabled automatically (recursive: RD=1, CD=1; iterative: RD=0).
    \\
    \\Examples:
    \\  qiz verify @1.1.1.1 example.com A     Validate via recursive resolver
    \\  qiz verify -i example.com AAAA -v     Validate iteratively from root servers
    \\
    \\Validation:
    \\  -i, --iterative                       Resolve iteratively from root authoritative servers
    \\  -R, --root <server>                   Custom root (<ip|host>[:port], [ipv6]:port); repeatable
    \\                                        Requires --iterative
    \\  --trust-anchor <record>               Inline DS or DNSKEY trust anchor; repeatable
    \\                                        e.g. ". IN DS 20326 8 2 <hex>"
    \\  --trust-anchor-file <path>            Load DS/DNSKEY, BIND trust-anchors, or IANA XML
    \\                                        Repeatable; anchors match longest suffix (no fallback)
    \\  --no-default-anchors                  Disable built-in IANA root trust anchors
    \\                                        Requires --trust-anchor or --trust-anchor-file
    \\  --verify-time <time>                  Override signature validation time (UTC)
    \\                                        ISO-8601, YYYYMMDDHHMMSS, Unix sec, or (+|-)<n><s|m|h|d>
    \\                                        Does not change the DNS data being queried
    \\  --max-queries <n>                     Maximum DNS requests, including retries, default 64
    \\
    \\Target, transport, EDNS, and runtime:
    \\  @server, --server, -p/--port, -t/--type <type> (single), --class (IN only)
    \\  -r/--reverse, --no-idn
    \\  -P/--protocol <udp|tcp|dot|doh|doq>, --udp/--tcp/--dot/--doh/--doq, --no-tcp-fallback
    \\  -4/--ipv4, -6/--ipv6, --bind, --proxy, -T/--timeout <n><ms|s|m|h>, --retries
    \\  --tls-server-name, --tls-ca-file, --insecure
    \\  --doh-path, --doh-method, --doh-header, --http-version, --http1/--http2/--http3
    \\  --bufsize, --edns-option, --ecs, --cookie[=hex], --nsid, --padding
    \\  Note: Recursive UDP/TCP defaults to system resolver; DoT/DoH/DoQ require @server
    \\  (URI schemes udp/tcp/tls/https/quic:// and #opts overrides are supported).
    \\  Iterative mode (-i/--iterative) supports UDP/TCP only and excludes @server, -p, TLS/DoH/DoQ.
    \\  ECS (--ecs or raw option 8) is omitted from DS/DNSKEY trust-chain queries.
    \\  Run qiz -h for transport, TLS, DoH, and EDNS argument details.
    \\
    \\Output:
    \\  -j, --json                            Structured validation report in JSON
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Detailed validation steps, sub-queries, and EDE
    \\                                        With --json, adds queries array
    \\  -h, --help                            Show verify help
    \\
    \\Exit codes:
    \\  0  SECURE or proven INSECURE result
    \\  1  Validation failure (BOGUS, INDETERMINATE) or runtime error
    \\  2  Invalid arguments or trust anchor configuration
    \\
    \\Not supported: multiple --type values, -s/--short, -V/--version, -f/--file,
    \\  --search/--ndots, --no-edns, --no-rd, --cd, --ad, --dnssec, diff, check, trace,
    \\  whois, and bench options.
    \\
;

const trace_help =
    \\Usage:
    \\  qiz trace <name> [type] [class] [options]
    \\  qiz trace -r <ip> [options]
    \\
    \\Iteratively query built-in root hints or custom --root servers.
    \\Iterative queries use RD=0. DO=1 (request DNSSEC records) is fixed with EDNS.
    \\This reports DNSSEC records but does not validate a DNSSEC chain.
    \\
    \\Examples:
    \\  qiz trace example.com A                      Trace delegation from built-in root hints
    \\  qiz trace www.example.com --follow-cname -v  Follow cross-zone CNAME with verbose details
    \\
    \\Trace:
    \\  -R, --root <server>                   Custom root (<ip|host>[:port], [ipv6]:port); repeatable
    \\  --follow-cname                        Restart iterative trace on cross-zone CNAME targets
    \\  --max-queries <n>                     Maximum DNS requests, including retries, default 64
    \\  -P, --protocol <udp|tcp>              Select transport (UDP or TCP only; default: udp)
    \\  --udp, --tcp                          Transport shortcuts
    \\
    \\Target, network, DNS, EDNS, and runtime:
    \\  -t/--type <type> (single), --class, -r/--reverse, --no-idn
    \\  --no-tcp-fallback, -4/--ipv4, -6/--ipv6, --bind, --proxy
    \\  -T/--timeout <n><ms|s|m|h>, --retries
    \\  --cd, --ad, --no-edns, --bufsize, --edns-option
    \\  --ecs, --cookie[=hex], --nsid, --padding
    \\  With built-in roots and missing glue, NS address lookups use the system resolver (RD=1).
    \\  Direct lookups to a loopback resolver omit a non-loopback --bind address and port.
    \\  Run qiz -h for target, network, DNS, EDNS, and runtime argument details.
    \\
    \\Output:
    \\  -j, --json                            Structured delegation chain in JSON
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Detailed human diagnostics
    \\                                        With --json, adds bootstrap servers and hop timing
    \\  -h, --help                            Show trace help
    \\
    \\Exit codes:
    \\  0  Reached authoritative NOERROR or NXDOMAIN response
    \\  1  Incomplete trace, non-authoritative stop, error status, or network failure
    \\  2  Invalid arguments
    \\
    \\Not supported: @server/--server, -p/--port, -f/--file, multiple --type values, -s/--short,
    \\  -V/--version, --no-rd, --dnssec, --search/--ndots, DoT/DoH/DoQ, TLS/DoH options,
    \\  diff, check, verify, whois, and bench options.
    \\
;

const whois_help =
    \\Usage:
    \\  qiz whois <ip|cidr|asn|domain> [options]
    \\
    \\Query RDAP registration data.
    \\
    \\Examples:
    \\  qiz whois 8.8.8.8                     IP registration lookup
    \\  qiz whois AS13335                     ASN registration lookup
    \\  qiz whois example.com -v              Domain registration with notices and links
    \\
    \\RDAP:
    \\  --rdap-base <https-url>               Direct HTTPS RDAP base URL
    \\                                        Default bootstrap: ARIN -> RDAP.org -> RDAP.net
    \\  -T, --timeout <n><ms|s|m|h>           Network timeout per endpoint, default 3s (unit required)
    \\                                        Redirects share the same timeout.
    \\                                        e.g. 5s or 500ms; excludes host lookup
    \\
    \\Network, TLS, and IDN:
    \\  -4/--ipv4, -6/--ipv6, --bind, --proxy
    \\  --tls-ca-file, --insecure, --no-idn
    \\  Run qiz -h for network, TLS, and IDN argument details.
    \\
    \\Output:
    \\  -j, --json                            Raw RDAP JSON document
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Human details, notices, and links
    \\                                        With --json, adds attempts on error
    \\  -h, --help                            Show whois help
    \\
    \\Exit codes:
    \\  0  RDAP lookup succeeded
    \\  1  RDAP server error, not found, or network/TLS failure
    \\  2  Invalid arguments or target syntax
    \\
    \\Not supported: @server/--server, -p/--port, -r/--reverse, -t/--type, --class, -f/--file,
    \\  -s/--short, -V/--version, --search/--ndots, DNS transports, DNS flags/EDNS, --retries,
    \\  --no-tcp-fallback, --tls-server-name, DoH options, diff, check, verify, trace, and bench.
    \\
;

const bench_help =
    \\Usage:
    \\  qiz bench [@server] <name> [type] [class] [options]
    \\  qiz bench [@server] -r <ip> [options]
    \\  qiz bench [@server] --file <path> [options]
    \\
    \\Benchmark DNS queries with concurrency, rate limiting, and latency percentiles.
    \\Defaults to the system resolver for UDP/TCP (DoT/DoH/DoQ require @server); retries default to 0.
    \\
    \\Examples:
    \\  qiz bench @1.1.1.1 example.com A -c 5000 -C 64                       5000 UDP queries (C=64)
    \\  qiz bench @https://dns.google -f list.txt -d 30s --http2 --progress  30s DoH2 run with progress
    \\
    \\Workload:
    \\  -t, --type <type>                     Query type, default A; repeatable or comma-separated
    \\                                        Duplicates kept (weighting); with --file, supplies types
    \\                                        for untyped lines; typed file lines conflict with --type
    \\  --class <class>                       Query class, default IN; not with --file
    \\  -r, --reverse <ip>                    Reverse PTR lookup (excludes positional name/type/class
    \\                                        and --file)
    \\  -f, --file <path>                     Query file or '-' for stdin (lines: name [type] [class];
    \\                                        1 MiB limit, excludes name/class/-r)
    \\  --file-mode <cycle|random>            Cycle rows or sample with replacement (default cycle)
    \\  --shuffle                             Shuffle once before selection (requires --file)
    \\  --seed <n>                            Reproducible random seed (requires --file-mode random,
    \\                                        --shuffle, or --random-label)
    \\                                        Same seed and inputs reproduce rows and labels by
    \\                                        request number across worker counts and warmup.
    \\  --random-label <1..63>                Prepend a random label of length 1..63 (not with -r)
    \\  -c, --count <n>                       Query count, default 1000
    \\  -d, --duration <n><ms|s|m|h>          Time-limited run (unit required), e.g. 30s
    \\                                        Excludes --count
    \\  -C, --concurrency <n>                 Maximum in-flight queries, default 1
    \\  --rate <qps>                          Start-rate limit (default: unlimited)
    \\  --connections <n>                     Protocol connection/session pool size
    \\                                        Default auto-sized from concurrency
    \\  --warmup <count|duration>             Warmup count or duration (<n><ms|s|m|h>) before stats
    \\                                        Excluded from --count/--duration and stats
    \\                                        Duration and warmup limit: 18446744073709ms
    \\  --retries <n>                         Retry count, default 0
    \\
    \\Target, transport, DNS, EDNS, and runtime:
    \\  @server, --server, -p/--port, --no-idn
    \\  -P/--protocol <udp|tcp|dot|doh|doq>, --udp/--tcp/--dot/--doh/--doq, --no-tcp-fallback
    \\  -4/--ipv4, -6/--ipv6, --bind, -T/--timeout <n><ms|s|m|h>
    \\  --tls-server-name, --tls-ca-file, --insecure
    \\  --doh-path, --doh-method, --doh-header, --http-version, --http1/--http2/--http3
    \\  --no-rd, --cd, --ad, --dnssec, --no-edns, --bufsize, --edns-option
    \\  --ecs, --cookie[=hex], --nsid, --padding
    \\  URI schemes (udp/tcp/tls/https/quic://) and #opts overrides are supported on @server.
    \\  DoH negotiates HTTP/2 or HTTP/1.1 via ALPN by default;
    \\  pass --http1, --http2, or --http3 to force a version.
    \\  A failed ALPN probe stops the benchmark before measurement.
    \\  Using --bind with an explicit port requires --connections 1 (or default with --concurrency 1).
    \\  Run qiz -h for target, transport, DNS, EDNS, and runtime argument details.
    \\
    \\Output and failure policy:
    \\  --progress                            Periodic progress on stderr
    \\  -j, --json                            Summary JSON
    \\  --jsonl <path>                        Overwrite with per-query JSON Lines
    \\                                        First measured write replaces old contents.
    \\                                        Must differ from query input and TLS CA file.
    \\  --color <auto|always|never>           Terminal color, default auto (respects NO_COLOR)
    \\  -v, --verbose                         Execution mode, configuration and error breakdown
    \\                                        With --json, adds diagnostics object
    \\  --fail <condition>                    Fail exit on condition; repeatable or comma-separated:
    \\                                        timeout, network, rcode (non-NOERROR), negative
    \\                                        (NXDOMAIN/NODATA), idmismatch, validation (malformed
    \\                                        DNS response), all/any
    \\                                        all and any both enable every failure condition.
    \\  -h, --help                            Show benchmark help
    \\
    \\Exit codes:
    \\  0    Completed with >= 1 successful response and no triggered --fail condition
    \\  1    Zero successful responses, triggered --fail condition, or runtime error
    \\  2    Invalid arguments
    \\  130  Interrupted (Ctrl+C); prints partial summary
    \\
    \\Not supported: -s/--short, -V/--version, --proxy, --search/--ndots,
    \\  diff, check, verify, trace, and whois options.
    \\
;
