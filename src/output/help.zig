// Command-scoped user-facing help for the qiz CLI.
const std = @import("std");
const Command = @import("../options.zig").Command;

pub fn print(w: *std.Io.Writer, command: Command) !void {
    switch (command) {
        .query => try printQuery(w),
        .verify => try printVerify(w),
        .trace => try printTrace(w),
        .rdap => try printWhois(w),
        .bench => try printBench(w),
    }
}

fn printQuery(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  qiz [@server] <name> [type] [class] [options]
        \\  qiz [@server] -x <ip> [options]
        \\  qiz [@server] --file <path> [options]
        \\
        \\Query DNS using the system resolver unless a server is supplied.
        \\
        \\Other commands:
        \\  qiz verify -h                        Local DNSSEC chain validation
        \\  qiz trace -h                         Iterative DNS trace
        \\  qiz whois -h                         RDAP Whois lookup
        \\  qiz bench -h                         DNS benchmark
        \\  To query a name that matches a command, add a trailing dot: qiz trace. A
        \\
        \\Target:
        \\  @server, --server <server>            DNS server; repeatable
        \\  -p, --port <n>                        Override server port
        \\  -t, --type <type>                     Query type, default A
        \\  -c, --class <class>                   Query class, default IN
        \\  -x <ip>                               Reverse PTR lookup
        \\  -f, --file <path>                     Query file; excludes name/type/class
        \\  --idn, --no-idn, +idn, +noidn         Toggle Punycode conversion
        \\  --server-strategy <first|all|race>    Multi-server behavior, default first
        \\
        \\Transport:
        \\  -P, --protocol <udp|tcp|dot|doh|doq>  Select DNS transport
        \\  --udp, --tcp, --dot, --doh, --doq     Transport shortcuts
        \\  +udp, +tcp, +dot, +doh, +doq          dig-style shortcuts
        \\  --tcp-fallback, --no-tcp-fallback     UDP truncation fallback; UDP only
        \\
        \\Network:
        \\  -4, -6                                Force IPv4 or IPv6
        \\  -b, --bind <addr[#port]>              Bind source address and optional port
        \\  --proxy <socks5://host:port>          SOCKS5 proxy
        \\  --no-proxy                            Disable proxy for this command
        \\
        \\TLS (DoT, DoH, DoQ only):
        \\  --tls-server-name <name>              TLS SNI and verification name
        \\  --tls-ca-file <path>                  Custom CA bundle
        \\  --insecure                            Disable certificate verification
        \\
        \\DoH only:
        \\  --doh-path <path>                     Endpoint path, default /dns-query
        \\  --doh-method <post|get>               HTTP method, default post
        \\  --doh-header <name:value>             Custom HTTP header; repeatable
        \\  --http-version <1.1|2|3>              Select HTTP version
        \\  --http1, --http2, --http3             HTTP version shortcuts
        \\
        \\DNS flags:
        \\  --rd, --no-rd, +rd, +nord             Set or clear RD
        \\  --cd, --no-cd, +cd, +nocd             Set or clear CD
        \\  --ad, --no-ad, +ad, +noad             Set or clear AD
        \\  --dnssec, +dnssec                     Set EDNS DO
        \\
        \\EDNS:
        \\  --edns, --no-edns, +edns, +noedns     Toggle EDNS
        \\  --bufsize <n>, +bufsize=N             UDP payload size, default 1232
        \\  --edns-option <code[:hex]>            Raw EDNS option; +ednsopt=CODE[:HEX]; repeatable
        \\  --ecs <cidr>, --no-ecs                Client Subnet; +subnet=CIDR, +nosubnet
        \\  --cookie[=hex], --no-cookie           DNS Cookie; +cookie[=HEX], +nocookie
        \\  --nsid, --no-nsid                     NSID; +nsid, +nonsid
        \\  --padding <n>, --no-padding           Padding; +padding=N, +nopadding
        \\
        \\Output:
        \\  --short, +short                       Answer RDATA only
        \\  --json                                JSON document
        \\  -v, --verbose                         Detailed human diagnostics
        \\
        \\Runtime:
        \\  -T, --timeout <ms>                    Network timeout, default 5000; excludes host lookup
        \\  --retries <n>, +retry=N               Retry count, default 2
        \\  -h, --help                            Show query help
        \\  -V, --version                         Show version
        \\Not supported here: --trust-anchor, --trust-anchor-file, --no-default-anchors,
        \\  --verify-time, --max-queries, --iterative, --root, --trace-max-queries, --rdap-base,
        \\  and benchmark options: --count, --duration, --concurrency, --rate, --connections,
        \\  --warmup, --file-mode, --shuffle, --seed, --random-label, --progress, --jsonl, --fail.
        \\
    );
}

fn printVerify(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  qiz verify [@server] <name> [type] [class] [options]
        \\  qiz verify [@server] -x <ip> [options]
        \\  qiz verify --iterative [--root <server>] <name> [type] [options]
        \\
        \\Validate DNS responses locally using DNSSEC trust chains.
        \\EDNS and DO=1 are enabled automatically (recursive: RD=1, CD=1; iterative: RD=0).
        \\
        \\Validation:
        \\  --iterative                           Resolve iteratively from root authoritative servers
        \\  --root <server>                       Custom root (<ip|host>[:port]) with --iterative; repeatable
        \\  --trust-anchor <record>               Inline DS or DNSKEY trust anchor; repeatable
        \\  --trust-anchor-file <path>            Load DS/DNSKEY, BIND trust-anchors, or IANA XML; repeatable
        \\  --no-default-anchors                  Disable built-in IANA root trust anchors
        \\  --verify-time <time>                  Override signature validation time (UTC)
        \\                                        Does not change the DNS data being queried
        \\  --max-queries <n>                     Maximum DNS requests, including retries, default 64
        \\
        \\Target, transport, and runtime:
        \\  @server, --server, -p/--port, -t/--type, -c/--class (IN only), -x, --idn/--no-idn
        \\  -P/--protocol <udp|tcp|dot|doh|doq>, --udp/--tcp/--dot/--doh/--doq, --tcp-fallback
        \\  -4, -6, -b/--bind, --proxy/--no-proxy, -T/--timeout <ms>, --retries
        \\  TLS/DoH options (--tls-server-name, --tls-ca-file, --insecure, --doh-*, --http*)
        \\  EDNS options (--bufsize, --ecs, --cookie, --nsid, --padding, --edns-option)
        \\  Note: --iterative supports UDP/TCP only and excludes @server/--server, --port, TLS, and DoH.
        \\  Run qiz -h for transport, TLS, DoH, and EDNS argument details.
        \\
        \\Output:
        \\  --json                                Structured validation report in JSON
        \\  -v, --verbose                         Detailed validation steps, sub-queries, and EDE
        \\  -h, --help                            Show verify help
        \\
        \\Exit codes:
        \\  0  SECURE or proven INSECURE result
        \\  1  Validation failure (BOGUS, INDETERMINATE) or runtime error
        \\  2  Invalid arguments or trust anchor configuration
        \\
        \\Not supported: --short/+short, -V/--version, --no-edns, --rd/--no-rd, --cd/--no-cd,
        \\  --ad/--no-ad, --dnssec, --file, --server-strategy all/race, --trace-max-queries,
        \\  whois, and bench options.
        \\
    );
}

fn printTrace(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  qiz trace <name> [type] [class] [options]
        \\  qiz trace -x <ip> [options]
        \\
        \\Iteratively query built-in root hints or custom --root servers.
        \\RD=0 and, when EDNS is enabled, DO=1.
        \\This reports DNSSEC records but does not validate a DNSSEC chain.
        \\
        \\Target:
        \\  --root <server>                       Custom root (<ip|host>[:port]); repeatable
        \\  -t, --type <type>                     Query type, default A
        \\  -c, --class <class>                   Query class, default IN
        \\  -x <ip>                               Reverse PTR trace
        \\  --idn, --no-idn, +idn, +noidn         Toggle Punycode conversion
        \\
        \\Transport and runtime:
        \\  -P, --protocol <udp|tcp>              Select transport
        \\  --udp, +udp                           UDP, default
        \\  --tcp, +tcp                           TCP
        \\  --tcp-fallback, --no-tcp-fallback     UDP truncation fallback; UDP only
        \\  -4, -6                                Force IPv4 or IPv6
        \\  -b, --bind <addr[#port]>              Bind source address and optional port
        \\  --proxy <socks5://host:port>          SOCKS5 proxy
        \\  --no-proxy                            Disable proxy for this command
        \\  -T, --timeout <ms>                    Network timeout, default 5000; excludes host lookup
        \\  --retries <n>, +retry=N               Retry count, default 2
        \\  --trace-max-queries <n>               Query limit, default 64
        \\
        \\DNS and EDNS:
        \\  RD=0 (no recursion) is fixed; DO=1 (request DNSSEC records) is fixed with EDNS
        \\  --cd, --no-cd, +cd, +nocd             Set or clear CD
        \\  --ad, --no-ad, +ad, +noad             Set or clear AD
        \\  --edns, --no-edns, +edns, +noedns     Toggle EDNS
        \\  --bufsize <n>, +bufsize=N             UDP payload size, default 1232
        \\  --edns-option <code[:hex]>            Raw EDNS option; +ednsopt=CODE[:HEX]; repeatable
        \\  --ecs <cidr>, --no-ecs                Client Subnet; +subnet=CIDR, +nosubnet
        \\  --cookie[=hex], --no-cookie           DNS Cookie; +cookie[=HEX], +nocookie
        \\  --nsid, --no-nsid                     NSID; +nsid, +nonsid
        \\  --padding <n>, --no-padding           Padding; +padding=N, +nopadding
        \\
        \\Output:
        \\  --json                                Structured delegation chain in JSON
        \\  -v, --verbose                         Detailed human diagnostics
        \\  -h, --help                            Show trace help
        \\
        \\Not supported: @server/--server, --port, --server-strategy, --file, --short,
        \\  -V/--version, --rd/--no-rd/+rd/+nord, --dnssec/+dnssec, DoT/DoH/DoQ,
        \\  TLS/DoH settings, verify, Whois, and bench options.
        \\
    );
}

fn printWhois(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  qiz whois <ip|cidr|asn|domain> [options]
        \\
        \\Query RDAP registration data.
        \\
        \\RDAP:
        \\  --rdap-base <https-url>               Direct HTTPS RDAP base
        \\  --idn, --no-idn, +idn, +noidn         Toggle domain Punycode conversion
        \\
        \\Network and TLS:
        \\  -4, -6                                Force IPv4 or IPv6
        \\  -b, --bind <addr[#port]>              Bind source address and optional port
        \\  --proxy <socks5://host:port>          SOCKS5 proxy
        \\  --no-proxy                            Disable proxy for this command
        \\  --tls-ca-file <path>                  Custom CA bundle
        \\  --insecure                            Disable certificate verification
        \\  -T, --timeout <ms>                    Network timeout, default 3000; excludes host lookup
        \\
        \\Output:
        \\  --json                                Compact RDAP JSON document
        \\  -v, --verbose                         Human details, notices, and links
        \\  -h, --help                            Show Whois help
        \\
        \\Not supported: @server/--server, --port, --server-strategy, -x, --type, --class, --file,
        \\  --short, -V/--version, DNS transports, DNS flags/EDNS, retries, TCP fallback,
        \\  TLS server name, DoH, verify, trace, and bench options.
        \\
    );
}

fn printBench(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  qiz bench [@server] <name> [type] [class] [options]
        \\  qiz bench [@server] -x <ip> [options]
        \\  qiz bench [@server] --file <path> [options]
        \\
        \\Benchmark DNS queries; retries default to 0.
        \\
        \\Target and workload:
        \\  @server, --server <server>            DNS server; repeatable
        \\  -p, --port <n>                        Override server port
        \\  -t, --type <type>                     Query type, default A; repeatable
        \\                                        With --file, supplies types for untyped lines
        \\                                        Typed file lines conflict with --type
        \\  -c, --class <class>                   Query class, default IN; not with --file
        \\  -x <ip>                               Reverse PTR target
        \\  -f, --file <path>                     Query file; excludes name/class
        \\  --file-mode <cycle|random>            File selection, default cycle
        \\  --shuffle                             Shuffle file once
        \\  --seed <n>                            Reproducible random seed
        \\  --random-label <len>                  Add a random left label
        \\  --count <n>                           Query count, default 1000
        \\  --duration <n>[ms|s|m|h]              Time-limited run, e.g. 30s
        \\                                        Excludes --count
        \\  --concurrency <n>                     Maximum in-flight queries, default 1
        \\  --rate <qps>                          Start-rate limit
        \\  --connections <n>                     Protocol connection/session pool size
        \\  --warmup <n|duration>                 Warmup excluded from statistics
        \\
        \\Transport, DNS, and EDNS:
        \\  -P, --protocol <udp|tcp|dot|doh|doq>  Select DNS transport
        \\  --udp/--tcp/--dot/--doh/--doq         Transport shortcuts
        \\  -4, -6, --bind, --proxy/--no-proxy, --timeout, --retries
        \\  --tcp-fallback, --tls-server-name, --tls-ca-file, --insecure
        \\  --doh-path, --doh-method, --doh-header, --http-version, --http1/--http2/--http3
        \\  --rd/--cd/--ad, --dnssec, --edns, --bufsize, --edns-option
        \\  --ecs, --cookie, --nsid, --padding, --idn
        \\  Run qiz -h for transport, DNS, and EDNS argument details.
        \\
        \\Output and failure policy:
        \\  --progress                            Periodic progress on stderr
        \\  --json                                Summary JSON
        \\  --jsonl <path>                        Per-query JSON Lines
        \\  --fail <condition>                    timeout, network, rcode, negative,
        \\                                        idmismatch, or validation; repeatable
        \\  -h, --help                            Show benchmark help
        \\
        \\A run with zero successful responses exits nonzero.
        \\Not supported: --short, --verbose, -V/--version, --server-strategy, verify, trace, and Whois options.
        \\
    );
}
