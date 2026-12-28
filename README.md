<div align="center">

# qiz

**Query in Zig.** *Pronounced like **quiz**.*

A cross-platform DNS command-line client with local DNSSEC validation, diagnostics, and benchmarking. Built with Zig.

<p>
  <code>Query</code> · <code>Diff</code> · <code>Check</code> · <code>Verify</code> · <code>Trace</code> · <code>Whois</code> · <code>Bench</code>
  <br />
  <code>UDP</code> · <code>TCP</code> · <code>DoT</code> · <code>DoH/1–3</code> · <code>DoQ</code>
</p>

<p>
  <a href="https://github.com/opswill/qiz/actions/workflows/ci.yml"><img src="https://github.com/opswill/qiz/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/opswill/qiz/releases"><img src="https://img.shields.io/github/v/release/opswill/qiz?include_prereleases&amp;label=release" alt="Release" /></a>
  <a href="https://ziglang.org/download/"><img src="https://img.shields.io/badge/Zig-0.17.1%2B-F7A41D?logo=zig&amp;logoColor=white" alt="Zig 0.17.1+" /></a>
</p>

<p>
  <a href="README.zh.md">中文</a> · <strong>English</strong>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#dns-query">DNS Query</a> ·
  <a href="#subcommands">Subcommands</a> ·
  <a href="#prebuilt-releases">Releases</a> ·
  <a href="#building-from-source">Build</a> ·
  <a href="#testing">Testing</a>
</p>

</div>

---

## Quick Start

### Command Overview

```sh
qiz [@server] <name> [type] [class] [options]        # Default DNS query
qiz [@server] -r <ip> [options]                      # Reverse PTR lookup
qiz [@server] --file <path> [options]                # Batch query from file
qiz diff @s1 @s2 <name> [type] [class] [options]     # Multi-server response diff
qiz check <zone> [options]                           # Delegation & authoritative NS check
qiz verify [@server] <name> [type] [class] [options] # Local DNSSEC validation
qiz trace <name> [type] [class] [options]            # Iterative DNS trace
qiz whois <ip|cidr|asn|domain> [options]             # RDAP registration lookup
qiz bench [@server] <name> [type] [class] [options]  # DNS benchmark
```

### Examples

```sh
# Basic, batch, and encrypted-transport queries
qiz example.com
qiz @1.1.1.1 example.com A
qiz @8.8.8.8 example.com AAAA --short
qiz -r 1.1.1.1 @8.8.8.8
printf 'example.com\nexample.org\n' | qiz -f - -t A,AAAA
qiz @https://dns.google/dns-query example.com A --http2
qiz @https://dns.adguard-dns.com/dns-query example.com A --http3
qiz @quic://dns.adguard-dns.com example.com A

# Compare, check, validate, trace and look up registration data
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz check example.com
qiz verify @1.1.1.1 example.com A
qiz verify --iterative example.com A -v
qiz trace example.com A
qiz whois 8.8.8.8

# Benchmark your own local DNS server
qiz bench @127.0.0.1:5353 example.com A -c 100 -C 4
```

> [!NOTE]
> - Run `qiz` or `qiz -h` for query help and `qiz <command> -h` for subcommand help. Only `qiz` accepts `-V` / `--version`.
> - A subcommand name in the first argument selects that command. To look up the name itself, add a trailing dot, e.g. `qiz trace. A`.
> - `diff`, `check`, `verify`, `trace`, `whois`, and `bench` are parsed as subcommands when given as the first argument; use a trailing dot to query those literal names (e.g., `qiz trace. A`).

<details>
<summary>Sample output from a local DNS server</summary>

For example, `qiz @127.0.0.1:5353 demo.test A` produced this output with a local test server. Your records and timing will vary.

```text
demo.test. A -> NOERROR via 127.0.0.1:5353 UDP, 0 ms

Answers (1)
NAME        TTL  TYPE  VALUE
demo.test.  1m   A     192.0.2.1

Flags: response, recursion-desired, recursion-available
```

</details>

---

## DNS Query

### Query Targets

The default type is `A` and the default class is `IN`. Type and class names are case-insensitive. Numeric codes from 0 to 65535 work with or without the `TYPE` or `CLASS` prefix. For example, `-t HTTPS`, `-t TYPE65` and `-t 65` are equivalent.

<details>
<summary>Show all 36 built-in type names and numeric codes</summary>

Sorted by TYPE code. This table lists every type name qiz parses directly, not every registered DNS type.

| Type name | TYPE code |
|---|---:|
| `A` | 1 |
| `NS` | 2 |
| `CNAME` | 5 |
| `SOA` | 6 |
| `PTR` | 12 |
| `HINFO` | 13 |
| `MX` | 15 |
| `TXT` | 16 |
| `RP` | 17 |
| `AAAA` | 28 |
| `LOC` | 29 |
| `SRV` | 33 |
| `NAPTR` | 35 |
| `CERT` | 37 |
| `DNAME` | 39 |
| `OPT` | 41 |
| `DS` | 43 |
| `SSHFP` | 44 |
| `RRSIG` | 46 |
| `NSEC` | 47 |
| `DNSKEY` | 48 |
| `NSEC3` | 50 |
| `NSEC3PARAM` | 51 |
| `TLSA` | 52 |
| `SMIMEA` | 53 |
| `CDS` | 59 |
| `CDNSKEY` | 60 |
| `OPENPGPKEY` | 61 |
| `CSYNC` | 62 |
| `ZONEMD` | 63 |
| `SVCB` | 64 |
| `HTTPS` | 65 |
| `SPF` | 99 |
| `ANY` | 255 |
| `URI` | 256 |
| `CAA` | 257 |

`OPT (41)` is an EDNS pseudo-record, not an ordinary resource record; use the EDNS options below to configure EDNS rather than `-t OPT`. `ANY (255)` is a query metatype and does not guarantee that the server returns every record.

</details>

<details>
<summary>Show all 5 built-in class names and numeric codes</summary>

| Class name | CLASS code | Description |
|---|---:|---|
| `IN` | 1 | Internet, the default class |
| `CS` | 2 | CSNET, obsolete |
| `CH` | 3 | CHAOS |
| `HS` | 4 | Hesiod |
| `ANY` | 255 | Any class (query metaclass) |

Class names that are not built in require `CLASS<n>` or a number. For example, specify `NONE (254)` as `--class CLASS254` or `--class 254`, not `--class NONE`.

</details>

| Option | Description |
|---|---|
| `@server`, `--server <server>` | One host, IP or URI, e.g. `@host:53` or `@[::1]:53` |
| `-p, --port <port>` | Set the port when the server has no explicit port |
| `-t, --type <type>` | Repeat or use commas (`-t A,AAAA`). Ordinary queries remove duplicates. `bench` retains them as weights. |
| `--class <class>` | Set the DNS class |
| `-r, --reverse <ip>` | Look up a PTR record for IPv4 or IPv6. Omit positional arguments. |
| `-f, --file <path>` | Read `name [type] [class]` lines from a file or stdin (`-`), up to 1 MiB. Blank lines and whole-line `#` comments are ignored. Inline comments are invalid. |
| `--search` | Try system search domains in `ndots` order and continue on `NXDOMAIN`. Off by default. Names ending in a dot and reverse lookups skip expansion. |
| `--ndots <n>` | Dot threshold (`0..15`) for search-list ordering (defaults to system config or `1`; implies `--search`) |
| `--no-idn` | Reject non-ASCII names. By default qiz converts Unicode labels to Punycode without full IDNA2008 validation. |
| `-h, --help` | Show help |
| `-V, --version` | Show version (top-level `qiz` only) |

> [!NOTE]
> - Use each option once unless marked repeatable. Duplicates and incompatible combinations exit with code `2`. Short and long names refer to the same option. You can combine short flags (`-4vj`) and attach values (`-tAAAA`, `-T=2s`).
> - With `--file`, omit the positional name, `--class` and `--reverse`. If you supply `-t`, every data line must contain only a name.

<details>
<summary>Batch queries from a file or stdin</summary>

```sh
cat > queries.txt <<'EOF'
# One record type per name
example.com A
example.org AAAA
example.net MX IN
EOF
qiz -f queries.txt -j
```

```sh
printf 'example.com\nexample.org\n' | qiz -f - -t A,AAAA
```

A syntax error identifies the line and exits with code `2` before any queries are sent. If an individual lookup fails, the batch continues. Use `-j` to keep names, types and errors in input order.

</details>

### Protocols and Networking

| Option | Description |
|---|---|
| `-P, --protocol <p>` | Select transport: `udp`, `tcp`, `dot`, `doh`, `doq` |
| `--udp`, `--tcp`, `--dot`, `--doh`, `--doq` | Transport shortcuts |
| `-4, --ipv4`, `-6, --ipv6` | Force IPv4 or IPv6 |
| `--bind <addr>` | Bind local source address and optional port (`addr[#port]`, `ipv4:port`, or `[ipv6]:port`) |
| `--proxy <socks5://[user:pass@]host:port>` | SOCKS5 with a required port. UDP, DoQ and HTTP/3 need UDP ASSOCIATE. |

**Server URIs, default ports and per-server options**

| URI | Protocol | Default Port |
|---|---|---:|
| `udp://host` | UDP | `53` |
| `tcp://host` | TCP | `53` |
| `tls://host` | DoT | `853` |
| `https://host/path` | DoH | `443` |
| `quic://host` | DoQ | `853` |

- A URI selects the protocol and default port. In single-server commands, an explicit protocol must match the URI.
- Append `#option=value&flag` to a URI. Quote the argument to protect `&` from the shell. Values use `%XX` decoding (`%26` for a literal `&`). A `+` stays literal.
  - **TLS (DoT / DoH / DoQ)** — `tls-server-name=<name>`, `tls-ca-file=<path>`, `insecure`
  - **DoH** — `http-version=<1.1|2|3>`, `http1`, `http2`, `http3`, `doh-method=<post|get>`, `doh-header=<name:value>` (repeatable)
- For a single server, specify the port, path and each single-value option only once across the URI and command line. HTTP headers from both sources merge unless names match case-insensitively. Diagnostics omit the URI fragment.

```sh
qiz diff '@https://dns.google/dns-query#http2&doh-method=get' \
         '@https://dns.google/dns-query#http3' example.com A
```

### DoH, DoT, DoQ, and TLS

| Option | Description |
|---|---|
| `--doh-path <path>` | DoH endpoint path (must start with `/`), default `/dns-query` |
| `--doh-method <post\|get>` | DoH HTTP method, default `post` |
| `--doh-header <name:value>` | Repeatable for all DoH versions. Reserved headers such as `Host`, `Content-Length`, `Content-Type`, `Accept` and hop-by-hop headers are rejected. |
| `--http-version <1.1\|2\|3>` | Explicitly select DoH HTTP version (`1` is accepted for `1.1`) |
| `--http1`, `--http2`, `--http3` | DoH HTTP/1.1, HTTP/2, and HTTP/3 shortcuts |
| `--tls-server-name <name>` | Override TLS SNI and certificate verification name |
| `--tls-ca-file <path>` | Custom CA certificate bundle |
| `--insecure` | Skip TLS certificate verification (debugging only). The configured CA file is unused. `-v` reports this on stderr. |

- **Protocol selection** — Without a protocol flag or URI scheme, any `--doh-*` or `--http*` option selects DoH.
- **HTTP version** — By default a query negotiates HTTP/2 or HTTP/1.1 via ALPN. Request HTTP/3 explicitly with `--http3`, `--http-version 3` or a URI option. QUIC failure does not trigger HTTP/2 fallback.
- **TLS identity** — DoT, DoH and DoQ verify hostnames against DNS SANs and send SNI. IP targets use IP SANs without SNI. Use `--tls-server-name` to supply a different identity. Plain UDP and TCP reject TLS options.

### DNS Flags and EDNS

EDNS version 0 is enabled by default with a UDP payload size of 1232 bytes. Responses with `BADVERS` or `FORMERR` never trigger an automatic retry without EDNS.

| Option | Description |
|---|---|
| `--no-rd` | Clear RD (enabled by default) |
| `--cd` | Set CD |
| `--ad` | Set AD |
| `--dnssec` | Set DO to request DNSSEC records |
| `--no-edns` | Disable EDNS (enabled by default) |
| `--bufsize <n>` | EDNS UDP payload size, default `1232` |
| `--edns-option <code[:hex]>` | Append a raw EDNS option. Repeatable, including duplicate codes. |
| `--ecs <cidr\|ip\|0>` | IN only. Bare IPv4 and IPv6 addresses use `/24` and `/56`. `0` requests opt-out. |
| `--cookie[=hex]` | Generate a client cookie or supply `--cookie=<hex>` with 16 hex digits or an even length from 32 to 80. |
| `--nsid` | Request NSID |
| `--padding <n>` | Add `n` zero bytes. For UDP, the padded query must fit within `--bufsize`. An explicit `--bufsize` also limits padding on other transports. |

> [!NOTE]
> - `--no-edns` conflicts with `--dnssec`, `--ecs`, `--cookie`, `--nsid`, `--padding`, `--bufsize` and `--edns-option`.
> - `--dnssec` and `--ad` set request flags. Use `qiz verify` for local signature validation.

### Output, Timeouts, and Retries

| Option | Description |
|---|---|
| `-s, --short` | Print only Answer record values, without color. Incompatible with `--json` and `--verbose`. |
| `-j, --json` | Emit uncolored JSON with `server.resolved_ip` when available. Multi-type and file queries use a `responses` array. |
| `--color <auto\|always\|never>` | Control ANSI terminal color across all commands (default `auto`: checks TTY independently per stream, respects non-empty `NO_COLOR` and `TERM=dumb`) |
| `-v, --verbose` | Show DNS headers, sections, EDNS, transport details and wire hex. With `-j`, include `diagnostics`. |
| `-T, --timeout <n><ms\|s\|m\|h>` | Timeout per network attempt, default `5s`. Include the unit, e.g. `500ms`. System hostname lookup is separate. |
| `--retries <n>` | Retries after the first attempt (0–255). Defaults to 2 for ordinary queries and 0 for `bench`. |
| `--no-tcp-fallback` | Disable automatic TCP retry when a UDP response has `TC=1` (enabled by default; UDP only) |

Retries, TCP fallback and resolver failover can extend total time. `check` and `verify` also enforce overall deadlines.

**Query exit codes** — `0` for a valid DNS response (including `NXDOMAIN` and `SERVFAIL`), `1` for a failed query or any failed batch item, `2` for invalid arguments or file syntax.

<details>
<summary>Filter JSON output with jq</summary>

```sh
qiz example.com -j | jq '{rcode: .response.rcode, ip: .server.resolved_ip, timing}'
qiz example.com -t A,AAAA -j | jq '.responses[] | {query, response, error}'
```

**Query success does not guarantee an address.** Check the RCODE and the requested record type when a script depends on an answer. For example, this filter succeeds only if a `NOERROR` response contains an A record.

```sh
qiz example.com A -j | jq -e '.response | .rcode == "NOERROR" and any(.sections.answer[]; .type == "A")'
```

</details>

---

## Subcommands

### `qiz diff` — Multi-Server Response Diff

Compare two or more servers concurrently. The default comparison covers RCODE and normalized Answer records, ignoring order and TTL.

- **Plain addresses** share protocol, TLS and DoH settings. A global `-p` is valid only if no address includes a port.
- **Server URIs** must all include a scheme. Set the protocol, port, TLS and DoH options per URI. Global versions of these options and `--no-tcp-fallback` are rejected. Do not mix URIs and plain addresses.

```sh
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz diff @udp://192.168.1.1 @https://dns.google/dns-query#http2 example.com A
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A
qiz diff @1.1.1.1 @8.8.8.8 example.com A --compare answer,flags --ttl-tolerance 10s --json
```

| Option | Description |
|---|---|
| `@server`, `--server <server>` | Specify at least two servers. Compare a single record type or use `-r` for reverse lookup. |
| `--compare <section>` | Repeat or combine `answer` (default), `authority`, `additional`, `flags` and `ttl` with commas. `all` selects the first four. |
| `--ttl-tolerance <sec\|duration>` | Maximum allowed TTL spread in seconds or `<n>[s\|m\|h\|d]` (implies `ttl` comparison) |

TTL comparison requires a record section. `--compare ttl` alone selects Answer. To include TTL in a full comparison, use `--compare all,ttl`.

- A fixed `--bind` port allows one UDP and one TCP socket at most. DoQ and HTTP/3 use UDP. SOCKS5 also needs TCP for control. Omit the port to avoid conflicts.
- Exit codes — `0` when all responses match, `1` for differences or a failed lookup, `2` for invalid arguments.

### `qiz check` — Delegation & Authoritative NS Health Check

Inspect parent delegation and probe authoritative servers for reachability, authoritative answers, NS and glue consistency, SOA serial agreement, redundancy, TCP and EDNS support.

```sh
qiz check example.com
qiz check example.com --json
qiz check example.com --parent 192.5.6.30 --no-tcp-check -v
qiz check internal.example --root 10.0.0.53:5353
```

| Option | Description |
|---|---|
| `-R, --root <server>` | Custom starting root server (`<ip\|host>[:port]`); repeatable |
| `--parent <server>` | Query a parent authority directly, skipping the root walk. Repeat for multiple parents. |
| `--max-queries <n>` | Maximum DNS requests (including retries and TCP fallback), default `128` |
| `--no-tcp-check` | Skip TCP SOA connectivity check |
| `--no-edns-check` | Skip EDNS0 compatibility check |

- `check` manages UDP, TCP and EDNS probes. Use `--root` or `--parent` with an optional port instead of `@server`, `--port` or `--protocol`.
- A fixed source port is unsupported. For direct probes, `--bind` selects the IP family if neither `-4` nor `-6` is set.
- Budget or deadline exhaustion leaves checks incomplete. Untested endpoints do not count as unreachable. Missing glue evidence produces a warning. TCP checks require an authoritative SOA for the zone.
- Exit codes — `0` for `PASS` or `WARN`, `1` for `FAIL`, incomplete checks or runtime errors, `2` for invalid arguments.

### `qiz verify` — Local DNSSEC Chain Validation

Validate the DNSSEC chain locally for class `IN` using the built-in IANA root anchors by default. A recursive resolver supplies the records over any supported DNS transport (`RD=1`, `CD=1`, `DO=1`). Use `--iterative` to contact authoritative servers directly over UDP or TCP (`RD=0`).

```sh
qiz verify @1.1.1.1 example.com A
qiz verify @https://1.1.1.1/dns-query example.com AAAA -v
qiz verify @tls://1.1.1.1 dnssec-failed.org A --json
qiz verify --iterative example.com A -v
qiz verify --iterative --root 10.0.0.53:5353 internal.example A --no-default-anchors --trust-anchor-file bind.anchors
```

| Option | Description |
|---|---|
| `-i, --iterative` | Resolve and validate iteratively from root servers (UDP/TCP only; mutually exclusive with `@server`/`--server`, `--port`, TLS, and DoH options) |
| `-R, --root <server>` | Custom starting root server (`<ip\|host>[:port]` or `[ipv6]:port`) with `--iterative`; repeatable |
| `--trust-anchor <record>` | Inline `DS` or `DNSKEY` trust anchor; repeatable |
| `--trust-anchor-file <path>` | Load trust anchors from plain `DS`/`DNSKEY` text, BIND 9 `trust-anchors`, or IANA `root-anchors.xml` (1 MiB limit); repeatable |
| `--no-default-anchors` | Disable built-in IANA root trust anchors (requires at least one custom anchor) |
| `--verify-time <time>` | RRSIG check time only. Accepts UTC ISO 8601, `YYYYMMDDHHMMSS`, Unix seconds or relative offsets such as `-1h` and `+2d`. |
| `--max-queries <n>` | Maximum DNS requests per verification (including retries and TCP fallback), default `64` |

**Exit codes:**

| Exit Code | Meaning |
|---:|---|
| `0` | `SECURE` or proven `INSECURE` (including `SECURE + NXDOMAIN`/`NODATA`) |
| `1` | `BOGUS`, `INDETERMINATE`, or runtime/budget `ERROR` |
| `2` | Invalid/conflicting arguments or trust-anchor configuration error |

> [!NOTE]
> - The most specific matching custom anchor takes precedence. If validation fails, qiz does not retry with a parent or root anchor.
> - DS and DNSKEY lookups for the trust chain omit ECS, including raw EDNS option 8.
> - `verify` requires EDNS and controls RD, CD, AD and DO. It accepts one record type and rejects `--short` and `--file`.

### `qiz trace` — Iterative Trace

Trace a delegation over UDP or TCP, starting from built-in root hints or one or more `-R, --root <host>[:port]` servers. Use `[ipv6]:port` for IPv6 with a port. Iterative queries clear RD and set DO when EDNS is enabled. The trace displays DNSSEC records without validating signatures.

```sh
qiz trace example.com A
qiz trace example.com A --json
qiz trace example.com AAAA --tcp --max-queries 32
qiz trace internal.example A --root 10.0.0.53 --root 10.0.0.54:5353
qiz trace -r 1.1.1.1 --verbose
```

- `--max-queries` defaults to `64` and includes retries and TCP fallback. Use `--json` for a structured record of each hop.
- Without usable glue, qiz resolves NS addresses iteratively through custom roots. With built-in roots it reports when it uses the system resolver (`RD=1`). Direct queries to a loopback resolver omit a non-loopback source binding and its port.
- On timeout, `FORMERR`, `SERVFAIL`, `NOTIMP` or `REFUSED`, qiz tries the next name server.
- By default the trace stops at a cross-zone CNAME. Use `--follow-cname` to restart in the target zone with loop detection.
- Exits `0` only on an authoritative `NOERROR` or authoritative `NXDOMAIN` response; exits non-zero otherwise.
- Rejects `@server`/`--server`, `--port`, `--file`, `--short`, DoT/DoH/DoQ, and RD/DO overrides.

### `qiz whois` — RDAP Registration Lookup

Queries RDAP registration records for IPv4, IPv6, CIDR, ASN, and domain targets.

```sh
qiz whois 8.8.8.8
qiz whois 2001:4860:4860::8888
qiz whois 8.8.8.0/24
qiz whois AS15169 --json
qiz whois example.com -v
qiz whois --rdap-base https://rdap.arin.net/registry/ 8.8.8.8
```

- By default qiz tries ARIN Bootstrap → RDAP.org → RDAP.net. Use `--rdap-base <https-url>` to query a specific service directly.
- Each service has a `3s` timeout including redirects. Override it with `-T, --timeout`. Use `-4`, `-6`, `--bind`, `--proxy`, `--tls-ca-file`, `--insecure` or `--no-idn` as needed. DNS server options and `--retries` are unavailable.
- On success, `-j` prints the original RDAP JSON. Use `-v` for notices and links, or `-jv` to include lookup attempts on error.
- Exit codes — `0` for success, `1` for a missing record or service/network failure, `2` for invalid arguments.

### `qiz bench` — Lightweight DNS Benchmark

Measure one DNS server. Use a server you own or have permission to test. The examples assume a local DNS service on port 5353. Without an explicit target, UDP and TCP use the first system DNS server.

```sh
qiz bench @127.0.0.1:5353 example.com A -c 100 -C 4
qiz bench @127.0.0.1:5353 example.com -d 10s --rate 20 --warmup 1s --progress
qiz bench @127.0.0.1:5353 -f queries.txt --file-mode random --seed 7 -c 100 \
  --fail timeout,network --jsonl results.jsonl -j
```

| Option | Description |
|---|---|
| `-c, --count <n>` | Target query count, default `1000` (mutually exclusive with `--duration`) |
| `-d, --duration <n><ms\|s\|m\|h>` | Time-limited run, unit required (e.g., `30s`, `5m`) |
| `-C, --concurrency <n>` | Maximum concurrent queries, default `1` |
| `--rate <qps>` | Limit the number of queries started per second across all workers. Unlimited by default. |
| `--connections <n>` | Protocol connection/session pool size, auto-sized from concurrency by default |
| `--warmup <n\|duration>` | Warmup count or duration run before measurement (excluded from `--count`/`--duration` and stats) |
| `-f, --file <path>` | Same file and stdin rules as query. With `-t`, all lines must omit the type. |
| `--file-mode <cycle\|random>` | Requires a file. Cycle in order (default) or sample with replacement. |
| `--shuffle` | Shuffle file rows once before selection. Requires `--file`. |
| `--random-label <1..63>` | Prepend a random label of this length. Incompatible with `-r`. |
| `--seed <n>` | Requires `--file-mode random`, `--shuffle` or `--random-label` |
| `--progress` | Periodic progress on stderr |
| `-v, --verbose` | Show configuration and error counts. With `-j`, include `bench.diagnostics`. |
| `--fail <condition>` | Failure criteria (repeatable or comma-separated): `timeout`, `network`, `rcode`, `negative`, `idmismatch`, `validation`, `all`, or `any` |
| `-j, --json` / `--jsonl <path>` | Print a summary / write one line per measured query. The first JSONL write replaces existing contents. The output must not refer to the query input or CA file, even through a hard link. |

**Key behavior:**

- Retries default to `0`. A fixed source port requires `--connections 1` or the default pool with concurrency 1. The command rejects `--proxy`, `--short`, `--search` and `--ndots`.
- DoH negotiates HTTP/2 or HTTP/1.1 by default. A failed ALPN probe stops the run. JSON reports `bench.server.http_version`. With `-jv`, `bench.diagnostics.execution` identifies the execution mode.
- `--fail negative` counts `NXDOMAIN` and `NODATA`. A complete `NOERROR` response counts as `NODATA` if it lacks the requested type and has an authority SOA, or if the answer is empty and the authority section has no NS. A referral alone does not count.
- `--fail rcode` matches any nonzero RCODE. An `NXDOMAIN` response counts toward `success`, `rcode_error` and `negative`. Both `--fail all` and `--fail any` enable every condition. Any match causes exit `1` after measurement.
- Repeated types act as weights, e.g. `-t A,A,AAAA` schedules two A queries for each AAAA query.
- With the same input and `--seed`, random rows and labels match by JSONL `token` across concurrency levels and warmup settings. Completion order and the number of requests in a timed run may differ.
- If `--connections` exceeds `--concurrency`, qiz warns on stderr. Multiplexed runs cap connections at the concurrency limit. Serial and worker pool runs cycle through the configured connections.
- During measurement, `Ctrl+C` stops new queries, prints a partial summary (`bench.interrupted` is `true` in JSON) and exits `130`. A second signal terminates immediately.
- `qps` counts valid responses per second, including `NXDOMAIN` and `SERVFAIL`. `attempt_qps` counts completed queries (successes and failures) per second. Retries do not count separately. Zero valid responses cause exit `1`.

<details>
<summary>Latency percentiles and JSON Lines examples</summary>

Latency percentiles are estimates from a fixed-memory histogram. The second command filters failures from `results.jsonl` created above.

```sh
qiz bench @127.0.0.1:5353 example.com -c 100 -j | jq '.bench | {qps, p95_ms, failed}'
jq 'select(.ok == false) | {token, name, error}' results.jsonl
```

</details>

---

## Prebuilt Releases

Download archives and `SHA256SUMS` from [GitHub Releases](https://github.com/opswill/qiz/releases). Each platform ships one `ReleaseFast` archive without an optimization suffix.

```sh
# Verify and extract example (Linux x86_64 musl)
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf qiz-linux-x86_64-musl.tar.gz
./linux-x86_64-musl/qiz --version
./linux-x86_64-musl/qiz example.com
```

Add the extracted directory to `PATH` to run `qiz` from anywhere. In PowerShell, quote arguments starting with `@`.

<details>
<summary>macOS and Windows installation</summary>

**macOS** — For Intel, replace `aarch64` with `x86_64` in both commands.

```sh
tar -xzf qiz-macos-aarch64.tar.gz
./macos-aarch64/qiz --version
```

**Windows PowerShell**

```powershell
tar -xzf qiz-windows-x86_64.tar.gz
.\windows-x86_64\qiz.exe --version
```

</details>

> [!TIP]
> - Release binaries target `-Dcpu=baseline`, strip debug symbols by default, and statically link their C dependencies. Use `-Doptimize=small` when building from source if binary size matters more.
> - On Linux, prefer `musl` for a fully static binary with zero libc runtime dependencies, or choose `gnu` when integrating with system glibc/NSS.

---

## Building from Source

### Requirements

- **Zig**: [0.17.1+](https://ziglang.org/download/) (optimize modes: `debug`, `safe`, `fast`, `small`)
- **OS baselines**: Linux 5.10, FreeBSD 14, Windows 10 (default GNU ABI, no WSL needed), macOS 15
- **C dependency build tools** (first-time BoringSSL, nghttp2, ngtcp2, nghttp3 build): Git, CMake 3.24+, Ninja, Perl (plus NASM for BoringSSL assembly acceleration on Windows x86 / x86_64 targets)

### Build and Package

```sh
zig build deps-fetch          # Shallow-fetch C dependencies into deps/src/ using the root deps.lock
zig build deps                # Build and verify static C dependencies for the selected target
zig build                     # Build qiz (default: native, debug)
zig build -Doptimize=fast     # Performance-optimized build

# Build dependencies for the packaging target first
zig build deps -Dtarget=x86_64-linux-musl
zig build package -Dtarget=x86_64-linux-musl -Doptimize=small
```

On Unix, run `./zig-out/bin/qiz --version` after a native build. On Windows, use `.\zig-out\bin\qiz.exe --version`. The package and checksum appear in `releases/`.

<details>
<summary>Additional build commands and dependency environment variables</summary>

```sh
zig build run -- @1.1.1.1 example.com A
zig build deps -Dtarget=x86_64-windows-gnu
zig build deps-fingerprint -Dtarget=x86_64-windows-gnu
zig build deps-verify -Dtarget=x86_64-windows-gnu
zig build doctor
```

- Only run `zig build deps-resolve` to update dependency versions. Review the lock file before fetching sources.
- `zig build clean` removes build outputs and the local cache. `clean-deps` removes dependency builds and installations. `clean-all` removes all generated directories.
- `deps-fetch` reads `deps.lock`. `deps` builds from the locked sources without downloading. Rebuild if the dependency fingerprint changes.
- `-Ddeps-path` overrides `deps/install/<triple>` for the selected target. Use `deps-verify` to check an existing installation offline.
- Dependency environment variables: `QIZ_{BORINGSSL,NGHTTP2,NGTCP2,NGHTTP3}_URL` (mirrors for resolve and fetch), `QIZ_<LIB>_REF` / `QIZ_<LIB>_TAG_PATTERN` (only for `deps-resolve`; `0.*` default for BoringSSL, `v*` for others), `QIZ_DEPS_JOBS` (CMake parallelism), and `ZIG_SYSROOT` (or `-Dsysroot=<path>`).

</details>

### Supported Targets

| OS | `-Dtarget` | Package Platform (`<platform>`) | Notes |
|---|---|---|---|
| **Linux** | `x86_64-linux-gnu` | `linux-x86_64-gnu` | x86_64, dynamically linked glibc |
| **Linux** | `x86_64-linux-musl` | `linux-x86_64-musl` | x86_64, fully static binary (musl) |
| **Linux** | `aarch64-linux-gnu` | `linux-aarch64-gnu` | ARM64, dynamically linked glibc |
| **Linux** | `aarch64-linux-musl` | `linux-aarch64-musl` | ARM64, fully static binary (musl) |
| **Linux** | `riscv64-linux-gnu` | `linux-riscv64-gnu` | RISC-V 64, dynamically linked glibc |
| **Linux** | `riscv64-linux-musl` | `linux-riscv64-musl` | RISC-V 64, fully static binary (musl) |
| **Linux** | `arm-linux-gnueabihf` | `linux-arm-gnueabihf` | 32-bit ARM hard-float, dynamically linked glibc |
| **Linux** | `arm-linux-musleabihf` | `linux-arm-musleabihf` | 32-bit ARM hard-float, fully static binary (musl) |
| **Linux** | `x86-linux-gnu` | `linux-x86-gnu` | x86 (32-bit), dynamically linked glibc |
| **Linux** | `x86-linux-musl` | `linux-x86-musl` | x86 (32-bit), fully static binary (musl) |
| **FreeBSD** | `x86_64-freebsd` | `freebsd-x86_64` | x86_64 (FreeBSD 14+) |
| **FreeBSD** | `aarch64-freebsd` | `freebsd-aarch64` | ARM64 (FreeBSD 14+) |
| **Windows** | `x86_64-windows-gnu` | `windows-x86_64` | x86_64 (GNU ABI) |
| **Windows** | `aarch64-windows-gnu` | `windows-aarch64` | ARM64 (GNU ABI) |
| **Windows** | `x86-windows-gnu` | `windows-x86` | x86 32-bit (GNU ABI) |
| **macOS** | `x86_64-macos` | `macos-x86_64` | Intel (requires macOS SDK/sysroot) |
| **macOS** | `aarch64-macos` | `macos-aarch64` | Apple Silicon (requires macOS SDK/sysroot) |

---

## Testing

```sh
zig build format                      # Format Zig sources
zig build format -Dfmt-check=true     # Check formatting only
zig build test                        # Module tests and source-boundary checks (offline)
zig build test -Dtest-filter=cli      # Substring filter (repeatable across all suites)
zig build test-integration            # Local binary CLI / DoT / DoH1-3 / DoQ / verify tests (offline)
zig build test-build                  # Host build-system regressions (offline; needs Git/CMake/Ninja)
zig build test-network                # Public protocol, subcommand, and verify canaries (requires internet)
zig build test-all                    # Run all four test suites
```

Use `-Dtest-filter=<substring>` repeatedly to select tests and `-Dtest-timeout=<seconds>` to adjust the default 300-second timeout. `test-all` includes public network tests.
