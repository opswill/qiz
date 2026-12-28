<div align="center">

# qiz

**Query in Zig.** *Pronounced like **quiz**.*

A fast, cross-platform, multi-protocol DNS toolkit with local DNSSEC validation, diagnostics, and benchmarking. Built with Zig.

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
  <a href="README.md">中文</a> · <strong>English</strong>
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
qiz @1.1.1.1 -f domains.txt -t A,AAAA
qiz @https://dns.google/dns-query example.com A --http2
qiz @https://dns.adguard-dns.com/dns-query example.com A --http3
qiz @quic://dns.adguard-dns.com example.com A --tls-server-name dns.adguard-dns.com

# Response diff, delegation check, DNSSEC validation, trace, RDAP, and benchmarking
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz check example.com
qiz verify @1.1.1.1 example.com A
qiz verify --iterative example.com A -v
qiz trace example.com A
qiz whois 8.8.8.8
qiz bench @1.1.1.1 example.com A --count 10000 --concurrency 100
```

> [!NOTE]
> - When no server is given, UDP and TCP use the system resolver; DoT, DoH, and DoQ require an explicit server.
> - `qiz -h` shows query help; `diff`, `check`, `verify`, `trace`, `whois`, and `bench` each have their own `-h` help. `-V`/`--version` is supported only on the top-level `qiz` command.
> - `diff`, `check`, `verify`, `trace`, `whois`, and `bench` are parsed as subcommands when given as the first argument; use a trailing dot to query those literal names (e.g., `qiz trace. A`).

---

## DNS Query

### Query Targets

`type` defaults to `A (1)` and `class` defaults to `IN (1)`. Names are case-insensitive; types accept `TYPE<n>` or decimal numbers, and classes accept `CLASS<n>` or decimal numbers, with `n` in `0–65535`. For example, `-t HTTPS`, `-t TYPE65`, and `-t 65` are equivalent, as are `--class IN`, `--class CLASS1`, and `--class 1`.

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
| `@server`, `--server <server>` | Single DNS server (`@host`, `@host:port`, `@[::1]:53`, or `<scheme>://host[:port][/path][#opts]`; defaults to system resolver) |
| `-p, --port <port>` | Override server port |
| `-t, --type <type>` | Query type, default `A` (repeatable or comma-separated in `query` and `bench`, e.g. `-t A,AAAA`) |
| `--class <class>` | Query class, default `IN` |
| `-r, --reverse <ip>` | Reverse PTR lookup (IPv4 or IPv6) |
| `-f, --file <path>` | Batch query file (or `-` for stdin) with `name [type] [class]` per line (`#` comments supported; 1 MiB limit) |
| `--search` | Use `ndots` to order the bare name and search-domain candidates. Continue on `NXDOMAIN`. Off by default. FQDNs and reverse lookups skip expansion. |
| `--ndots <n>` | Dot threshold (`0..15`) for search-list ordering (defaults to system config or `1`; implies `--search`) |
| `--no-idn` | Disable Punycode conversion for Unicode labels (enabled by default; does not run full IDNA2008 validation) |
| `-h, --help` | Show help |
| `-V, --version` | Show version (top-level `qiz` only) |
| `-v, --verbose` | Print full DNS header, sections, EDNS, transport/TLS/HTTP diagnostics, and wire hex |

Both query and bench validate the file before sending requests. A malformed line reports its line number and exits with code `2`. Batch query JSON streams the `responses` array in input order. A failed lookup gets an error entry and processing continues.

> [!NOTE]
> - In normal query mode, `--file` cannot be combined with a positional `name` or explicit `--class`; single, repeatable, or comma-separated `-t/--type` may be supplied for untyped lines (lines that already include a type conflict with `--type`).
> - For batch input, use `-j` to associate results with names and types. `-s` emits only values. An invalid name or oversized padded packet in a single query exits 2. A batch continues after individual failures and exits 1 if any query failed.
> - CLI parsing enforces strict no-last-wins rules: repeating any non-repeatable option (including short/long aliases) fails with `DuplicateOption`, and mutually exclusive options or conflicting single-server URI overrides fail with `OptionConflict` (exit code `2`).

### Protocols and Networking

| Option | Description |
|---|---|
| `-P, --protocol <p>` | Select transport: `udp`, `tcp`, `dot`, `doh`, `doq` |
| `--udp`, `--tcp`, `--dot`, `--doh`, `--doq` | Transport shortcuts |
| `-4, --ipv4`, `-6, --ipv6` | Force IPv4 or IPv6 |
| `--bind <addr>` | Bind local source address and optional port (`addr[#port]`, `ipv4:port`, or `[ipv6]:port`) |
| `--proxy <socks5://[user:pass@]host:port>` | SOCKS5 proxy (port required; UDP/DoH3/DoQ require UDP ASSOCIATE support) |

**Server URIs, default ports, and per-server `#fragment` overrides:**

| URI | Protocol | Default Port |
|---|---|---:|
| `udp://host` | UDP | `53` |
| `tcp://host` | TCP | `53` |
| `tls://host` | DoT | `853` |
| `https://host/path` | DoH | `443` |
| `quic://host` | DoQ | `853` |

- URI schemes select the transport and default port automatically (no need to also pass `--dot`/`--doh`/`--doq`).
- Explicit-scheme `@server` URIs accept trailing `#<opt>[=<val>][&...]` overrides (`&`-separated, RFC 3986 `%XX` percent-decoded without treating `+` as space) reusing existing option names:
  - **TLS (DoT / DoH / DoQ)**: `tls-server-name=<name>`, `tls-ca-file=<path>`, `insecure`
  - **DoH**: `http-version=<1.1|2|3>`, `http1` / `http2` / `http3`, `doh-method=<post|get>`, and repeatable `doh-header=<name:value>` (distinct header names merge with global `--doh-header`; same-name headers conflict)
- In single-server commands, an explicit URI port, path, or `#<opt>` conflicts with the corresponding global CLI option (`OptionConflict`, no silent override); `#fragment` is stripped from diagnostics.

```sh
# Compare HTTP/2 vs HTTP/3 against the same DoH endpoint
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A

# Per-server custom CA, SNI, and auth header for private DoH/DoT endpoints (encode literal '&' as %26)
qiz diff \
  '@https://10.0.0.1/dns-query#http2&tls-ca-file=/etc/pki/ca.pem&doh-header=Authorization: Bearer tok_a' \
  '@tls://10.0.0.2#tls-server-name=dns.internal&insecure' \
  example.com A
```

### DoH, DoT, DoQ, and TLS

| Option | Description |
|---|---|
| `--doh-path <path>` | DoH endpoint path (must start with `/`), default `/dns-query` |
| `--doh-method <post\|get>` | DoH HTTP method, default `post` |
| `--doh-header <name:value>` | Custom DoH HTTP header (repeatable; supported by DoH1/DoH2/DoH3 across `query`, `diff`, `verify`, and `bench`); rejects `Host`, `Content-Length`, `Content-Type`, `Accept`, and hop-by-hop headers |
| `--http-version <1.1\|2\|3>` | Explicitly select DoH HTTP version (`1` is accepted for `1.1`) |
| `--http1`, `--http2`, `--http3` | DoH HTTP/1.1, HTTP/2, and HTTP/3 shortcuts |
| `--tls-server-name <name>` | Override TLS SNI and certificate verification name |
| `--tls-ca-file <path>` | Custom CA certificate bundle |
| `--insecure` | Skip TLS certificate verification (debugging only). The configured CA file is unused. `-v` reports this on stderr. |

- **Implicit DoH**: When no protocol is specified explicitly, any `--doh-*` or `--http*` option implies `--doh`.

- **DoH version negotiation**: When no HTTP version is specified in normal query mode, a single TLS handshake offers `h2,http/1.1` via ALPN and runs DoH2 or DoH1 according to the server's choice. HTTP/3 is never probed automatically; `--http3` must be specified explicitly and does not fall back to HTTP/2 on QUIC failure.
- **TLS identity verification**: TLS options apply only to DoT, DoH, and DoQ (using them with UDP/TCP fails with a protocol conflict). Without `--tls-server-name`, IP targets verify certificate IP SANs without sending SNI, and hostname targets verify DNS SANs with SNI; TCP TLS and QUIC behave identically.

### DNS Flags and EDNS

EDNS is enabled by default with a `1232`-byte UDP payload size. `BADVERS`/`FORMERR` responses never trigger silent no-EDNS fallback.

| Option | Description |
|---|---|
| `--no-rd` | Clear RD (enabled by default) |
| `--cd` | Set CD |
| `--ad` | Set AD |
| `--dnssec` | Set EDNS DO bit |
| `--no-edns` | Disable EDNS (enabled by default) |
| `--bufsize <n>` | EDNS UDP payload size, default `1232` |
| `--edns-option <code[:hex]>` | Add raw EDNS option; repeatable |
| `--ecs <cidr\|ip\|0>` | Send EDNS Client Subnet (bare IPs default to `/24` or `/56`; `0` sends opt-out) |
| `--cookie[=hex]` | Send DNS Cookie (auto-generated when value is omitted; pass explicit value as `--cookie=<hex>`) |
| `--nsid` | Request NSID |
| `--padding <n>` | Add fixed-length EDNS padding |

> [!NOTE]
> `--no-edns` cannot be combined with DNSSEC, ECS, Cookie, NSID, padding, bufsize, or raw EDNS options.

### Output, Timeouts, and Retries

| Option | Description |
|---|---|
| `-s, --short` | Print answer RDATA only (mutually exclusive with `--json` and `--verbose`; never colorized) |
| `-j, --json` | Emit a JSON document (includes `resolved_ip`; with `-v/--verbose`, includes `diagnostics`; multi-type and `--file` emit a `responses` array; never colorized) |
| `--color <auto\|always\|never>` | Control ANSI terminal color across all commands (default `auto`: checks TTY independently per stream, respects non-empty `NO_COLOR` and `TERM=dumb`) |
| `-v, --verbose` | Append header, full sections, EDNS, TLS/DoH diagnostics, and wire hex to human output |
| `-T, --timeout <n><ms\|s\|m\|h>` | Per-query network timeout (unit required, e.g. `2s`, `500ms`), default `5s` (excludes system hostname lookup) |
| `--retries <n>` | Retry count (`2` by default for query, `0` for `bench`) |
| `--no-tcp-fallback` | Disable automatic TCP retry when a UDP response has `TC=1` (enabled by default; UDP only) |

`--timeout` applies per network attempt. Retries, TCP fallback and resolver failover can increase total time. `check` and `verify` also enforce an overall deadline. Raw EDNS options keep duplicates. `verify` excludes ECS (including raw code 8) from DS and DNSKEY chain requests.

---

## Subcommands

### `qiz diff` — Multi-Server Response Diff

Queries two or more DNS servers concurrently and compares their responses. By default it compares RCODE and normalized, sorted Answer RRsets (ignoring dynamic TTL and record order). Supports two strictly isolated modes: **plain homogeneous mode** (all servers omit URI schemes and share global protocol/port/TLS/DoH flags) and **URI scheme mode** (all servers include `scheme://` with per-server ports, paths, and `#opts`; half-mixing plain and scheme servers or passing global transport flags is disallowed).

```sh
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz diff @udp://192.168.1.1 @https://dns.google/dns-query#http2 example.com A
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A
qiz diff @1.1.1.1 @8.8.8.8 example.com A --compare answer,flags --ttl-tolerance 10s --json
```

| Option | Description |
|---|---|
| `@server`, `--server <server>` | DNS servers to compare (at least 2 required; supports `udp://`, `tcp://`, `tls://`, `https://`, `quic://`, and `#fragment` per-server overrides) |
| `--compare <section>` | Comparison scope: `answer`, `authority`, `additional`, `flags`, `ttl`, or `all` (`all` covers the first four, excluding `ttl`; repeatable or comma-separated; default `answer`) |
| `--ttl-tolerance <sec\|duration>` | Maximum allowed TTL spread in seconds or `<n>[s\|m\|h\|d]` (implies `ttl` comparison) |

- Supports `-r/--reverse`, `-v/--verbose`, `--json`, and DNS/EDNS/network options; in plain mode global transport/TLS/DoH flags are supported (DoH flags imply `--doh`, and `-p` conflicts with explicit `@host:port`); rejects `--file`, multiple `-t/--type`, `--short`, `--search`/`--ndots`, and `-V`.
- With a fixed `--bind` port, concurrent targets can use at most one UDP and one TCP socket. DoQ and HTTP/3 use UDP. SOCKS5 requires a TCP control socket even for UDP. Omit the port to avoid contention during TCP fallback.
- Exit codes: `0` = all servers responded and matched; `1` = responses differed or any server failed; `2` = invalid arguments.

### `qiz check` — Delegation & Authoritative NS Health Check

Discovers parent delegation (NS + glue) from root hints (or `--parent`) and probes every IP (IPv4/IPv6) of every delegated authoritative NS for reachability, `AA=1` authority, redundancy, Parent vs Child NS match, in-bailiwick glue consistency, SOA serial agreement, TCP connectivity, and EDNS0 support.

```sh
qiz check example.com
qiz check example.com --json
qiz check example.com --parent 192.5.6.30 --no-tcp-check -v
qiz check internal.example --root 10.0.0.53:5353
```

| Option | Description |
|---|---|
| `-R, --root <server>` | Custom starting root server (`<ip\|host>[:port]`); repeatable |
| `--parent <server>` | Direct parent authoritative server (`<ip\|host>[:port]`); repeatable |
| `--max-queries <n>` | Maximum DNS requests (including retries and TCP fallback), default `128` |
| `--no-tcp-check` | Skip TCP SOA connectivity check |
| `--no-edns-check` | Skip EDNS0 compatibility check |
- Running out of requests or time leaves checks incomplete and returns exit code `1`. Untested endpoints do not count as unreachable. Glue is checked per endpoint and selected address family. Missing evidence produces a warning. TCP SOA requires an authoritative SOA record for the zone.
- Parallel probes require `--bind` without a fixed port. For direct connections the bind address selects the IP family when `-4` and `-6` are omitted.
- Exit codes: `0` = `PASS` or `WARN` (no `FAIL` checks); `1` = one or more `FAIL` checks or runtime error; `2` = invalid arguments.

### `qiz verify` — Local DNSSEC Chain Validation

Performs full local DNSSEC trust-chain and cryptographic signature validation (`IN` class only, with built-in IANA root trust anchors). By default it uses recursive-assisted mode across all five DNS transports and SOCKS5 (`EDNS=on, DO=1, RD=1, CD=1`). With `--iterative`, it resolves and validates directly from authoritative root servers over UDP/TCP (`RD=0`). `--ecs` is attached only to target and CNAME/DNAME queries, never to `DS`/`DNSKEY` trust-chain queries.

```sh
qiz verify @1.1.1.1 example.com A
qiz verify @https://1.1.1.1/dns-query example.com AAAA -v
qiz verify @tls://1.1.1.1 dnssec-failed.org A --json
qiz verify --iterative example.com A -v
qiz verify --iterative --root 10.0.0.53:5353 internal.example A --no-default-anchors --trust-anchor-file bind.anchors
qiz verify @1.1.1.1 example.com A --verify-time 2026-12-09T00:00:00Z --max-queries 32
```

| Option | Description |
|---|---|
| `-i, --iterative` | Resolve and validate iteratively from root servers (UDP/TCP only; mutually exclusive with `@server`/`--server`, `--port`, TLS, and DoH options) |
| `-R, --root <server>` | Custom starting root server (`<ip\|host>[:port]` or `[ipv6]:port`) with `--iterative`; repeatable |
| `--trust-anchor <record>` | Inline `DS` or `DNSKEY` trust anchor; repeatable |
| `--trust-anchor-file <path>` | Load trust anchors from plain `DS`/`DNSKEY` text, BIND 9 `trust-anchors`, or IANA `root-anchors.xml` (1 MiB limit); repeatable |
| `--no-default-anchors` | Disable built-in IANA root trust anchors (requires at least one custom anchor) |
| `--verify-time <time>` | Override RRSIG validity check time (UTC ISO-8601, `YYYYMMDDHHMMSS`, Unix seconds, or `[+-]<n><s\|m\|h\|d>`); does not affect TLS verification |
| `--max-queries <n>` | Maximum DNS requests per verification (including retries and TCP fallback), default `64` |

**Exit codes:**

| Exit Code | Meaning |
|---:|---|
| `0` | `SECURE` or proven `INSECURE` (including `SECURE + NXDOMAIN`/`NODATA`) |
| `1` | `BOGUS`, `INDETERMINATE`, or runtime/budget `ERROR` |
| `2` | Invalid/conflicting arguments or trust-anchor configuration error |

> [!NOTE]
> Custom trust anchors match by longest zone suffix and never silently fall back to parent or root anchors on failure. Supports default human output, `-v`, and `--json`; rejects `--short`, `-V`, `--no-edns`, RD/CD/AD/DO overrides, and `--file`.

### `qiz trace` — Iterative Trace

Standalone iterative UDP/TCP trace starting from built-in root hints or repeatable `-R, --root <ip|host>[:port]` servers. Iterative requests use `RD=0`, and `DO=1` when EDNS is enabled; displays DNSSEC records without performing local cryptographic validation.

```sh
qiz trace example.com A
qiz trace example.com A --json
qiz trace example.com AAAA --tcp --max-queries 32
qiz trace internal.example A --root 10.0.0.53 --root 10.0.0.54:5353
qiz trace -r 1.1.1.1 --verbose
```

- `--max-queries <n>` defaults to `64` (including retries and TCP fallbacks); supports `--json` (structured per-hop delegation chain), CD/AD, EDNS, `-4/-6`, `--bind`, `--proxy`, `--timeout`, `--retries`, and `-v`.
- When NS glue is unavailable, resolves NS addresses iteratively via custom `--root` servers or falls back to the system resolver for built-in root hints (noted in output); fails over to the next NS on timeout or `FORMERR`/`SERVFAIL`/`NOTIMP`/`REFUSED`; does not follow cross-zone CNAME chains by default (pass `--follow-cname` to restart iterative trace across zones with loop detection). System lookups set `RD=1`. Direct lookups to a loopback resolver omit the source address and port when `--bind` specifies a non-loopback address.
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

- Follows ARIN Bootstrap → RDAP.org → RDAP.net by default; `--rdap-base <https-url>` targets an endpoint directly.
- The default timeout per RDAP service, including redirects, is `3s` (overridable via `--timeout <n><ms|s|m|h>`); supports `-4/-6`, `--bind`, `--proxy`, `--tls-ca-file`, `--insecure`, `--no-idn`, `--json`, and `-v`.

### `qiz bench` — Lightweight DNS Benchmark

Benchmarks all supported DNS transports, defaulting to `--count 1000`, `--retries 0`, and `--concurrency 1`.

```sh
qiz bench @1.1.1.1 example.com A --count 10000 --concurrency 100
qiz bench @1.1.1.1 --file queries.txt --count 10000 --file-mode random --seed 7
qiz bench @https://dns.google/dns-query example.com A --http2 --connections 4 --concurrency 100
qiz bench @quic://dns.adguard-dns.com example.com A --connections 4 --concurrency 100
```

| Option | Description |
|---|---|
| `-c, --count <n>` | Target query count, default `1000` (mutually exclusive with `--duration`) |
| `-d, --duration <n><ms\|s\|m\|h>` | Time-limited run, unit required (e.g., `30s`, `5m`) |
| `-C, --concurrency <n>` | Maximum in-flight queries, default `1` |
| `--rate <qps>` | Global dispatch rate limit |
| `--connections <n>` | Protocol connection/session pool size, auto-sized from concurrency by default |
| `--warmup <n\|duration>` | Warmup count or duration run before measurement (excluded from `--count`/`--duration` and stats) |
| `-f, --file <path>` | Query dataset file or `-` for stdin (1 MiB limit; excludes positional `name` and `--class`; repeatable or comma-separated `--type` supplies types for untyped lines) |
| `--file-mode <cycle\|random>` | File traversal mode, default `cycle` |
| `--shuffle` / `--seed <n>` | Shuffle dataset on startup / reproducible RNG seed |
| `--random-label <len>` | Prepend a random leftmost label per query (max 63) |
| `--progress` | Print live progress, window QPS, and failure count to stderr every 500 ms |
| `-v, --verbose` | Print detailed configuration and error breakdown (with `--json`, adds `diagnostics` object) |
| `--fail <condition>` | Failure criteria (repeatable or comma-separated): `timeout`, `network`, `rcode`, `negative`, `idmismatch`, `validation`, `all`, or `any` |
| `-j, --json` / `--jsonl <path>` | Summary JSON / per-query JSON Lines. The first measured write replaces prior contents. The output must differ from the query input and CA file, including aliases. |

**Key behavior:**

- DoH benchmarks negotiate HTTP/2 or HTTP/1.1 via ALPN by default (matching regular queries); pass `--http1`, `--http2`, or `--http3` explicitly (or `#http1`/`#http2`/`#http3` in `@https://...`) to force a version. Both the human header (`DoH/1.1`, `DoH/2`, `DoH/3`) and `bench.server.http_version` in `--json` output report the active HTTP version. A failed ALPN probe stops the benchmark before measurement.
- `--duration` and time-based `--warmup` accept up to `18446744073709ms`.
- `--fail negative` counts `NXDOMAIN` and `NODATA`. A complete `NOERROR` response counts as `NODATA` if it lacks the requested type and has an authority SOA, or if the answer is empty and the authority section has no NS. A referral alone does not count.
- `--fail all` and `--fail any` enable every condition. A single match triggers exit 1.
- `cycle` visits rows in order. `random` samples with replacement. `--shuffle` permutes the input once before either mode. Repeated types act as weights in bench.
- With the same input and `--seed`, random rows and labels match by JSONL `token` across concurrency levels and warmup settings. Completion order and the number of requests in a timed run may differ.
- `-v` reports the measured execution mode. `-jv` includes `diagnostics.execution` (`serial`, `worker_pool`, or `multiplexed`). File input, random labels or rate limits can change the execution mode.
- When `--connections` exceeds `--concurrency`, `qiz` prints a notice/warning on `stderr` (multiplexed modes cap effective connections at concurrency; serial/worker pools cycle across the configured connections).
- First `Ctrl+C` (`SIGINT`/`SIGTERM`) stops dispatching new queries, prints partial statistics (`"interrupted":true` in JSON), and exits `130`; a second signal terminates immediately.
- Latency percentiles are approximated with a fixed-memory histogram (`percentiles_approximate` in JSON); `qps` counts successful responses, `attempt_qps` counts all attempts, and a run with zero successes exits non-zero.

---

## Prebuilt Releases

Download archives and `SHA256SUMS` from [GitHub Releases](https://github.com/opswill/qiz/releases). Each platform ships one `ReleaseFast` archive without an optimization suffix.

```sh
# Verify and extract example (Linux x86_64 musl)
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf qiz-linux-x86_64-musl.tar.gz
```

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
zig build package -Dtarget=x86_64-linux-musl -Doptimize=small
```

<details>
<summary>Additional build commands and dependency environment variables</summary>

```sh
zig build -Dversion=0.1.0 -Dstrip=true
zig build run -- @1.1.1.1 example.com A
zig build deps-resolve        # Run only to update dependencies; review the resulting deps.lock diff
zig build deps -Dtarget=x86_64-windows-gnu
zig build deps-fingerprint -Dtarget=x86_64-windows-gnu
zig build deps-verify -Dtarget=x86_64-windows-gnu
zig build -Ddeps-path=/path/to/deps/install/x86_64-linux-gnu
zig build doctor
zig build clean               # Remove zig-out/ and .zig-cache/
zig build clean-deps          # Remove deps/build/ and deps/install/ (keeps deps/src/)
zig build clean-all           # Remove all generated directories
```

- `deps-resolve` resolves stable tags or explicit refs to full commit SHAs and atomically updates the root `deps.lock` without touching source checkouts. Each line is `<name> <commit SHA> [version]`; the version is recorded only when a tag is selected and does not affect source checkout or the dependency build fingerprint. Use `-Ddeps-lock=<path>` for an alternate lock in the same format and pass it consistently to subsequent dependency and qiz builds.
- `deps-fetch` syncs only the locked commits and their submodules. It never rewrites the lock or overwrites local edits. `deps` builds from synced sources without fetching; rebuild with `zig build deps` if an existing installation is missing its fingerprint or no longer matches.
- `deps-fingerprint` prints a 64-digit hexadecimal SHA-256 offline, covering locked commits, target, Zig, the SDK/sysroot path and any `SDKSettings.json`, compiler environment, and build recipes. If you update a custom sysroot in place, use a versioned path or rebuild the dependencies rather than reusing the old installation. `deps-verify` checks installed libraries, headers, and their build fingerprint without building or requiring sources. CI restores only exact-fingerprint dependency installations and verifies them before use.
- `package` atomically writes `releases/qiz-<platform>.tar.gz` and `.sha256` with normalized archive permissions and concurrent-packaging safety.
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

All suites run under the supervised test runner with repeatable `-Dtest-filter=<substring>` and `-Dtest-timeout=<seconds>` (default `300`), automatically reclaiming child processes on timeout or abnormal exit.

**CI coverage:** CI runs the full `zig build test-all` suite, including public-network canaries, on Linux x86_64 (GNU/musl), Windows x86_64 (GNU), and macOS ARM64. Release packages also cover targets such as 32-bit architectures, FreeBSD, and RISC-V, but providing a build does not imply that the target has passed native tests.

**Release verification:** Packages are built with locked dependency versions. Targets that can run natively also have their packaged binaries checked with the version and help commands. Every archive must pass SHA-256 verification before publication; `SHA256SUMS` is provided for verifying downloads, and the `DEPENDENCIES` release asset records locked dependency commits for traceability. See the [CI workflow](.github/workflows/ci.yml) and [release workflow](.github/workflows/release.yml) for pipeline implementation details.
