// Public network protocol matrix covering UDP, TCP, DoT, DoH (auto/1.1/2/3), DoQ, and TLS/HTTP options.
const std = @import("std");
const canary = @import("support/canary.zig");

const Candidate = canary.Candidate;
const DnsJsonExpect = canary.DnsJsonExpect;

test "network protocol: UDP resolves example.com A across public resolvers" {
    const candidates = [_]Candidate{
        .{ .label = "udp-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--udp", "--json" } },
        .{ .label = "udp-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--udp", "--json" } },
        .{ .label = "udp-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--udp", "--json" } },
    };
    try canary.runCandidates("udp", &candidates, DnsJsonExpect{
        .query_name = "example.com",
        .query_type = "A",
        .protocol = "udp",
        .port = 53,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: UDP URI with --udp shortcut and explicit port override" {
    const candidates = [_]Candidate{
        .{ .label = "udp-uri-alidns", .args = &.{ "@udp://223.5.5.5", "example.com", "A", "--udp", "-p", "53", "--retries", "1", "--json" } },
        .{ .label = "udp-uri-cloudflare", .args = &.{ "@udp://1.1.1.1", "example.com", "A", "--udp", "-p", "53", "--retries", "1", "--json" } },
        .{ .label = "udp-uri-google", .args = &.{ "@udp://8.8.8.8", "example.com", "A", "--udp", "-p", "53", "--retries", "1", "--json" } },
    };
    try canary.runCandidates("udp-uri", &candidates, DnsJsonExpect{
        .protocol = "udp",
        .port = 53,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: TCP resolves example.com A via URI and --tcp shortcut" {
    const uri_candidates = [_]Candidate{
        .{ .label = "tcp-uri-cloudflare", .args = &.{ "@tcp://1.1.1.1", "example.com", "A", "--json" } },
        .{ .label = "tcp-uri-google", .args = &.{ "@tcp://8.8.8.8", "example.com", "A", "--json" } },
        .{ .label = "tcp-uri-quad9", .args = &.{ "@tcp://9.9.9.9", "example.com", "A", "--json" } },
        .{ .label = "tcp-uri-alidns", .args = &.{ "@tcp://223.5.5.5", "example.com", "A", "--json" } },
    };
    try canary.runCandidates("tcp-uri", &uri_candidates, DnsJsonExpect{
        .protocol = "tcp",
        .port = 53,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const flag_candidates = [_]Candidate{
        .{ .label = "tcp-flag-cloudflare", .args = &.{ "--server", "1.1.1.1", "example.com", "A", "-P", "tcp", "--port", "53", "--json" } },
        .{ .label = "tcp-flag-google", .args = &.{ "--server", "8.8.8.8", "example.com", "A", "--protocol", "tcp", "--port", "53", "--json" } },
        .{ .label = "tcp-flag-quad9", .args = &.{ "--server", "9.9.9.9", "example.com", "A", "--tcp", "--port", "53", "--json" } },
        .{ .label = "tcp-flag-alidns", .args = &.{ "--server", "223.5.5.5", "example.com", "A", "--tcp", "--port", "53", "--json" } },
    };
    try canary.runCandidates("tcp-flag", &flag_candidates, DnsJsonExpect{
        .protocol = "tcp",
        .port = 53,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoT IP endpoint with explicit --tls-server-name" {
    const candidates = [_]Candidate{
        .{ .label = "dot-google", .args = &.{ "@8.8.4.4", "example.com", "A", "-P", "dot", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "dot-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--dot", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "dot-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--dot", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
        .{ .label = "dot-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--dot", "--tls-server-name", "dns.alidns.com", "--json" } },
    };
    try canary.runCandidates("dot-explicit-sni", &candidates, DnsJsonExpect{
        .protocol = "dot",
        .port = 853,
        .tls_sni = .expect_non_null,
        .tls_insecure = false,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoT IP endpoint verifies IP SAN without SNI" {
    const candidates = [_]Candidate{
        .{ .label = "dot-ip-google", .args = &.{ "@tls://8.8.4.4", "example.com", "A", "--json" } },
        .{ .label = "dot-ip-cloudflare", .args = &.{ "@tls://1.1.1.1", "example.com", "A", "--json" } },
        .{ .label = "dot-ip-adguard", .args = &.{ "@tls://94.140.14.14", "example.com", "A", "--json" } },
        .{ .label = "dot-ip-alidns", .args = &.{ "@tls://223.5.5.5", "example.com", "A", "--json" } },
    };
    try canary.runCandidates("dot-ip-san", &candidates, DnsJsonExpect{
        .protocol = "dot",
        .port = 853,
        .tls_sni = .expect_null,
        .tls_insecure = false,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoT domain endpoint verifies DNS SAN and sends SNI" {
    const candidates = [_]Candidate{
        .{ .label = "dot-domain-alidns", .args = &.{ "@tls://dns.alidns.com", "example.com", "A", "--json" } },
        .{ .label = "dot-domain-adguard", .args = &.{ "@tls://dns.adguard-dns.com", "example.com", "A", "--json" } },
        .{ .label = "dot-domain-google", .args = &.{ "@tls://dns.google", "example.com", "A", "--json" } },
        .{ .label = "dot-domain-cloudflare", .args = &.{ "@tls://cloudflare-dns.com", "example.com", "A", "--json" } },
    };
    try canary.runCandidates("dot-domain", &candidates, DnsJsonExpect{
        .protocol = "dot",
        .port = 853,
        .tls_sni = .expect_non_null,
        .tls_insecure = false,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoH default ALPN negotiates HTTP/2 or HTTP/1.1" {
    const candidates = [_]Candidate{
        .{ .label = "doh-auto-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh-auto-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "doh-auto-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh-auto-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
    };
    try canary.runCandidates("doh-auto", &candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .port = 443,
        .tls_sni = .expect_non_null,
        .tls_insecure = false,
        .http_version_auto = true,
        .http_method = "post",
        .http_path = "/dns-query",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoH1 POST and GET resolve example.com A" {
    const post_candidates = [_]Candidate{
        .{ .label = "doh1-post-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http1", "--doh-method=post", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh1-post-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http1", "--doh-method=post", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "doh1-post-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http1", "--doh-method=post", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh1-post-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http1", "--doh-method=post", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
    };
    try canary.runCandidates("doh1-post", &post_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .http_version = "1.1",
        .http_method = "post",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const get_candidates = [_]Candidate{
        .{ .label = "doh1-get-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http-version", "1.1", "--doh-method", "get", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh1-get-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http-version", "1.1", "--doh-method", "get", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "doh1-get-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http-version", "1.1", "--doh-method", "get", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh1-get-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http-version", "1.1", "--doh-method", "get", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
    };
    try canary.runCandidates("doh1-get", &get_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .http_version = "1.1",
        .http_method = "get",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoH2 POST and GET resolve example.com A" {
    const post_candidates = [_]Candidate{
        .{ .label = "doh2-post-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh2-post-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "doh2-post-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh2-post-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
    };
    try canary.runCandidates("doh2-post", &post_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .http_version = "2",
        .http_method = "post",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const get_candidates = [_]Candidate{
        .{ .label = "doh2-get-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http-version", "2", "--doh-method=get", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh2-get-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http-version", "2", "--doh-method=get", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "doh2-get-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http-version", "2", "--doh-method=get", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh2-get-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http-version", "2", "--doh-method=get", "--tls-server-name", "dns.adguard-dns.com", "--json" } },
    };
    try canary.runCandidates("doh2-get", &get_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .http_version = "2",
        .http_method = "get",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoH2 IP endpoints cover IP SAN and explicit --doh-path" {
    const ip_san_candidates = [_]Candidate{
        .{ .label = "doh2-ip-google", .args = &.{ "@https://8.8.8.8/dns-query", "example.com", "A", "--http2", "--json" } },
        .{ .label = "doh2-ip-cloudflare", .args = &.{ "@https://1.1.1.1/dns-query", "example.com", "A", "--http2", "--json" } },
        .{ .label = "doh2-ip-alidns", .args = &.{ "@https://223.5.5.5/dns-query", "example.com", "A", "--http2", "--json" } },
        .{ .label = "doh2-ip-adguard", .args = &.{ "@https://94.140.14.14/dns-query", "example.com", "A", "--http2", "--json" } },
    };
    try canary.runCandidates("doh2-ip-san", &ip_san_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .tls_sni = .expect_null,
        .http_version = "2",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const explicit_path_candidates = [_]Candidate{
        .{ .label = "doh2-path-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http2", "--doh-path", "/dns-query", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "doh2-path-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--doh-path", "/dns-query", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "doh2-path-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http2", "--doh-path", "/dns-query", "--tls-server-name", "cloudflare-dns.com", "--json" } },
    };
    try canary.runCandidates("doh2-explicit-path", &explicit_path_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .tls_sni = .expect_non_null,
        .http_version = "2",
        .http_path = "/dns-query",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoH3 POST, GET, and IP SAN resolve example.com A" {
    const post_candidates = [_]Candidate{
        .{ .label = "doh3-post-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http3", "--tls-server-name", "dns.google", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-post-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http3", "--tls-server-name", "cloudflare-dns.com", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-post-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http3", "--tls-server-name", "dns.adguard-dns.com", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("doh3-post", &post_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .tls_sni = .expect_non_null,
        .http_version = "3",
        .http_method = "post",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const get_candidates = [_]Candidate{
        .{ .label = "doh3-get-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http-version", "3", "--doh-method=get", "--tls-server-name", "dns.google", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-get-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http-version", "3", "--doh-method=get", "--tls-server-name", "cloudflare-dns.com", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-get-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doh", "--http-version", "3", "--doh-method=get", "--tls-server-name", "dns.adguard-dns.com", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("doh3-get", &get_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .http_version = "3",
        .http_method = "get",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const ip_san_candidates = [_]Candidate{
        .{ .label = "doh3-ip-google", .args = &.{ "@https://8.8.8.8/dns-query", "example.com", "A", "--http3", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-ip-cloudflare", .args = &.{ "@https://1.1.1.1/dns-query", "example.com", "A", "--http3", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doh3-ip-adguard", .args = &.{ "@https://94.140.14.14/dns-query", "example.com", "A", "--http3", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("doh3-ip-san", &ip_san_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .tls_sni = .expect_null,
        .http_version = "3",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: DoQ IP+SNI and domain URI endpoints resolve example.com A" {
    const ip_sni_candidates = [_]Candidate{
        .{ .label = "doq-ip-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doq", "--tls-server-name", "dns.adguard-dns.com", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doq-ip-quad9", .args = &.{ "@9.9.9.9", "example.com", "A", "--doq", "--tls-server-name", "dns.quad9.net", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("doq-ip-sni", &ip_sni_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doq",
        .port = 853,
        .tls_sni = .expect_non_null,
        .tls_insecure = false,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const uri_candidates = [_]Candidate{
        .{ .label = "doq-uri-adguard-ip", .args = &.{ "@quic://94.140.14.14", "example.com", "A", "--tls-server-name", "dns.adguard-dns.com", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doq-uri-adguard-domain", .args = &.{ "@quic://dns.adguard-dns.com", "example.com", "A", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doq-uri-quad9-ip", .args = &.{ "@quic://9.9.9.9", "example.com", "A", "--tls-server-name", "dns.quad9.net", "--json" }, .timeout_ms = 10_000 },
        .{ .label = "doq-uri-quad9-domain", .args = &.{ "@quic://dns.quad9.net", "example.com", "A", "--json" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("doq-uri", &uri_candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doq",
        .port = 853,
        .tls_sni = .expect_non_null,
        .tls_insecure = false,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network protocol: IPv4 family (-4) and --insecure work over public TLS/DoH" {
    const candidates = [_]Candidate{
        .{ .label = "doh2-v4-insecure-google", .args = &.{ "@8.8.8.8", "example.com", "A", "-4", "--doh", "--http2", "--tls-server-name", "dns.google", "--insecure", "--json" } },
        .{ .label = "doh2-v4-insecure-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "-4", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--insecure", "--json" } },
        .{ .label = "doh2-v4-insecure-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "-4", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--insecure", "--json" } },
    };
    try canary.runCandidates("ipv4-insecure", &candidates, DnsJsonExpect{
        .query_id = 0,
        .protocol = "doh",
        .tls_insecure = true,
        .http_version = "2",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}
