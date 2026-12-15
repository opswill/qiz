// Public network tests for DNS record types, PTR, IDN, flags, EDNS, TCP fallback, multi-server strategies, --file, and outputs.
const std = @import("std");
const canary = @import("support/canary.zig");

const Candidate = canary.Candidate;
const DnsJsonExpect = canary.DnsJsonExpect;

fn expectResponsesArrayWithTypes(expected_types: []const []const u8, stdout: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, canary.allocator, stdout, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ExpectedJsonObject;
    const responses = try canary.requireArray(parsed.value.object, "responses");
    if (responses.items.len != expected_types.len) return error.UnexpectedArrayLength;
    for (responses.items, expected_types) |item, want_type| {
        try canary.validateDnsJsonValue(.{
            .query_type = want_type,
            .rcode = "NOERROR",
            .min_answers = 1,
            .required_answer_type = want_type,
        }, item);
    }
}

test "network query: resolves core record types (AAAA, NS, SOA, TXT)" {
    const aaaa_candidates = [_]Candidate{
        .{ .label = "aaaa-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "-t", "AAAA", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "aaaa-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "-t", "AAAA", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "aaaa-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "-t", "AAAA", "--json" } },
    };
    try canary.runCandidates("rr-aaaa", &aaaa_candidates, DnsJsonExpect{
        .query_type = "AAAA",
        .required_answer_type = "AAAA",
        .require_ipv6_answer = true,
    }, canary.expectDnsJson);

    const ns_candidates = [_]Candidate{
        .{ .label = "ns-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "NS", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ns-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "NS", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "ns-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "NS", "--json" } },
    };
    try canary.runCandidates("rr-ns", &ns_candidates, DnsJsonExpect{
        .query_type = "NS",
        .required_answer_type = "NS",
    }, canary.expectDnsJson);

    const soa_candidates = [_]Candidate{
        .{ .label = "soa-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "SOA", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "soa-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "SOA", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "soa-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "SOA", "--json" } },
    };
    try canary.runCandidates("rr-soa", &soa_candidates, DnsJsonExpect{
        .query_type = "SOA",
        .required_answer_type = "SOA",
        .answer_data_contains = "serial=",
    }, canary.expectDnsJson);

    const txt_candidates = [_]Candidate{
        .{ .label = "txt-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "TXT", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "txt-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "TXT", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "txt-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "TXT", "--json" } },
    };
    try canary.runCandidates("rr-txt", &txt_candidates, DnsJsonExpect{
        .query_type = "TXT",
        .required_answer_type = "TXT",
    }, canary.expectDnsJson);
}

test "network query: resolves MX, CAA, HTTPS, DNSKEY, and generic TYPE65/CLASS1 syntax" {
    const mx_candidates = [_]Candidate{
        .{ .label = "mx-google-doh2", .args = &.{ "@8.8.8.8", "google.com", "MX", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "mx-cloudflare-doh2", .args = &.{ "@1.1.1.1", "google.com", "MX", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "mx-alidns-udp", .args = &.{ "@223.5.5.5", "google.com", "MX", "--json" } },
    };
    try canary.runCandidates("rr-mx", &mx_candidates, DnsJsonExpect{
        .query_type = "MX",
        .required_answer_type = "MX",
        .require_mx_structured = true,
    }, canary.expectDnsJson);

    const caa_candidates = [_]Candidate{
        .{ .label = "caa-google-doh2", .args = &.{ "@8.8.8.8", "google.com", "CAA", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "caa-cloudflare-doh2", .args = &.{ "@1.1.1.1", "google.com", "CAA", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "caa-alidns-udp", .args = &.{ "@223.5.5.5", "google.com", "CAA", "--json" } },
    };
    try canary.runCandidates("rr-caa", &caa_candidates, DnsJsonExpect{
        .query_type = "CAA",
        .required_answer_type = "CAA",
    }, canary.expectDnsJson);

    const https_candidates = [_]Candidate{
        .{ .label = "type65-google-doh2", .args = &.{ "@8.8.8.8", "cloudflare.com", "TYPE65", "CLASS1", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "type65-cloudflare-doh2", .args = &.{ "@1.1.1.1", "cloudflare.com", "TYPE65", "CLASS1", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "type65-alidns-udp", .args = &.{ "@223.5.5.5", "cloudflare.com", "TYPE65", "CLASS1", "--json" } },
    };
    try canary.runCandidates("rr-https-type65", &https_candidates, DnsJsonExpect{
        .query_type = "HTTPS",
        .query_class = "IN",
        .required_answer_type = "HTTPS",
    }, canary.expectDnsJson);

    const dnskey_candidates = [_]Candidate{
        .{ .label = "dnskey-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "-t", "DNSKEY", "--class", "IN", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "dnskey-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "-t", "DNSKEY", "--class", "IN", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "dnskey-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "-t", "DNSKEY", "--class", "IN", "--json" } },
    };
    try canary.runCandidates("rr-dnskey", &dnskey_candidates, DnsJsonExpect{
        .query_type = "DNSKEY",
        .query_class = "IN",
        .required_answer_type = "DNSKEY",
    }, canary.expectDnsJson);
}

test "network query: reverse PTR (-x) resolves IPv4 and IPv6 addresses" {
    const v4_candidates = [_]Candidate{
        .{ .label = "ptr-v4-google-doh2", .args = &.{ "@8.8.8.8", "-r", "8.8.8.8", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ptr-v4-cloudflare-doh2", .args = &.{ "@1.1.1.1", "-r", "8.8.8.8", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "ptr-v4-alidns-udp", .args = &.{ "@223.5.5.5", "-r", "8.8.8.8", "--json" } },
    };
    try canary.runCandidates("ptr-v4", &v4_candidates, DnsJsonExpect{
        .query_type = "PTR",
        .required_answer_type = "PTR",
        .answer_data_contains = "dns.google.",
    }, canary.expectDnsJson);

    const v6_candidates = [_]Candidate{
        .{ .label = "ptr-v6-google-doh2", .args = &.{ "@8.8.8.8", "-r", "2001:4860:4860::8888", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ptr-v6-cloudflare-doh2", .args = &.{ "@1.1.1.1", "-r", "2001:4860:4860::8888", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "ptr-v6-alidns-udp", .args = &.{ "@223.5.5.5", "-r", "2001:4860:4860::8888", "--json" } },
    };
    try canary.runCandidates("ptr-v6", &v6_candidates, DnsJsonExpect{
        .query_type = "PTR",
        .required_answer_type = "PTR",
        .answer_data_contains = "dns.google.",
    }, canary.expectDnsJson);
}

test "network query: IDN Punycode conversion resolves Unicode domain" {
    const candidates = [_]Candidate{
        .{ .label = "idn-google-doh2", .args = &.{ "@8.8.8.8", "münchen.de", "A", "--idn", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "idn-cloudflare-doh2", .args = &.{ "@1.1.1.1", "münchen.de", "A", "--idn", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "idn-alidns-udp", .args = &.{ "@223.5.5.5", "münchen.de", "A", "--idn", "--json" } },
    };
    try canary.runCandidates("idn", &candidates, DnsJsonExpect{
        .query_type = "A",
        .required_answer_type = "A",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: DNSSEC (--dnssec --ad) returns DO bit, AD flag, and RRSIG" {
    const candidates = [_]Candidate{
        .{ .label = "dnssec-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--dnssec", "--ad", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "dnssec-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "A", "--dnssec", "--ad", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "dnssec-dot-8844", .args = &.{ "@8.8.4.4", "example.com", "A", "--dnssec", "--ad", "--dot", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "dnssec-dot-1111", .args = &.{ "@1.1.1.1", "example.com", "A", "--dnssec", "--ad", "--dot", "--tls-server-name", "cloudflare-dns.com", "--json" } },
    };
    try canary.runCandidates("dnssec-ad", &candidates, DnsJsonExpect{
        .query_ad = true,
        .resp_ad = true,
        .edns = .present,
        .edns_do = true,
        .required_answer_type = "RRSIG",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: --cd and --no-rd propagate DNS header flags" {
    const cd_candidates = [_]Candidate{
        .{ .label = "cd-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--cd", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "cd-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "A", "--cd", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "cd-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "A", "--cd", "--json" } },
    };
    try canary.runCandidates("flag-cd", &cd_candidates, DnsJsonExpect{
        .query_cd = true,
        .resp_cd = true,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const nord_candidates = [_]Candidate{
        .{ .label = "nord-root-a-v4", .args = &.{ "@198.41.0.4", ".", "NS", "--no-rd", "--json" } },
        .{ .label = "nord-root-b-v4", .args = &.{ "@170.247.170.2", ".", "NS", "--no-rd", "--json" } },
        .{ .label = "nord-root-f-v6", .args = &.{ "@[2001:500:2f::f]", ".", "NS", "--no-rd", "--json" } },
        .{ .label = "nord-root-a-v6", .args = &.{ "@[2001:503:ba3e::2:30]", ".", "NS", "--no-rd", "--json" } },
    };
    try canary.runCandidates("flag-nord", &nord_candidates, DnsJsonExpect{
        .query_rd = false,
        .resp_rd = false,
        .required_answer_type = "NS",
    }, canary.expectDnsJson);
}

test "network query: --no-edns omits OPT record from response" {
    const candidates = [_]Candidate{
        .{ .label = "no-edns-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--no-edns", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "no-edns-cloudflare-doh2", .args = &.{ "@1.1.1.1", "example.com", "A", "--no-edns", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "no-edns-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "A", "--no-edns", "--json" } },
    };
    try canary.runCandidates("no-edns", &candidates, DnsJsonExpect{
        .edns = .absent,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: --nsid receives server identifier in EDNS" {
    const candidates = [_]Candidate{
        .{ .label = "nsid-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--nsid", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "nsid-cloudflare-dot", .args = &.{ "@1.1.1.1", "example.com", "A", "--nsid", "--dot", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "nsid-google-dot", .args = &.{ "@8.8.4.4", "example.com", "A", "--nsid", "--dot", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "nsid-google-udp", .args = &.{ "@8.8.8.8", "example.com", "A", "--nsid", "--json" } },
    };
    try canary.runCandidates("edns-nsid", &candidates, DnsJsonExpect{
        .edns = .present,
        .required_edns_option = "nsid",
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: --ecs and --ecs=0 interoperate with public ECS resolvers" {
    const ecs_candidates = [_]Candidate{
        .{ .label = "ecs-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--ecs", "1.2.3.0/24", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ecs-google-dot", .args = &.{ "@8.8.4.4", "example.com", "A", "--ecs=1.2.3.0/24", "--dot", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ecs-alidns-doh2", .args = &.{ "@223.5.5.5", "example.com", "A", "--ecs", "1.2.3.0/24", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--json" } },
        .{ .label = "ecs-google-udp", .args = &.{ "@8.8.8.8", "example.com", "A", "--ecs=1.2.3.0/24", "--json" } },
    };
    try canary.runCandidates("edns-ecs", &ecs_candidates, DnsJsonExpect{
        .edns = .present,
        .required_edns_option = "ecs",
        .ecs_address = "1.2.3.0",
        .ecs_source_prefix = 24,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const ecs_optout_candidates = [_]Candidate{
        .{ .label = "ecs-optout-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--ecs=0", "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "ecs-optout-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--ecs=0", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "ecs-optout-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--ecs=0", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--json" } },
    };
    try canary.runCandidates("edns-ecs-optout", &ecs_optout_candidates, DnsJsonExpect{
        .edns = .present,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: --cookie receives matching DNS cookie from root servers" {
    const client_cookie = "0102030405060708";
    const candidates = [_]Candidate{
        .{ .label = "cookie-root-f-v4", .args = &.{ "@192.5.5.241", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
        .{ .label = "cookie-root-c-v4", .args = &.{ "@192.33.4.12", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
        .{ .label = "cookie-root-d-v4", .args = &.{ "@199.7.91.13", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
        .{ .label = "cookie-root-m-v4", .args = &.{ "@202.12.27.33", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
        .{ .label = "cookie-root-f-v6", .args = &.{ "@[2001:500:2f::f]", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
        .{ .label = "cookie-root-c-v6", .args = &.{ "@[2001:500:2::c]", ".", "NS", "--cookie=" ++ client_cookie, "--json" } },
    };
    try canary.runCandidates("edns-cookie", &candidates, DnsJsonExpect{
        .edns = .present,
        .required_edns_option = "cookie",
        .cookie_client = client_cookie,
        .require_cookie_server = true,
        .required_answer_type = "NS",
    }, canary.expectDnsJson);
}

test "network query: --padding, --bufsize, and raw --edns-option interoperate over DoT/DoH" {
    const candidates = [_]Candidate{
        .{ .label = "edns-ext-dot-1111", .args = &.{ "@1.1.1.1", "example.com", "A", "--dot", "--tls-server-name", "cloudflare-dns.com", "--bufsize", "1400", "--padding", "128", "--edns-option", "65001:0102", "--json" } },
        .{ .label = "edns-ext-doh-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google", "--bufsize=1400", "--padding=128", "--edns-option=65001:0102", "--json" } },
        .{ .label = "edns-ext-dot-google", .args = &.{ "@8.8.4.4", "example.com", "A", "--dot", "--tls-server-name", "dns.google", "--bufsize", "1400", "--padding", "128", "--edns-option", "65001:0102", "--json" } },
        .{ .label = "edns-ext-doh-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "--bufsize", "1400", "--padding", "128", "--edns-option", "65001:0102", "--json" } },
    };
    try canary.runCandidates("edns-padding-raw", &candidates, DnsJsonExpect{
        .edns = .present,
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: UDP truncation triggers TCP fallback and --no-tcp-fallback preserves TC" {
    const fallback_candidates = [_]Candidate{
        .{ .label = "fallback-1111", .args = &.{ "@1.1.1.1", ".", "NS", "--dnssec", "--bufsize=512", "--tcp-fallback", "--json" } },
        .{ .label = "fallback-8888", .args = &.{ "@8.8.8.8", ".", "NS", "--dnssec", "--bufsize=512", "--tcp-fallback", "--json" } },
        .{ .label = "fallback-2235", .args = &.{ "@223.5.5.5", ".", "NS", "--dnssec", "--bufsize=512", "--tcp-fallback", "--json" } },
        .{ .label = "fallback-9999", .args = &.{ "@9.9.9.9", ".", "NS", "--dnssec", "--bufsize=512", "--tcp-fallback", "--json" } },
    };
    try canary.runCandidates("udp-tcp-fallback", &fallback_candidates, DnsJsonExpect{
        .protocol = "tcp",
        .tcp_fallback = true,
        .resp_tc = false,
        .required_answer_type = "NS",
    }, canary.expectDnsJson);

    const no_fallback_candidates = [_]Candidate{
        .{ .label = "no-fallback-1111", .args = &.{ "@1.1.1.1", ".", "NS", "--dnssec", "--bufsize=512", "--no-tcp-fallback", "--json" } },
        .{ .label = "no-fallback-8888", .args = &.{ "@8.8.8.8", ".", "NS", "--dnssec", "--bufsize=512", "--no-tcp-fallback", "--json" } },
        .{ .label = "no-fallback-2235", .args = &.{ "@223.5.5.5", ".", "NS", "--dnssec", "--bufsize=512", "--no-tcp-fallback", "--json" } },
        .{ .label = "no-fallback-9999", .args = &.{ "@9.9.9.9", ".", "NS", "--dnssec", "--bufsize=512", "--no-tcp-fallback", "--json" } },
    };
    try canary.runCandidates("udp-no-tcp-fallback", &no_fallback_candidates, DnsJsonExpect{
        .protocol = "udp",
        .tcp_fallback = false,
        .resp_tc = true,
        .min_answers = 0,
    }, canary.expectDnsJson);
}

test "network query: --server-strategy first, all, and race succeed across public resolvers" {
    const first_candidates = [_]Candidate{
        .{ .label = "strategy-first-udp", .args = &.{ "@223.5.5.5", "@1.1.1.1", "example.com", "A", "--server-strategy", "first", "--json" } },
        .{ .label = "strategy-first-udp-global", .args = &.{ "@1.1.1.1", "@8.8.8.8", "example.com", "A", "--server-strategy", "first", "--json" } },
        .{ .label = "strategy-first-doh2-ip", .args = &.{ "@https://8.8.8.8/dns-query", "@https://1.1.1.1/dns-query", "example.com", "A", "--http2", "--server-strategy", "first", "--json" } },
    };
    try canary.runCandidates("strategy-first", &first_candidates, DnsJsonExpect{
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);

    const all_candidates = [_]Candidate{
        .{ .label = "strategy-all-udp", .args = &.{ "@223.5.5.5", "@1.1.1.1", "example.com", "A", "--server-strategy", "all", "--json" } },
        .{ .label = "strategy-all-udp-global", .args = &.{ "@1.1.1.1", "@8.8.8.8", "example.com", "A", "--server-strategy", "all", "--json" } },
        .{ .label = "strategy-all-doh2-ip", .args = &.{ "@https://8.8.8.8/dns-query", "@https://1.1.1.1/dns-query", "example.com", "A", "--http2", "--server-strategy", "all", "--json" } },
    };
    try canary.runCandidates("strategy-all", &all_candidates, &[_][]const u8{ "A", "A" }, expectResponsesArrayWithTypes);

    const race_candidates = [_]Candidate{
        .{ .label = "strategy-race-doh2-ip", .args = &.{ "@https://8.8.8.8/dns-query", "@https://1.1.1.1/dns-query", "example.com", "A", "--http2", "--server-strategy", "race", "--json" } },
        .{ .label = "strategy-race-udp", .args = &.{ "@223.5.5.5", "@1.1.1.1", "@8.8.8.8", "example.com", "A", "--server-strategy", "race", "--json" } },
    };
    try canary.runCandidates("strategy-race", &race_candidates, DnsJsonExpect{
        .require_ipv4_answer = true,
    }, canary.expectDnsJson);
}

test "network query: --file executes batch queries with JSON responses output" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(canary.io, .{
        .sub_path = "queries.txt",
        .data = "# public batch query canary\nexample.com A\nexample.com AAAA\n",
    });
    const dir_path = try tmp.dir.realPathFileAlloc(canary.io, ".", canary.allocator);
    defer canary.allocator.free(dir_path);
    const file_path = try std.fs.path.join(canary.allocator, &.{ dir_path, "queries.txt" });
    defer canary.allocator.free(file_path);

    const candidates = [_]Candidate{
        .{ .label = "file-doh2-google", .args = &.{ "@8.8.8.8", "--file", file_path, "--doh", "--http2", "--tls-server-name", "dns.google", "--json" } },
        .{ .label = "file-doh2-cloudflare", .args = &.{ "@1.1.1.1", "--file", file_path, "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "--json" } },
        .{ .label = "file-udp-alidns", .args = &.{ "@223.5.5.5", "--file", file_path, "--json" } },
    };
    try canary.runCandidates("query-file", &candidates, &[_][]const u8{ "A", "AAAA" }, expectResponsesArrayWithTypes);
}

test "network query: human, --short, and --verbose format TLS, DoH2, and DoQ responses" {
    const short_v4_candidates = [_]Candidate{
        .{ .label = "short-v4-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google", "--short" } },
        .{ .label = "short-v4-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "A", "--short" } },
    };
    try canary.runCandidates("output-short-v4", &short_v4_candidates, {}, canary.expectIpv4Lines);

    const short_v6_candidates = [_]Candidate{
        .{ .label = "short-v6-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "AAAA", "--doh", "--http2", "--tls-server-name", "dns.google", "--short" } },
        .{ .label = "short-v6-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "AAAA", "--short" } },
    };
    try canary.runCandidates("output-short-v6", &short_v6_candidates, {}, canary.expectIpv6Lines);

    const human_candidates = [_]Candidate{
        .{ .label = "human-google-doh2", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google" } },
        .{ .label = "human-alidns-udp", .args = &.{ "@223.5.5.5", "example.com", "A" } },
    };
    try canary.runCandidates("output-human", &human_candidates, &[_][]const u8{
        "example.com. A -> NOERROR",
        "Answers (",
        "example.com.",
    }, canary.expectContainsAll);

    const verbose_doh2_candidates = [_]Candidate{
        .{ .label = "verbose-doh2-google", .args = &.{ "@8.8.8.8", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.google", "-v" } },
        .{ .label = "verbose-doh2-cloudflare", .args = &.{ "@1.1.1.1", "example.com", "A", "--doh", "--http2", "--tls-server-name", "cloudflare-dns.com", "-v" } },
        .{ .label = "verbose-doh2-alidns", .args = &.{ "@223.5.5.5", "example.com", "A", "--doh", "--http2", "--tls-server-name", "dns.alidns.com", "-v" } },
    };
    try canary.runCandidates("output-verbose-doh2", &verbose_doh2_candidates, &[_][]const u8{
        "DNS Header",
        "Transport",
        "Protocol: DoH2",
        "TLS version:",
        "TLS ALPN: h2",
        "HTTP status: 200",
        "Timing",
        "Wire",
    }, canary.expectContainsAll);

    const verbose_doq_candidates = [_]Candidate{
        .{ .label = "verbose-doq-adguard", .args = &.{ "@94.140.14.14", "example.com", "A", "--doq", "--tls-server-name", "dns.adguard-dns.com", "--verbose" }, .timeout_ms = 10_000 },
        .{ .label = "verbose-doq-quad9", .args = &.{ "@9.9.9.9", "example.com", "A", "--doq", "--tls-server-name", "dns.quad9.net", "--verbose" }, .timeout_ms = 10_000 },
    };
    try canary.runCandidates("output-verbose-doq", &verbose_doq_candidates, &[_][]const u8{
        "DNS Header",
        "Transport",
        "Protocol: DoQ",
        "TLS version: TLSv1.3",
        "TLS ALPN: doq",
        "QUIC/TLS handshake:",
        "Wire",
    }, canary.expectContainsAll);
}
