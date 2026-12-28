// Shared normalized CLI option types for all qiz commands.
const std = @import("std");

pub const Command = enum { query, diff, check, verify, trace, bench, rdap };
pub const rdap_default_timeout_ms: u32 = 3000;
pub const Protocol = enum { udp, tcp, dot, doh, doq };
pub const OutputMode = enum { human, short, json };
pub const ColorMode = enum { auto, always, never };
pub const DohMethod = enum { post, get };
pub const HttpVersion = enum { http1, http2, http3 };
pub const AddressFamily = enum { any, ipv4, ipv6 };
pub const BenchFileMode = enum { cycle, random };

pub const DiffCompare = struct {
    answer: bool = true,
    authority: bool = false,
    additional: bool = false,
    flags: bool = false,
    ttl: bool = false,
};

pub const RawEdnsOption = struct {
    code: u16,
    data: []const u8,
};

pub const HttpHeader = struct {
    name: []const u8,
    lower_name: []u8,
    value: []const u8,
    owned_raw: ?[]u8 = null,

    pub fn deinit(self: HttpHeader, allocator: std.mem.Allocator) void {
        allocator.free(self.lower_name);
        if (self.owned_raw) |raw| allocator.free(raw);
    }
};

pub const Server = struct {
    original: []const u8,
    host: []const u8,
    port: u16,
    port_explicit: bool = false,
    protocol_hint: ?Protocol = null,
    doh_path: []const u8 = "/dns-query",
    doh_path_explicit: bool = false,
    owned_host: bool = false,
    tls_server_name: ?[]const u8 = null,
    owned_tls_server_name: bool = false,
    tls_ca_file: ?[]const u8 = null,
    owned_tls_ca_file: bool = false,
    insecure: ?bool = null,
    http_version: ?HttpVersion = null,
    doh_method: ?DohMethod = null,
    doh_headers: std.ArrayList(HttpHeader) = .empty,

    pub fn effectiveProtocol(self: Server, default_protocol: Protocol) Protocol {
        return self.protocol_hint orelse default_protocol;
    }

    pub fn hasTlsOverrides(self: Server) bool {
        return self.tls_server_name != null or self.tls_ca_file != null or self.insecure != null;
    }

    pub fn hasDohOverrides(self: Server) bool {
        return self.http_version != null or self.doh_method != null or self.doh_headers.items.len != 0;
    }

    pub fn hasOverrides(self: Server) bool {
        return self.hasTlsOverrides() or self.hasDohOverrides();
    }

    pub fn deinit(self: *Server, allocator: std.mem.Allocator) void {
        if (self.owned_host) allocator.free(self.host);
        if (self.owned_tls_server_name) {
            if (self.tls_server_name) |s| allocator.free(s);
        }
        if (self.owned_tls_ca_file) {
            if (self.tls_ca_file) |p| allocator.free(p);
        }
        for (self.doh_headers.items) |hdr| hdr.deinit(allocator);
        self.doh_headers.deinit(allocator);
    }
};

/// Scoped view of `Options` with a single `Server`'s URI #fragment overrides applied.
/// Borrows all string slices from `base` and `server`; caller must keep both alive.
pub const EffectiveServerOptions = struct {
    opts: Options,
    merged_headers: std.ArrayList(HttpHeader) = .empty,

    pub fn init(allocator: std.mem.Allocator, base: *const Options, server: Server) !EffectiveServerOptions {
        if (base.server_overrides_applied) return .{ .opts = base.* };
        var self: EffectiveServerOptions = .{ .opts = base.* };
        self.opts.server_overrides_applied = true;
        self.opts.protocol = server.effectiveProtocol(base.protocol);
        if (server.tls_server_name) |sni| {
            self.opts.tls_server_name = sni;
            self.opts.tls_options_set = true;
        }
        if (server.tls_ca_file) |ca| {
            self.opts.tls_ca_file = ca;
            self.opts.tls_options_set = true;
        }
        if (server.insecure) |ins| {
            self.opts.insecure = ins;
            self.opts.tls_options_set = true;
        }
        if (server.http_version) |hv| {
            self.opts.http_version = hv;
            self.opts.http_version_set = true;
        }
        if (server.doh_method) |m| {
            self.opts.doh_method = m;
            self.opts.doh_method_set = true;
        }
        if (server.doh_headers.items.len != 0) {
            errdefer self.merged_headers.deinit(allocator);
            try self.merged_headers.ensureTotalCapacity(allocator, base.doh_headers.items.len + server.doh_headers.items.len);
            for (base.doh_headers.items) |global_hdr| {
                self.merged_headers.appendAssumeCapacity(global_hdr);
            }
            for (server.doh_headers.items) |local_hdr| {
                self.merged_headers.appendAssumeCapacity(local_hdr);
            }
            self.opts.doh_headers = self.merged_headers;
        }
        return self;
    }

    pub fn deinit(self: *EffectiveServerOptions, allocator: std.mem.Allocator) void {
        self.merged_headers.deinit(allocator);
    }
};

pub const Proxy = struct {
    host: []const u8,
    port: u16,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    owned_username: bool = false,
    owned_password: bool = false,

    pub fn deinit(self: *Proxy, allocator: std.mem.Allocator) void {
        if (self.owned_username) {
            if (self.username) |u| allocator.free(u);
        }
        if (self.owned_password) {
            if (self.password) |p| allocator.free(p);
        }
    }
};

pub const Options = struct {
    command: Command = .query,
    servers: std.ArrayList(Server) = .empty,
    protocol: Protocol = .udp,
    protocol_set: bool = false,
    address_family: AddressFamily = .any,
    bind_addr: ?[]const u8 = null,
    bind_port: u16 = 0,
    port_override: ?u16 = null,
    dns_target_options_set: bool = false,
    doh_path: []const u8 = "/dns-query",
    doh_path_set: bool = false,
    doh_method: DohMethod = .post,
    doh_method_set: bool = false,
    doh_headers: std.ArrayList(HttpHeader) = .empty,
    server_overrides_applied: bool = false,
    http_version: HttpVersion = .http1,
    http_version_set: bool = false,
    tls_server_name: ?[]const u8 = null,
    tls_ca_file: ?[]const u8 = null,
    insecure: bool = false,
    tls_options_set: bool = false,
    proxy: ?Proxy = null,
    name: ?[]const u8 = null,
    qtype: u16 = 1,
    qtype_explicit: bool = false,
    query_types: std.ArrayList(u16) = .empty,
    bench_types: std.ArrayList(u16) = .empty,
    qclass: u16 = 1,
    qclass_explicit: bool = false,
    reverse: bool = false,
    owned_name: bool = false,
    output: OutputMode = .human,
    color: ColorMode = .auto,
    color_enabled: bool = false,
    stderr_color_enabled: bool = false,
    short_requested: bool = false,
    json_requested: bool = false,
    verbose: bool = false,
    idn_enabled: bool = true,
    search: bool = false,
    search_options_set: bool = false,
    ndots: ?u8 = null,
    search_domains: std.ArrayList([]u8) = .empty,
    effective_ndots: u8 = 1,
    rd: bool = true,
    cd: bool = false,
    ad: bool = false,
    dns_flags_set: bool = false,
    trace_fixed_flags_set: bool = false,
    edns: bool = true,
    edns_options_set: bool = false,
    dnssec_ok: bool = false,
    ecs: ?[]const u8 = null,
    cookie: ?[]const u8 = null,
    nsid: bool = false,
    padding: ?usize = null,
    raw_edns_options: std.ArrayList(RawEdnsOption) = .empty,
    udp_size: u16 = 1232,
    udp_size_set: bool = false,
    retries: u8 = 2,
    retries_set: bool = false,
    timeout_ms: u32 = 5000,
    timeout_set: bool = false,
    rdap_base: ?[]const u8 = null,
    tcp_fallback: bool = true,
    tcp_fallback_set: bool = false,
    bench_count: u32 = 1000,
    bench_count_set: bool = false,
    bench_duration_ms: ?u64 = null,
    bench_rate: ?u32 = null,
    bench_connections: ?u32 = null,
    bench_concurrency: u32 = 1,
    query_file: ?[]const u8 = null,
    bench_file_mode: BenchFileMode = .cycle,
    bench_file_mode_set: bool = false,
    bench_shuffle: bool = false,
    bench_seed: ?u64 = null,
    bench_jsonl: ?[]const u8 = null,
    bench_progress: bool = false,
    bench_warmup_count: u32 = 0,
    bench_warmup_duration_ms: ?u64 = null,
    bench_warmup_set: bool = false,
    bench_random_label_len: u8 = 0,
    bench_random_label_set: bool = false,
    fail_timeout: bool = false,
    fail_network: bool = false,
    fail_rcode: bool = false,
    fail_negative: bool = false,
    fail_idmismatch: bool = false,
    fail_validation: bool = false,
    bench_options_set: bool = false,
    trace_roots: std.ArrayList(Server) = .empty,
    trace_follow_cname: bool = false,
    max_queries: u32 = 64,
    max_queries_set: bool = false,
    verify_trust_anchors: std.ArrayList([]const u8) = .empty,
    verify_trust_anchor_files: std.ArrayList([]const u8) = .empty,
    verify_no_default_anchors: bool = false,
    verify_time: ?[]const u8 = null,
    verify_iterative: bool = false,
    verify_options_set: bool = false,
    diff_compare: DiffCompare = .{},
    diff_compare_set: bool = false,
    diff_ttl_tolerance: ?u32 = null,
    diff_options_set: bool = false,
    check_parents: std.ArrayList(Server) = .empty,
    check_tcp: bool = true,
    check_edns: bool = true,
    check_options_set: bool = false,
    help: bool = false,
    version: bool = false,

    pub fn paddingLimit(self: *const Options) usize {
        if (self.udp_size_set) return self.udp_size;
        if (self.command == .diff) {
            // A mixed diff may still succeed on servers without the UDP limit.
            for (self.servers.items) |server| {
                if (server.effectiveProtocol(self.protocol) != .udp) return std.math.maxInt(u16);
            }
            return self.udp_size;
        }
        return if (self.protocol == .udp) self.udp_size else std.math.maxInt(u16);
    }

    pub fn setOwnedName(self: *Options, allocator: std.mem.Allocator, value: []const u8) void {
        self.clearOwnedName(allocator);
        self.name = value;
        self.owned_name = true;
    }

    pub fn setBorrowedName(self: *Options, allocator: std.mem.Allocator, value: []const u8) void {
        self.clearOwnedName(allocator);
        self.name = value;
        self.owned_name = false;
    }

    pub fn clearOwnedName(self: *Options, allocator: std.mem.Allocator) void {
        if (self.owned_name) {
            if (self.name) |name| allocator.free(name);
            self.owned_name = false;
        }
    }

    pub fn deinit(self: *Options, allocator: std.mem.Allocator) void {
        self.clearOwnedName(allocator);
        if (self.proxy) |*proxy| proxy.deinit(allocator);
        for (self.servers.items) |*server| server.deinit(allocator);
        for (self.trace_roots.items) |*server| server.deinit(allocator);
        for (self.check_parents.items) |*server| server.deinit(allocator);
        for (self.doh_headers.items) |hdr| hdr.deinit(allocator);
        for (self.raw_edns_options.items) |opt| allocator.free(opt.data);
        for (self.search_domains.items) |domain| allocator.free(domain);
        self.servers.deinit(allocator);
        self.trace_roots.deinit(allocator);
        self.check_parents.deinit(allocator);
        self.verify_trust_anchors.deinit(allocator);
        self.verify_trust_anchor_files.deinit(allocator);
        self.doh_headers.deinit(allocator);
        self.raw_edns_options.deinit(allocator);
        self.search_domains.deinit(allocator);
        self.query_types.deinit(allocator);
        self.bench_types.deinit(allocator);
    }
};
