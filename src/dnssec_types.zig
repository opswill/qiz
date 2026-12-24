// Shared read-only DNSSEC validation result, status, reason, and diagnostic types.
const std = @import("std");
const options_mod = @import("options.zig");
const diag_types = @import("query_diagnostics.zig");

pub const Protocol = options_mod.Protocol;
pub const HttpVersion = options_mod.HttpVersion;

pub const Status = enum {
    secure,
    insecure,
    bogus,
    indeterminate,
    @"error",

    pub fn label(self: Status) []const u8 {
        return switch (self) {
            .secure => "SECURE",
            .insecure => "INSECURE",
            .bogus => "BOGUS",
            .indeterminate => "INDETERMINATE",
            .@"error" => "ERROR",
        };
    }

    /// Strict weakest-link aggregation for CNAME/DNAME chains:
    /// ERROR > BOGUS > INDETERMINATE > INSECURE > SECURE.
    pub fn combine(a: Status, b: Status) Status {
        if (a == .@"error" or b == .@"error") return .@"error";
        if (a == .bogus or b == .bogus) return .bogus;
        if (a == .indeterminate or b == .indeterminate) return .indeterminate;
        if (a == .insecure or b == .insecure) return .insecure;
        return .secure;
    }
};

pub const Reason = enum {
    unsigned_delegation,
    nsec3_optout,
    unsupported_algorithm,
    no_trust_anchor,
    ds_mismatch,
    dnskey_missing,
    rrsig_missing,
    rrsig_expired,
    rrsig_not_yet_valid,
    signature_invalid,
    invalid_denial_proof,
    upstream_stripped_dnssec,
    query_timeout,
    network_error,
    upstream_error,
    query_limit_exceeded,
    deadline_exceeded,
    chain_limit_exceeded,
    signature_limit_exceeded,
    nsec3_iteration_limit,
    nsec3_hash_limit,

    pub fn code(self: Reason) []const u8 {
        return switch (self) {
            .unsigned_delegation => "UNSIGNED_DELEGATION",
            .nsec3_optout => "NSEC3_OPTOUT",
            .unsupported_algorithm => "UNSUPPORTED_ALGORITHM",
            .no_trust_anchor => "NO_TRUST_ANCHOR",
            .ds_mismatch => "DS_MISMATCH",
            .dnskey_missing => "DNSKEY_MISSING",
            .rrsig_missing => "RRSIG_MISSING",
            .rrsig_expired => "RRSIG_EXPIRED",
            .rrsig_not_yet_valid => "RRSIG_NOT_YET_VALID",
            .signature_invalid => "SIGNATURE_INVALID",
            .invalid_denial_proof => "INVALID_DENIAL_PROOF",
            .upstream_stripped_dnssec => "UPSTREAM_STRIPPED_DNSSEC",
            .query_timeout => "QUERY_TIMEOUT",
            .network_error => "NETWORK_ERROR",
            .upstream_error => "UPSTREAM_ERROR",
            .query_limit_exceeded => "QUERY_LIMIT_EXCEEDED",
            .deadline_exceeded => "DEADLINE_EXCEEDED",
            .chain_limit_exceeded => "CHAIN_LIMIT_EXCEEDED",
            .signature_limit_exceeded => "SIGNATURE_LIMIT_EXCEEDED",
            .nsec3_iteration_limit => "NSEC3_ITERATION_LIMIT",
            .nsec3_hash_limit => "NSEC3_HASH_LIMIT",
        };
    }

    pub fn description(self: Reason) []const u8 {
        return switch (self) {
            .unsigned_delegation => "parent zone proves unsigned delegation without DS",
            .nsec3_optout => "NSEC3 Opt-Out span covers unsigned delegation or denial",
            .unsupported_algorithm => "all DS algorithms or digest types are unsupported",
            .no_trust_anchor => "no active trust anchor covers target domain",
            .ds_mismatch => "no DNSKEY matches parent DS or trust anchor",
            .dnskey_missing => "required DNSKEY RRset is missing",
            .rrsig_missing => "signed zone response is missing covering RRSIG",
            .rrsig_expired => "RRSIG signature has expired at verification time",
            .rrsig_not_yet_valid => "RRSIG signature is not yet valid at verification time",
            .signature_invalid => "cryptographic signature or signer validation failed",
            .invalid_denial_proof => "NSEC or NSEC3 denial or wildcard proof is missing or invalid",
            .upstream_stripped_dnssec => "upstream resolver appears to have stripped DNSSEC records",
            .query_timeout => "DNS query timed out",
            .network_error => "network or transport failure",
            .upstream_error => "upstream server returned error RCODE or malformed packet",
            .query_limit_exceeded => "reached maximum DNS query budget",
            .deadline_exceeded => "reached total validation time limit",
            .chain_limit_exceeded => "CNAME/DNAME loop or chain depth limit exceeded",
            .signature_limit_exceeded => "cryptographic signature attempt limit exceeded",
            .nsec3_iteration_limit => "NSEC3 iteration count exceeds safety limit",
            .nsec3_hash_limit => "cumulative NSEC3 hash computation limit exceeded",
        };
    }
};

pub const ValidationMode = enum {
    recursive,
    iterative,

    pub fn label(self: ValidationMode) []const u8 {
        return switch (self) {
            .recursive => "recursive",
            .iterative => "iterative",
        };
    }
};

pub const ResponseKind = enum {
    positive,
    nxdomain,
    nodata,
    @"error",

    pub fn label(self: ResponseKind) []const u8 {
        return switch (self) {
            .positive => "positive",
            .nxdomain => "nxdomain",
            .nodata => "nodata",
            .@"error" => "error",
        };
    }
};

pub const ProofKind = enum {
    nsec,
    nsec3,
    nsec3_optout,

    pub fn label(self: ProofKind) []const u8 {
        return switch (self) {
            .nsec => "NSEC",
            .nsec3 => "NSEC3",
            .nsec3_optout => "NSEC3 Opt-Out",
        };
    }
};

pub const ProofSummary = struct {
    kind: ProofKind,
    description: []u8,

    pub fn deinit(self: *ProofSummary, allocator: std.mem.Allocator) void {
        allocator.free(self.description);
    }
};

pub const TrustAnchorInfo = struct {
    zone: []u8,
    kind: []const u8,
    key_tag: u16,
    algorithm: u8,
    digest_type: ?u8 = null,
    source: []const u8,

    pub fn deinit(self: *TrustAnchorInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.zone);
    }
};

pub const ChainStep = struct {
    zone: []u8,
    status: Status,

    pub fn deinit(self: *ChainStep, allocator: std.mem.Allocator) void {
        allocator.free(self.zone);
    }
};

pub const AnswerRecord = struct {
    name: []u8,
    ttl: u32,
    class: u16,
    rtype: u16,
    /// Uncompressed canonical wire RDATA (self-contained without external packet pointers).
    rdata: []u8,
    status: Status,

    pub fn deinit(self: *AnswerRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.rdata);
    }
};

pub const EdeInfo = struct {
    code: u16,
    text: ?[]u8 = null,

    pub fn deinit(self: *EdeInfo, allocator: std.mem.Allocator) void {
        if (self.text) |t| allocator.free(t);
    }
};

pub const QueryStage = enum {
    target,
    chain,

    pub fn label(self: QueryStage) []const u8 {
        return switch (self) {
            .target => "target",
            .chain => "chain",
        };
    }
};

pub const QueryLogEntry = struct {
    stage: QueryStage = .target,
    qname: []u8,
    qtype: u16,
    server: []u8,
    protocol: Protocol,
    http_version: HttpVersion = .http1,
    rcode: ?u16 = null,
    elapsed_ms: u64 = 0,
    retries: u16 = 0,
    tcp_fallback: bool = false,
    referral_zone: ?[]u8 = null,
    error_name: ?[]const u8 = null,
    ede: ?EdeInfo = null,

    pub fn deinit(self: *QueryLogEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.qname);
        allocator.free(self.server);
        if (self.referral_zone) |z| allocator.free(z);
        if (self.ede) |*e| e.deinit(allocator);
    }
};

pub const ValidationEvent = struct {
    zone: []u8,
    message: []u8,

    pub fn deinit(self: *ValidationEvent, allocator: std.mem.Allocator) void {
        allocator.free(self.zone);
        allocator.free(self.message);
    }
};

pub const VerifyResult = struct {
    status: Status = .@"error",
    reason: ?Reason = null,
    error_detail: ?[]u8 = null,
    query_name: []u8 = &.{},
    query_type: u16 = 1,
    query_class: u16 = 1,
    server_host: []u8 = &.{},
    server_port: u16 = 53,
    protocol: Protocol = .udp,
    http_version: HttpVersion = .http1,
    http_version_known: bool = true,
    resolved_ip: ?[]u8 = null,
    diagnostics: diag_types.QueryDiagnostics = .{},
    response_rcode: ?u16 = null,
    response_kind: ResponseKind = .@"error",
    mode: ValidationMode = .recursive,
    query_time: i64 = 0,
    verification_time: i64 = 0,
    verify_time_overridden: bool = false,
    trust_anchors: std.ArrayList(TrustAnchorInfo) = .empty,
    chain: std.ArrayList(ChainStep) = .empty,
    proof: ?ProofSummary = null,
    answers: std.ArrayList(AnswerRecord) = .empty,
    queries: std.ArrayList(QueryLogEntry) = .empty,
    events: std.ArrayList(ValidationEvent) = .empty,
    total_queries: u32 = 0,
    elapsed_ms: u64 = 0,

    pub fn exitCode(self: *const VerifyResult) u8 {
        return switch (self.status) {
            .secure, .insecure => 0,
            .bogus, .indeterminate, .@"error" => 1,
        };
    }

    pub fn addEvent(self: *VerifyResult, allocator: std.mem.Allocator, zone: []const u8, comptime fmt: []const u8, args: anytype) !void {
        const z = try allocator.dupe(u8, zone);
        errdefer allocator.free(z);
        const msg = try allocator.print(fmt, args);
        errdefer allocator.free(msg);
        try self.events.append(allocator, .{ .zone = z, .message = msg });
    }

    pub fn addChainStepUnique(self: *VerifyResult, allocator: std.mem.Allocator, zone: []const u8, status: Status) !void {
        for (self.chain.items) |*step| {
            if (std.ascii.eqlIgnoreCase(step.zone, zone)) {
                step.status = Status.combine(step.status, status);
                return;
            }
        }
        const z = try allocator.dupe(u8, zone);
        errdefer allocator.free(z);
        try self.chain.append(allocator, .{ .zone = z, .status = status });
    }

    pub fn addTrustAnchorUnique(self: *VerifyResult, allocator: std.mem.Allocator, zone: []const u8, kind: []const u8, key_tag: u16, algorithm: u8, digest_type: ?u8, source: []const u8) !void {
        for (self.trust_anchors.items) |ta| {
            if (std.ascii.eqlIgnoreCase(ta.zone, zone) and
                std.mem.eql(u8, ta.kind, kind) and
                ta.key_tag == key_tag and
                ta.algorithm == algorithm and
                ta.digest_type == digest_type)
            {
                return;
            }
        }
        const z = try allocator.dupe(u8, zone);
        errdefer allocator.free(z);
        try self.trust_anchors.append(allocator, .{
            .zone = z,
            .kind = kind,
            .key_tag = key_tag,
            .algorithm = algorithm,
            .digest_type = digest_type,
            .source = source,
        });
    }

    pub fn setProof(self: *VerifyResult, allocator: std.mem.Allocator, kind: ProofKind, description: []const u8) !void {
        const copy = try allocator.dupe(u8, description);
        if (self.proof) |*old| old.deinit(allocator);
        self.proof = .{ .kind = kind, .description = copy };
    }

    pub fn setErrorDetail(self: *VerifyResult, allocator: std.mem.Allocator, detail: []const u8) !void {
        const copy = try allocator.dupe(u8, detail);
        if (self.error_detail) |old| allocator.free(old);
        self.error_detail = copy;
    }

    pub fn deinit(self: *VerifyResult, allocator: std.mem.Allocator) void {
        if (self.error_detail) |d| allocator.free(d);
        if (self.query_name.len != 0) allocator.free(self.query_name);
        if (self.server_host.len != 0) allocator.free(self.server_host);
        if (self.resolved_ip) |ip| allocator.free(ip);
        self.diagnostics.deinit(allocator);
        for (self.trust_anchors.items) |*ta| ta.deinit(allocator);
        self.trust_anchors.deinit(allocator);
        for (self.chain.items) |*step| step.deinit(allocator);
        self.chain.deinit(allocator);
        if (self.proof) |*p| p.deinit(allocator);
        for (self.answers.items) |*ans| ans.deinit(allocator);
        self.answers.deinit(allocator);
        for (self.queries.items) |*q| q.deinit(allocator);
        self.queries.deinit(allocator);
        for (self.events.items) |*ev| ev.deinit(allocator);
        self.events.deinit(allocator);
        self.* = .{};
    }
};
