// Public module exports used by tests and downstream Zig imports.
pub const app = @import("app.zig");
pub const cli = @import("cli/args.zig");
pub const options = @import("options.zig");
pub const diagnostics = @import("query_diagnostics.zig");
pub const validate = @import("cli/validate.zig");
pub const query = @import("query/request.zig");
pub const idn = @import("dns/idn.zig");
pub const execute = @import("query/execute.zig");
pub const diff_query = @import("query/diff.zig");
pub const diff_types = @import("diff_types.zig");
pub const diff_output = @import("output/diff.zig");
pub const check_query = @import("query/check.zig");
pub const check_types = @import("check_types.zig");
pub const check_output = @import("output/check.zig");
pub const trace = @import("query/trace.zig");
pub const iterative = @import("query/iterative.zig");
pub const verify_query = @import("query/verify.zig");
pub const rdap = @import("query/rdap.zig");
pub const resolver_config = @import("query/resolver_config.zig");
pub const search_query = @import("query/search.zig");
pub const output = @import("output/response.zig");
pub const style = @import("output/style.zig");
pub const rdap_output = @import("output/rdap.zig");
pub const verify_output = @import("output/verify.zig");
pub const bench = @import("bench/runner.zig");
pub const LatencyDistribution = @import("bench/latency_distribution.zig").LatencyDistribution;
pub const bench_udp = @import("bench/mux/udp_readiness.zig");
pub const bench_tcp = @import("bench/mux/tcp.zig");
pub const quic = @import("protocol/quic/client.zig");
pub const quic_stream = @import("protocol/quic/stream.zig");
pub const dns = @import("dns/wire.zig");
pub const dnssec = @import("dnssec/mod.zig");
pub const dnssec_types = @import("dnssec_types.zig");
pub const platform = @import("platform/compat/mod.zig");

comptime {
    _ = platform.win_rwlock;
}
