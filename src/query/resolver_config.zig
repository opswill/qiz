// Resolver configuration loading from CLI options and platform defaults.
const std = @import("std");
const dns = @import("../dns/wire.zig");
const options_mod = @import("../options.zig");
const compat_resolver = @import("../platform/compat/resolver.zig");

const AddressFamily = options_mod.AddressFamily;
const Options = options_mod.Options;

/// Returns the effective IP address family for direct connections, inferring IPv4/IPv6
/// from a literal `--bind` address when `-4`/`-6` was omitted and no proxy is configured.
pub fn effectiveAddressFamily(opts: *const Options) AddressFamily {
    if (opts.address_family != .any) return opts.address_family;
    if (opts.proxy != null) return .any;
    const bind_addr = opts.bind_addr orelse return .any;
    const parsed = dns.ip_literal.parse(bind_addr) catch return .any;
    return switch (parsed) {
        .ip4 => .ipv4,
        .ip6 => .ipv6,
    };
}

pub fn fillDefaultServer(io: std.Io, allocator: std.mem.Allocator, opts: *Options) !void {
    // For non-UDP/TCP protocols, nameservers come from explicit @server only.
    if (opts.protocol != .udp and opts.protocol != .tcp) return;
    if (opts.servers.items.len != 0) return;

    const port = opts.port_override orelse 53;
    var system_servers = try compat_resolver.systemDnsServers(io, allocator, switch (effectiveAddressFamily(opts)) {
        .any => .any,
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
    });
    defer system_servers.deinit(allocator);

    var system_index: usize = 0;
    errdefer {
        while (system_index < system_servers.items.len) : (system_index += 1) allocator.free(system_servers.items[system_index]);
    }
    while (system_index < system_servers.items.len) : (system_index += 1) {
        const host = system_servers.items[system_index];
        try opts.servers.append(allocator, .{
            .original = host,
            .host = host,
            .port = port,
            .owned_host = true,
        });
    }
    system_servers.items.len = 0;
    if (opts.servers.items.len != 0) return;

    return error.NoSystemResolver;
}

pub fn fillSearchConfig(io: std.Io, allocator: std.mem.Allocator, opts: *Options) !void {
    if (!opts.search) return;
    if (opts.search_domains.items.len != 0) {
        if (opts.ndots) |explicit| opts.effective_ndots = explicit;
        return;
    }

    var config = try compat_resolver.systemSearchConfig(io, allocator);
    defer config.deinit(allocator);

    opts.effective_ndots = opts.ndots orelse config.ndots;
    var index: usize = 0;
    errdefer {
        while (index < config.domains.items.len) : (index += 1) allocator.free(config.domains.items[index]);
    }
    while (index < config.domains.items.len) : (index += 1) {
        try opts.search_domains.append(allocator, config.domains.items[index]);
    }
    config.domains.items.len = 0;
}
