// Resolver configuration loading from CLI options and platform defaults.
const std = @import("std");
const Options = @import("../options.zig").Options;
const compat_resolver = @import("../platform/compat/resolver.zig");

pub fn fillDefaultServer(io: std.Io, allocator: std.mem.Allocator, opts: *Options) !void {
    // For non-UDP/TCP protocols, nameservers come from explicit @server only.
    if (opts.protocol != .udp and opts.protocol != .tcp) return;
    if (opts.servers.items.len != 0) return;

    const port = opts.port_override orelse 53;
    var system_servers = try compat_resolver.systemDnsServers(io, allocator, switch (opts.address_family) {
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
