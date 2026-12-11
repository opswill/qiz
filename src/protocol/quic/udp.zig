// UDP socket and SOCKS5 relay setup for QUIC transports.
const std = @import("std");
const Options = @import("../../options.zig").Options;
const Server = @import("../../options.zig").Server;
const socks5 = @import("../../transport/socks5.zig");
const tcp = @import("../../transport/tcp.zig");
const net = @import("../../platform/compat/net.zig");

pub const Conn = struct {
    peer: net.DatagramPeer,
    control_fd: ?net.Socket = null,
    use_proxy: bool = false,
    target_host: []const u8 = "",
    target_port: u16 = 0,

    pub fn close(self: *Conn) void {
        self.peer.close();
        if (self.control_fd) |fd| net.close(fd);
        self.* = undefined;
    }
};

pub fn connect(opts: *const Options, server: Server) !Conn {
    const deadline = net.Deadline.init(opts.timeout_ms);
    var control_fd: ?net.Socket = null;
    errdefer if (control_fd) |fd| net.close(fd);

    var relay_host_buf: [256]u8 = undefined;
    const udp_host, const udp_port = if (opts.proxy) |proxy| blk: {
        const fd = try tcp.connectSocketDeadline(proxy.host, proxy.port, .any, opts.bind_addr, opts.bind_port, deadline);
        control_fd = fd;
        try socks5.handshake(fd, proxy, deadline);
        const relay = try socks5.udpAssociate(fd, proxy.host, deadline, &relay_host_buf);
        break :blk .{ relay.host, relay.port };
    } else .{ server.host, server.port };

    return .{
        .peer = try net.connectDatagramPeer(
            udp_host,
            udp_port,
            if (opts.proxy != null) .any else tcp.netFamily(opts.address_family),
            opts.bind_addr,
            opts.bind_port,
        ),
        .control_fd = control_fd,
        .use_proxy = opts.proxy != null,
        .target_host = server.host,
        .target_port = server.port,
    };
}
