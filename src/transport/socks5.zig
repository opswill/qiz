// SOCKS5 CONNECT and UDP ASSOCIATE client helpers.
const std = @import("std");
const Proxy = @import("../options.zig").Proxy;
const dns = @import("../dns/wire.zig");
const net = @import("../platform/compat/net.zig");

pub const Relay = struct {
    host: []const u8,
    port: u16,
};

pub fn handshake(fd: net.Socket, proxy: Proxy, deadline: net.Deadline) !void {
    if (proxy.username != null) {
        try net.sendAllDeadline(fd, &.{ 0x05, 0x02, 0x00, 0x02 }, deadline);
    } else {
        try net.sendAllDeadline(fd, &.{ 0x05, 0x01, 0x00 }, deadline);
    }
    var sel: [2]u8 = undefined;
    try net.readAllDeadline(fd, &sel, deadline);
    if (sel[0] != 0x05) return error.InvalidSocks5Version;
    switch (sel[1]) {
        0x00 => {},
        0x02 => try auth(fd, proxy, deadline),
        0xff => return error.NoAcceptableSocks5AuthMethod,
        else => return error.UnsupportedSocks5AuthMethod,
    }
}

pub fn connectDomain(fd: net.Socket, host: []const u8, port: u16, deadline: net.Deadline) !void {
    var req: [4 + 1 + 255 + 2]u8 = undefined;
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    const off = 3 + try writeAddress(req[3..], host, port);
    try net.sendAllDeadline(fd, req[0..off], deadline);

    var h: [4]u8 = undefined;
    try net.readAllDeadline(fd, &h, deadline);
    if (h[0] != 0x05) return error.InvalidSocks5Version;
    if (h[1] != 0x00) return error.Socks5CommandFailed;
    const addr_len: usize = switch (h[3]) {
        0x01 => 4,
        0x03 => blk: {
            var len: [1]u8 = undefined;
            try net.readAllDeadline(fd, &len, deadline);
            if (len[0] == 0) return error.Socks5CommandFailed;
            break :blk len[0];
        },
        0x04 => 16,
        else => return error.UnsupportedSocks5Atyp,
    };
    var discard: [257]u8 = undefined;
    try net.readAllDeadline(fd, discard[0 .. addr_len + 2], deadline);
}

pub fn udpAssociate(control_fd: net.Socket, proxy_host: []const u8, deadline: net.Deadline, host_buf: *[256]u8) !Relay {
    try net.sendAllDeadline(control_fd, &.{ 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, deadline);
    var h: [4]u8 = undefined;
    try net.readAllDeadline(control_fd, &h, deadline);
    if (h[0] != 0x05) return error.InvalidSocks5Version;
    if (h[1] != 0x00) return error.Socks5UdpAssociateFailed;
    const host = switch (h[3]) {
        0x01 => blk: {
            var addr: [4]u8 = undefined;
            try net.readAllDeadline(control_fd, &addr, deadline);
            if (std.mem.eql(u8, addr[0..], &.{ 0, 0, 0, 0 })) break :blk proxy_host;
            break :blk try std.mem.print(host_buf, "{d}.{d}.{d}.{d}", .{ addr[0], addr[1], addr[2], addr[3] });
        },
        0x03 => blk: {
            var len: [1]u8 = undefined;
            try net.readAllDeadline(control_fd, &len, deadline);
            if (len[0] == 0) return error.Socks5UdpAssociateFailed;
            try net.readAllDeadline(control_fd, host_buf[0..len[0]], deadline);
            break :blk host_buf[0..len[0]];
        },
        0x04 => blk: {
            var addr: [16]u8 = undefined;
            try net.readAllDeadline(control_fd, &addr, deadline);
            if (std.mem.allEqual(u8, &addr, 0)) break :blk proxy_host;
            var w: std.Io.Writer = .fixed(host_buf);
            try dns.writeIpv6(&w, addr);
            break :blk w.buffered();
        },
        else => return error.UnsupportedSocks5Atyp,
    };
    var port_buf: [2]u8 = undefined;
    try net.readAllDeadline(control_fd, &port_buf, deadline);
    const relay_port = std.mem.readInt(u16, &port_buf, .big);
    if (relay_port == 0) return error.Socks5UdpAssociateFailed;
    return .{ .host = host, .port = relay_port };
}

pub const max_udp_header_len: usize = 3 + 1 + 1 + 255 + 2;

/// Writes a complete SOCKS5 UDP datagram (header + payload) into `out` without heap allocation.
pub fn encodeUdpPacket(out: []u8, host: []const u8, port: u16, payload: []const u8) ![]const u8 {
    if (out.len < 3) return error.BufferTooSmall;
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    const hdr_len = 3 + try writeAddress(out[3..], host, port);
    if (hdr_len + payload.len > out.len) return error.BufferTooSmall;
    @memcpy(out[hdr_len .. hdr_len + payload.len], payload);
    return out[0 .. hdr_len + payload.len];
}

pub fn appendUdpDomainPacket(allocator: std.mem.Allocator, out: *std.ArrayList(u8), host: []const u8, port: u16, payload: []const u8) !void {
    var hdr: [max_udp_header_len]u8 = undefined;
    hdr[0] = 0;
    hdr[1] = 0;
    hdr[2] = 0;
    const hdr_len = 3 + try writeAddress(hdr[3..], host, port);
    try out.ensureUnusedCapacity(allocator, hdr_len + payload.len);
    out.appendSliceAssumeCapacity(hdr[0..hdr_len]);
    out.appendSliceAssumeCapacity(payload);
}

pub fn udpPayload(packet: []const u8) ![]const u8 {
    if (packet.len < 4 or packet[0] != 0 or packet[1] != 0) return error.InvalidSocks5UdpPacket;
    if (packet[2] != 0) return error.FragmentedSocks5UdpPacketUnsupported;
    var pos: usize = 4;
    switch (packet[3]) {
        0x01 => pos += 4,
        0x03 => {
            if (pos >= packet.len) return error.InvalidSocks5UdpPacket;
            const len = packet[pos];
            if (len == 0) return error.InvalidSocks5UdpPacket;
            pos += 1 + len;
        },
        0x04 => pos += 16,
        else => return error.UnsupportedSocks5Atyp,
    }
    if (pos + 2 > packet.len) return error.InvalidSocks5UdpPacket;
    pos += 2;
    if (pos >= packet.len) return error.EmptyResponse;
    return packet[pos..];
}

fn writeAddress(out: []u8, host: []const u8, port: u16) !usize {
    if (host.len == 0 or host.len > 255) return error.InvalidHostName;
    if (dns.ip_literal.parse(host)) |addr| {
        switch (addr) {
            .ip4 => |ip4| {
                if (out.len < 1 + 4 + 2) return error.BufferTooSmall;
                out[0] = 0x01;
                @memcpy(out[1..5], &ip4);
                std.mem.writeInt(u16, out[5..7], port, .big);
                return 7;
            },
            .ip6 => |ip6| {
                if (out.len < 1 + 16 + 2) return error.BufferTooSmall;
                out[0] = 0x04;
                @memcpy(out[1..17], &ip6);
                std.mem.writeInt(u16, out[17..19], port, .big);
                return 19;
            },
        }
    } else |_| {}

    if (out.len < 1 + 1 + host.len + 2) return error.BufferTooSmall;
    out[0] = 0x03;
    out[1] = @intCast(host.len);
    @memcpy(out[2 .. 2 + host.len], host);
    std.mem.writeInt(u16, out[2 + host.len ..][0..2], port, .big);
    return 4 + host.len;
}

fn auth(fd: net.Socket, proxy: Proxy, deadline: net.Deadline) !void {
    const username = proxy.username orelse return error.Socks5AuthRequired;
    const password = proxy.password orelse return error.Socks5AuthRequired;
    if (username.len == 0 or password.len == 0) return error.Socks5AuthFailed;
    if (username.len > 255 or password.len > 255) return error.Socks5CredentialTooLong;

    // RFC 1929: VER (1) + ULEN (1) + UNAME (<=255) + PLEN (1) + PASSWD (<=255) = 513 bytes max.
    var req: [3 + 255 + 255]u8 = undefined;
    var off: usize = 0;
    req[off] = 0x01;
    off += 1;
    req[off] = @intCast(username.len);
    off += 1;
    @memcpy(req[off .. off + username.len], username);
    off += username.len;
    req[off] = @intCast(password.len);
    off += 1;
    @memcpy(req[off .. off + password.len], password);
    off += password.len;
    try net.sendAllDeadline(fd, req[0..off], deadline);

    var resp: [2]u8 = undefined;
    try net.readAllDeadline(fd, &resp, deadline);
    if (resp[0] != 0x01 or resp[1] != 0x00) return error.Socks5AuthFailed;
}
