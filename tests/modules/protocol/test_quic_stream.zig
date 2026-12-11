// QUIC stream scheduling, response ownership, and allocation-failure tests.
const std = @import("std");
const streams = @import("qiz").quic_stream;

test "DoQ writer retains partially consumed streams and skips blocked streams" {
    var payload: [4096]u8 = undefined;
    var entries = [_]streams.Stream{
        .{ .id = 0, .request = &payload },
        .{ .id = 4, .request = &payload },
    };
    var cursor: usize = 0;
    try std.testing.expect(streams.nextWritable(&entries, &cursor).? == &entries[0]);
    entries[0].written = 1400;
    try std.testing.expect(streams.nextWritable(&entries, &cursor).? == &entries[0]);
    entries[0].write_blocked = true;
    try std.testing.expect(streams.nextWritable(&entries, &cursor).? == &entries[1]);
    entries[1].written = payload.len;
    try std.testing.expectEqual(@as(?*streams.Stream, null), streams.nextWritable(&entries, &cursor));
    entries[0].write_blocked = false;
    try std.testing.expect(streams.nextWritable(&entries, &cursor).? == &entries[0]);
    entries[0].written = payload.len;
    try std.testing.expectEqual(@as(?*streams.Stream, null), streams.nextWritable(&entries, &cursor));
}

test "H3 collection uses the caller allocator and retains reusable response storage" {
    var stream: streams.Stream = .{ .h3_status = 200, .closed = true };
    defer stream.deinit(std.testing.allocator);
    try stream.response.appendSlice(std.testing.allocator, "dns-response");
    const original = stream.response.items.ptr;
    var storage: [128]u8 = undefined;
    var caller = std.heap.FixedBufferAllocator.init(&storage);
    const response = try streams.collectH3Response(caller.allocator(), &stream);
    defer caller.allocator().free(response);
    try std.testing.expectEqualStrings("dns-response", response);
    try std.testing.expect(response.ptr != original);
    try std.testing.expect(stream.response.items.ptr == original);
    try std.testing.expectEqualStrings("dns-response", stream.response.items);
}

test "H3 collection allocation failures preserve the source response" {
    var stream: streams.Stream = .{ .h3_status = 200, .closed = true };
    defer stream.deinit(std.testing.allocator);
    try stream.response.appendSlice(std.testing.allocator, "dns-response");
    try std.testing.checkAllAllocationFailures(std.testing.allocator, collectResponse, .{&stream});
    try std.testing.expectEqualStrings("dns-response", stream.response.items);
}

fn collectResponse(allocator: std.mem.Allocator, stream: *streams.Stream) !void {
    const response = try streams.collectH3Response(allocator, stream);
    defer allocator.free(response);
}
