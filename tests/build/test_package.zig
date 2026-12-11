// Package archive determinism, checksum format, permission normalization, and failure rollback tests.
const std = @import("std");
const build_tools = @import("build_tools");
const package = build_tools.package;

const a = std.testing.allocator;
const io = std.testing.io;

test "package writes deterministic archive, normalized modes, and matching sha256" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env = try std.testing.environ.createMap(a);
    defer env.deinit();
    const lock_tmp = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(lock_tmp);
    try env.put("TMPDIR", lock_tmp);
    try env.put("TEMP", lock_tmp);
    try env.put("TMP", lock_tmp);

    const content = "qiz binary fixture\n";
    try tmp.dir.createDirPath(io, "install/bin");
    try tmp.dir.writeFile(io, .{ .sub_path = "install/bin/qiz", .data = content });
    if (std.Io.File.Permissions.has_executable_bit) {
        var f = try tmp.dir.openFile(io, "install/bin/qiz", .{ .mode = .read_write });
        defer f.close(io);
        try f.setPermissions(io, .fromMode(0o700));
    }

    // Two consecutive runs must produce byte-identical archives and checksums.
    try package.generate(io, a, &env, tmp.dir, "linux-x86_64-gnu", "install/bin", "releases");
    const first_archive = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz", a, .limited(1024 * 1024));
    defer a.free(first_archive);
    const first_sum = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz.sha256", a, .limited(4096));
    defer a.free(first_sum);

    try package.generate(io, a, &env, tmp.dir, "linux-x86_64-gnu", "install/bin", "releases");
    const second_archive = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz", a, .limited(1024 * 1024));
    defer a.free(second_archive);
    const second_sum = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz.sha256", a, .limited(4096));
    defer a.free(second_sum);

    try std.testing.expectEqualSlices(u8, first_archive, second_archive);
    try std.testing.expectEqualStrings(first_sum, second_sum);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(first_archive, &digest, .{});
    const expected_sum = try a.print("{s}  qiz-linux-x86_64-gnu.tar.gz\n", .{std.fmt.bytesToHex(digest, .lower)});
    defer a.free(expected_sum);
    try std.testing.expectEqualStrings(expected_sum, first_sum);

    var input = std.Io.Reader.fixed(first_archive);
    var buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var gzip = std.compress.flate.Decompress.init(&input, .gzip, &buffer);
    var names: [4096]u8 = undefined;
    var links: [4096]u8 = undefined;
    var tar = std.tar.Iterator.init(&gzip.reader, .{ .file_name_buffer = &names, .link_name_buffer = &links });
    var files: usize = 0;
    while (try tar.next()) |entry| {
        if (entry.kind != .file) continue;
        files += 1;
        try std.testing.expectEqualStrings("linux-x86_64-gnu/qiz", entry.name);
        try std.testing.expectEqual(@as(u32, 0o755), entry.mode);
        var data: [content.len]u8 = undefined;
        var writer = std.Io.Writer.fixed(&data);
        try tar.streamRemaining(entry, &writer);
        try std.testing.expectEqualStrings(content, writer.buffered());
    }
    try std.testing.expectEqual(@as(usize, 1), files);
}

test "missing source fails packaging without clobbering existing archive" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env = try std.testing.environ.createMap(a);
    defer env.deinit();
    const lock_tmp = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(lock_tmp);
    try env.put("TMPDIR", lock_tmp);
    try env.put("TEMP", lock_tmp);
    try env.put("TMP", lock_tmp);

    try tmp.dir.createDirPath(io, "bin");
    try tmp.dir.writeFile(io, .{ .sub_path = "bin/qiz", .data = "v1\n" });
    try package.generate(io, a, &env, tmp.dir, "linux-x86_64-gnu", "bin", "releases");
    const prev_sum = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz.sha256", a, .limited(4096));
    defer a.free(prev_sum);

    try std.testing.expectError(error.FileNotFound, package.generate(io, a, &env, tmp.dir, "linux-x86_64-gnu", "missing", "releases"));
    const after_sum = try tmp.dir.readFileAlloc(io, "releases/qiz-linux-x86_64-gnu.tar.gz.sha256", a, .limited(4096));
    defer a.free(after_sum);
    try std.testing.expectEqualStrings(prev_sum, after_sum);
}

test "package rejects unsafe target names" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env = try std.testing.environ.createMap(a);
    defer env.deinit();
    for ([_][]const u8{ "", ".", "..", "a/b", "a\\b" }) |bad| {
        try std.testing.expectError(error.InvalidTargetName, package.generate(io, a, &env, tmp.dir, bad, "bin", "releases"));
    }
}
