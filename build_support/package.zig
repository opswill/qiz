// Packages the selected target binary into a deterministic tar.gz archive and SHA-256 checksum.
const std = @import("std");
const host = @import("host_io.zig");
const HostTools = @import("tools.zig").HostTools;

pub fn register(
    b: *std.Build,
    tools: HostTools,
    platform_name: []const u8,
    exe: *std.Build.Step.Compile,
) void {
    const step = b.step(
        "package",
        "Build selected target and write releases/qiz-<target>.tar.gz and .sha256 (-Dtarget; default: native)",
    );
    const run = b.addRunArtifact(tools.package);
    run.addArg(platform_name);
    run.addFileArg(exe.getEmittedBin());
    run.addArg("releases");
    run.has_side_effects = true;
    run.setCwd(b.path("."));
    step.dependOn(&run.step);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 3 and args.len != 4) return error.InvalidArguments;
    const target_name = args[1];
    const source_path = args[2];
    const dest_dir = if (args.len == 4) args[3] else "releases";
    try generate(init.io, init.gpa, init.environ_map, std.Io.Dir.cwd(), target_name, source_path, dest_dir);
}

pub fn generate(
    io: std.Io,
    allocator: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    cwd: std.Io.Dir,
    target_name: []const u8,
    source_path: []const u8,
    destination: []const u8,
) !void {
    if (target_name.len == 0 or
        std.mem.eql(u8, target_name, ".") or
        std.mem.eql(u8, target_name, "..") or
        std.mem.indexOfAny(u8, target_name, "/\\:\r\n") != null)
    {
        return error.InvalidTargetName;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Canonicalize destination before computing the lock key so `./releases` and `releases` serialize.
    try cwd.createDirPath(io, destination);
    const dest_abs = try cwd.realPathFileAlloc(io, destination, a);
    const lock_key = host.sha256Bytes(try a.print("{s}|{s}", .{ dest_abs, target_name }));
    const lock_dir = try host.tempDir(env);
    const lock_path = try std.Io.Dir.path.join(a, &.{
        lock_dir,
        try a.print("qiz-package-{s}.lock", .{std.fmt.bytesToHex(lock_key[0..12], .lower)}),
    });
    const lock = try std.Io.Dir.cwd().createFile(io, lock_path, .{ .read = true, .truncate = false });
    defer lock.close(io);
    try lock.lock(io, .exclusive);
    defer lock.unlock(io);

    const archive_name = try a.print("qiz-{s}.tar.gz", .{target_name});
    const archive_path = try std.Io.Dir.path.join(a, &.{ destination, archive_name });
    const checksum_path = try a.print("{s}.sha256", .{archive_path});
    const old_archive = try existingFile(io, cwd, archive_path);
    const old_checksum = try existingFile(io, cwd, checksum_path);

    var nonce: [12]u8 = undefined;
    io.random(&nonce);
    const stage = try std.Io.Dir.path.join(a, &.{ destination, try a.print(".package-{s}", .{std.fmt.bytesToHex(nonce, .lower)}) });
    try cwd.createDir(io, stage, .default_dir);
    var preserve_backups = false;
    defer if (!preserve_backups) cwd.deleteTree(io, stage) catch {};

    const staged_archive = try std.Io.Dir.path.join(a, &.{ stage, "archive" });
    const staged_checksum = try std.Io.Dir.path.join(a, &.{ stage, "checksum" });
    const archive_backup = try std.Io.Dir.path.join(a, &.{ stage, "previous-archive" });
    const checksum_backup = try std.Io.Dir.path.join(a, &.{ stage, "previous-checksum" });

    try writeArchive(io, allocator, cwd, source_path, target_name, staged_archive);
    const digest = try host.sha256File(io, cwd, staged_archive);
    const hex = std.fmt.bytesToHex(digest, .lower);
    try writeFileAtomic(io, cwd, staged_checksum, try a.print("{s}  {s}\n", .{ &hex, archive_name }));

    var backed_archive = false;
    var backed_checksum = false;
    var installed_archive = false;
    errdefer {
        if (installed_archive) cwd.deleteFile(io, archive_path) catch |err| {
            preserve_backups = true;
            std.debug.print("Unable to remove incomplete package {s}: {t}\n", .{ archive_path, err });
        };
        if (backed_archive) restore(io, cwd, archive_backup, archive_path) catch {
            preserve_backups = true;
        };
        if (backed_checksum) restore(io, cwd, checksum_backup, checksum_path) catch {
            preserve_backups = true;
        };
        if (preserve_backups) std.debug.print("Package recovery directory retained at {s}\n", .{stage});
    }

    if (old_archive) {
        try cwd.rename(archive_path, cwd, archive_backup, io);
        backed_archive = true;
    }
    if (old_checksum) {
        try cwd.rename(checksum_path, cwd, checksum_backup, io);
        backed_checksum = true;
    }
    try cwd.rename(staged_archive, cwd, archive_path, io);
    installed_archive = true;
    try cwd.rename(staged_checksum, cwd, checksum_path, io);
}

fn existingFile(io: std.Io, cwd: std.Io.Dir, path: []const u8) !bool {
    const stat = cwd.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (stat.kind != .file) return error.InvalidPackageDestination;
    return true;
}

fn restore(io: std.Io, cwd: std.Io.Dir, backup: []const u8, path: []const u8) !void {
    cwd.rename(backup, cwd, path, io) catch |err| {
        std.debug.print("Unable to restore {s} from {s}: {t}\n", .{ path, backup, err });
        return err;
    };
}

fn writeFileAtomic(io: std.Io, cwd: std.Io.Dir, path: []const u8, contents: []const u8) !void {
    var file = try cwd.createFileAtomic(io, path, .{ .replace = true });
    defer file.deinit(io);
    var writer = file.file.writer(io, &.{});
    try writer.interface.writeAll(contents);
    try file.replace(io);
}

fn writeArchive(
    io: std.Io,
    allocator: std.mem.Allocator,
    cwd: std.Io.Dir,
    source_path: []const u8,
    root_name: []const u8,
    archive_path: []const u8,
) !void {
    const stat = try cwd.statFile(io, source_path, .{});

    var archive_file = try cwd.createFileAtomic(io, archive_path, .{ .replace = true });
    defer archive_file.deinit(io);

    var archive_buffer: [64 * 1024]u8 = undefined;
    var archive_writer = archive_file.file.writer(io, &archive_buffer);

    var gzip_buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var gzip = try std.compress.flate.Compress.init(&archive_writer.interface, &gzip_buffer, .gzip, .default);
    var tar_writer: std.tar.Writer = .{ .underlying_writer = &gzip.writer };
    try tar_writer.setRoot(root_name);

    switch (stat.kind) {
        .file => {
            var file = try cwd.openFile(io, source_path, .{});
            defer file.close(io);
            var file_buffer: [64 * 1024]u8 = undefined;
            var reader = file.reader(io, &file_buffer);
            const base = std.Io.Dir.path.basename(source_path);
            const mode = normalizedMode(base, stat);
            try tar_writer.writeFileStream(base, stat.size, &reader.interface, .{ .mode = mode });
        },
        .directory => {
            var root = try cwd.openDir(io, source_path, .{ .iterate = true });
            defer root.close(io);
            try addDirectoryToTar(io, allocator, &tar_writer, root, "");
        },
        else => return error.UnsupportedArchiveEntry,
    }
    try tar_writer.finishPedantically();
    try gzip.finish();
    try archive_writer.interface.flush();
    try archive_file.replace(io);
}

const ArchiveEntry = struct {
    name: []const u8,
    kind: std.Io.File.Kind,
};

fn addDirectoryToTar(
    io: std.Io,
    allocator: std.mem.Allocator,
    tar_writer: *std.tar.Writer,
    dir: std.Io.Dir,
    prefix: []const u8,
) !void {
    var entries: std.ArrayList(ArchiveEntry) = .empty;
    defer {
        for (entries.items) |entry| allocator.free(entry.name);
        entries.deinit(allocator);
    }

    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        const name = try allocator.dupe(u8, entry.name);
        errdefer allocator.free(name);
        try entries.append(allocator, .{ .name = name, .kind = entry.kind });
    }
    std.mem.sort(ArchiveEntry, entries.items, {}, lessThanArchiveEntry);

    for (entries.items) |entry| switch (entry.kind) {
        .file => {
            var file = try dir.openFile(io, entry.name, .{});
            defer file.close(io);
            var file_buffer: [64 * 1024]u8 = undefined;
            var reader = file.reader(io, &file_buffer);
            const archive_path = try joinArchivePath(allocator, prefix, entry.name);
            defer allocator.free(archive_path);
            const stat = try file.stat(io);
            const mode = normalizedMode(entry.name, stat);
            try tar_writer.writeFileStream(archive_path, stat.size, &reader.interface, .{ .mode = mode });
        },
        .directory => {
            var child = try dir.openDir(io, entry.name, .{ .iterate = true });
            defer child.close(io);
            const archive_path = try joinArchivePath(allocator, prefix, entry.name);
            defer allocator.free(archive_path);
            try tar_writer.writeDir(archive_path, .{ .mode = 0o755 });
            try addDirectoryToTar(io, allocator, tar_writer, child, archive_path);
        },
        else => return error.UnsupportedArchiveEntry,
    };
}

fn normalizedMode(entry_name: []const u8, stat: std.Io.File.Stat) u32 {
    // Normalize permissions across hosts (including cross-compiled Windows binaries on POSIX).
    if (std.mem.eql(u8, entry_name, "qiz") or std.mem.eql(u8, entry_name, "qiz.exe")) return 0o755;
    const is_exec = std.Io.File.Permissions.has_executable_bit and (stat.permissions.toMode() & 0o111) != 0;
    return if (is_exec) 0o755 else 0o644;
}

fn lessThanArchiveEntry(_: void, lhs: ArchiveEntry, rhs: ArchiveEntry) bool {
    return std.mem.lessThan(u8, lhs.name, rhs.name);
}

fn joinArchivePath(allocator: std.mem.Allocator, prefix: []const u8, name: []const u8) ![]u8 {
    if (prefix.len == 0) return allocator.dupe(u8, name);
    return allocator.print("{s}/{s}", .{ prefix, name });
}
