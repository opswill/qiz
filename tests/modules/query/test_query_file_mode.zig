// Query file-mode execution tests using local DNS fixtures.
const std = @import("std");
const qiz = @import("qiz");
const fake_dns = @import("test_support");

const FakeTcpDns = fake_dns.FakeTcpDns;

test "query and bench file limits accept exactly one MiB and reject larger files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(dir_path);
    const path = try std.fs.path.join(std.testing.allocator, &.{ dir_path, "queries.txt" });
    defer std.testing.allocator.free(path);
    const content = try std.testing.allocator.alloc(u8, 1024 * 1024 + 1);
    defer std.testing.allocator.free(content);
    @memset(content, ' ');
    for ([_]usize{ 0, 4096, 1024 * 1024 - 1, 1024 * 1024, 1024 * 1024 + 1 }) |size| {
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "queries.txt", .data = content[0..size] });
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        const expected = if (size > 1024 * 1024) error.FileTooBig else error.EmptyQueryFile;
        try std.testing.expectError(expected, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "@127.0.0.1", "--file", path }, &stdout.writer, &stderr.writer));
        try std.testing.expectError(expected, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "bench", "@127.0.0.1", "--file", path }, &stdout.writer, &stderr.writer));
        try std.testing.expectEqual(@as(usize, 0), stdout.written().len);
    }
}

test "bench file rejects positional query" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "@1.1.1.1", "example.com", "--file", "queries.txt" });
    defer opts.deinit(std.testing.allocator);

    try std.testing.expectError(error.BenchFileConflict, qiz.validate.options(&opts));
}

test "plain query file mode validates without positional name" {
    var opts = try qiz.cli.parse(std.testing.allocator, &.{ "--file", "queries.txt" });
    defer opts.deinit(std.testing.allocator);

    try qiz.validate.options(&opts);
    try std.testing.expect(opts.name == null);

    var conflict = try qiz.cli.parse(std.testing.allocator, &.{ "example.com", "--file", "queries.txt" });
    defer conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.QueryFileConflict, qiz.validate.options(&conflict));

    var with_types = try qiz.cli.parse(std.testing.allocator, &.{ "--file", "queries.txt", "--type", "AAAA", "-t", "MX" });
    defer with_types.deinit(std.testing.allocator);
    try qiz.validate.options(&with_types);
    try std.testing.expectEqual(@as(usize, 2), with_types.query_types.items.len);

    var class_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "--file", "queries.txt", "--class", "CLASS3" });
    defer class_conflict.deinit(std.testing.allocator);
    try std.testing.expectError(error.QueryFileConflict, qiz.validate.options(&class_conflict));

    var reverse_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "-r", "1.1.1.1", "--file", "queries.txt" });
    defer reverse_conflict.deinit(std.testing.allocator);
    var query_diag: qiz.validate.Diagnostic = .{};
    try std.testing.expectError(error.QueryFileConflict, qiz.validate.optionsWithDiagnostic(&reverse_conflict, &query_diag));
    try std.testing.expectEqualStrings("--file cannot be combined with -r/--reverse", query_diag.message());

    var bench_reverse_conflict = try qiz.cli.parse(std.testing.allocator, &.{ "bench", "-r", "1.1.1.1", "--file", "queries.txt" });
    defer bench_reverse_conflict.deinit(std.testing.allocator);
    var bench_diag: qiz.validate.Diagnostic = .{};
    try std.testing.expectError(error.BenchFileConflict, qiz.validate.optionsWithDiagnostic(&bench_reverse_conflict, &bench_diag));
    try std.testing.expectEqualStrings("bench --file cannot be combined with -r/--reverse", bench_diag.message());
}

test "plain query file runs each query" {
    var file = try fake_dns.TempPath.init("queries.txt", "# comment\none.example A\ntwo.example AAAA IN\n");
    defer file.deinit();
    const path = file.path;

    var server: FakeTcpDns = .{ .expected_accepts = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", path, "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
    const text = try stdout.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "one.example. A ->") != null);
    try std.testing.expect(std.mem.find(u8, text, "two.example. AAAA ->") != null);
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "plain query file supports json array output" {
    var file = try fake_dns.TempPath.init("queries.txt", "one.example A\ntwo.example AAAA\n");
    defer file.deinit();
    const path = file.path;

    var server: FakeTcpDns = .{ .expected_accepts = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", path, "--json", "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
    const text = try stdout.toOwnedSlice();
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.startsWith(u8, text, "{\"responses\":["));
    try std.testing.expect(std.mem.find(u8, text, "\"name\":\"one.example\"") != null);
    try std.testing.expect(std.mem.find(u8, text, "\"name\":\"two.example\"") != null);
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "plain query file rejects multiple servers" {
    var file = try fake_dns.TempPath.init("queries.txt", "one.example A\n");
    defer file.deinit();
    const path = file.path;

    var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stdout.deinit();
    var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stderr.deinit();

    try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, std.testing.allocator, &.{ "@192.0.2.1", "@192.0.2.2", "--tcp", "--file", path, "--json", "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
    try std.testing.expect(std.mem.find(u8, stderr.written(), "MultipleServersUnsupported") != null);
}

test "plain query file failure returns nonzero with structured json error entry" {
    var file = try fake_dns.TempPath.init("queries.txt", "one.example A\n");
    defer file.deinit();
    const path = file.path;

    const oversized = try std.testing.allocator.alloc(u8, 257);
    defer std.testing.allocator.free(oversized);
    oversized[0] = '@';
    @memset(oversized[1..], 'a');

    var human_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_out.deinit();
    var human_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer human_err.deinit();
    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ oversized, "--tcp", "--file", path }, &human_out.writer, &human_err.writer));

    var json_out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_out.deinit();
    var json_err: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer json_err.deinit();
    try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ oversized, "--tcp", "--file", path, "--json" }, &json_out.writer, &json_err.writer));
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json_out.written(), .{});
    defer parsed.deinit();
    const responses = parsed.value.object.get("responses").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), responses.len);
    const err_obj = responses[0].object.get("error").?.object;
    try std.testing.expectEqualStrings("HostNameTooLong", err_obj.get("code").?.string);
    try std.testing.expectEqual(@as(i64, 0), responses[0].object.get("timing").?.object.get("retries").?.integer);
}

test "plain query file continues after per-line build failure in short and human modes" {
    var file = try fake_dns.TempPath.init("queries.txt", "bad..example A\ngood.example A\n");
    defer file.deinit();

    var server: FakeTcpDns = .{ .expected_accepts = 2 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--short", "--file", file.path, "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "InvalidDnsName") != null);
    }
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        try std.testing.expectEqual(@as(u8, 1), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", file.path, "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stdout.written(), "Query failed: InvalidDnsName") != null);
        try std.testing.expect(std.mem.find(u8, stdout.written(), "good.example. A ->") != null);
    }
    try std.testing.expectEqual(@as(u32, 2), server.queries.load(.seq_cst));
}

test "plain query file applies -t/--type to untyped lines and rejects typed lines" {
    var untyped_file = try fake_dns.TempPath.init("untyped.txt", "# plain domains\none.example\ntwo.example\n");
    defer untyped_file.deinit();

    var server: FakeTcpDns = .{ .expected_accepts = 8 };
    try server.init();
    defer server.deinit();

    const server_arg = try std.testing.allocator.print("@127.0.0.1:{d}", .{server.port});
    defer std.testing.allocator.free(server_arg);

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", untyped_file.path, "-t", "A,AAAA", "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
        const text = stdout.written();
        try std.testing.expect(std.mem.find(u8, text, "one.example. A ->") != null);
        try std.testing.expect(std.mem.find(u8, text, "one.example. AAAA ->") != null);
        try std.testing.expect(std.mem.find(u8, text, "two.example. A ->") != null);
        try std.testing.expect(std.mem.find(u8, text, "two.example. AAAA ->") != null);
    }

    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        try std.testing.expectEqual(@as(u8, 0), try qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", untyped_file.path, "-t", "A", "-t", "AAAA", "--json", "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, stdout.written(), .{});
        defer parsed.deinit();
        const responses = parsed.value.object.get("responses").?.array.items;
        try std.testing.expectEqual(@as(usize, 4), responses.len);
        try std.testing.expectEqualStrings("one.example", responses[0].object.get("query").?.object.get("name").?.string);
        try std.testing.expectEqualStrings("A", responses[0].object.get("query").?.object.get("type").?.string);
        try std.testing.expectEqualStrings("one.example", responses[1].object.get("query").?.object.get("name").?.string);
        try std.testing.expectEqualStrings("AAAA", responses[1].object.get("query").?.object.get("type").?.string);
        try std.testing.expectEqualStrings("two.example", responses[2].object.get("query").?.object.get("name").?.string);
        try std.testing.expectEqualStrings("A", responses[2].object.get("query").?.object.get("type").?.string);
        try std.testing.expectEqualStrings("two.example", responses[3].object.get("query").?.object.get("name").?.string);
        try std.testing.expectEqualStrings("AAAA", responses[3].object.get("query").?.object.get("type").?.string);
    }

    try std.testing.expectEqual(@as(u32, 8), server.queries.load(.seq_cst));

    var typed_file = try fake_dns.TempPath.init("typed.txt", "one.example\ntwo.example A\n");
    defer typed_file.deinit();
    {
        var stdout: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, std.testing.allocator, &.{ server_arg, "--tcp", "--file", typed_file.path, "-t", "AAAA", "--timeout", "500ms" }, &stdout.writer, &stderr.writer));
        try std.testing.expectEqual(@as(usize, 0), stdout.written().len);
        try std.testing.expect(std.mem.find(u8, stderr.written(), "QueryFileTypeConflict") != null);
        try std.testing.expectEqual(@as(u32, 8), server.queries.load(.seq_cst));
    }
}

test "bench protects query input from JSONL truncation through an alias" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data = "example.test A\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "input", .data = data });
    try tmp.dir.hardLink("input", tmp.dir, "alias", io, .{});
    const path = try tmp.dir.realPathFileAlloc(io, "input", a);
    defer a.free(path);
    const alias = try tmp.dir.realPathFileAlloc(io, "alias", a);
    defer a.free(alias);
    for ([_][]const u8{ path, alias }) |out| {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(io, a, &.{ "bench", "@127.0.0.1", "-f", path, "--jsonl", out, "-c1" }, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "JsonlInputConflict") != null);
        const after = try tmp.dir.readFileAlloc(io, "input", a, .limited(128));
        defer a.free(after);
        try std.testing.expectEqualStrings(data, after);
    }
}

test "query and bench diagnostics identify the bad file line before issuing requests" {
    const a = std.testing.allocator;
    var input = try fake_dns.TempPath.init("bad.txt", "# comment\nok.test\nbad.test UNKNOWNNOTREAL\n");
    defer input.deinit();
    for ([_][]const []const u8{ &.{ "@127.0.0.1", "-f", input.path }, &.{ "bench", "@127.0.0.1", "-f", input.path } }) |args| {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(std.testing.io, a, args, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), "qiz: UnknownType: query file line 3") != null);
        try std.testing.expectEqual(@as(usize, 0), stdout.written().len);
    }
}

test "bench preserves prior JSONL through invalid packets and protects CA aliases" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var late = try fake_dns.TempPath.init("names", "valid.test\nbad..test\n");
    defer late.deinit();
    var file = try fake_dns.TempPath.init("out", "previous results");
    defer file.deinit();
    try file.tmp.dir.hardLink("out", file.tmp.dir, "ca", io, .{});
    const ca = try file.tmp.dir.realPathFileAlloc(io, "ca", a);
    defer a.free(ca);
    for ([_][]const []const u8{
        &.{ "bench", "@127.0.0.1", "x", "--jsonl", file.path, "--bufsize=40", "--padding=10", "-c1" },
        &.{ "bench", "@127.0.0.1", "-f", late.path, "--jsonl", file.path, "-c1" },
        &.{ "bench", "@tls://127.0.0.1", "x", "--jsonl", file.path, "--tls-ca-file", ca, "--insecure", "-v", "-c1" },
    }, [_][]const u8{ "PaddingTooLarge", "InvalidDnsName", "JsonlCaConflict" }) |args, expected| {
        var stdout: std.Io.Writer.Allocating = .init(a);
        defer stdout.deinit();
        var stderr: std.Io.Writer.Allocating = .init(a);
        defer stderr.deinit();
        try std.testing.expectError(error.InvalidArguments, qiz.app.run(io, a, args, &stdout.writer, &stderr.writer));
        try std.testing.expect(std.mem.find(u8, stderr.written(), expected) != null);
        if (std.mem.eql(u8, expected, "JsonlCaConflict")) try std.testing.expect(std.mem.find(u8, stderr.written(), "unused") != null);
        const after = try fake_dns.readTestFile(file.path);
        defer a.free(after);
        try std.testing.expectEqualStrings("previous results", after);
    }
}
