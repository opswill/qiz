// Repository architecture, layering, and source-boundary checks.
const std = @import("std");

test "repository build and test automation stays in Zig" {
    for ([_][]const u8{ "build_support", "tests", "scripts" }) |path| {
        var dir = std.Io.Dir.cwd().openDir(std.testing.io, path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => if (std.mem.eql(u8, path, "scripts")) continue else return err,
            else => return err,
        };
        defer dir.close(std.testing.io);
        var walker = try dir.walk(std.testing.allocator);
        defer walker.deinit();
        while (try walker.next(std.testing.io)) |entry| {
            if (entry.kind != .file) continue;
            if (std.mem.endsWith(u8, entry.path, ".sh") or std.mem.endsWith(u8, entry.path, ".py")) {
                std.debug.print("{s}/{s}: repository automation must use Zig\n", .{ path, entry.path });
                return error.NonZigAutomation;
            }
        }
    }
}

test "production Zig sources obey platform, layering, hygiene, and test-hook boundaries" {
    const cert_paths = [_][]const u8{
        "/etc/ssl",
        "/etc/pki",
        "/usr/local/share/certs",
        "/opt/homebrew/etc/openssl",
    };
    const old_compat = [_][]const u8{
        "platform/compat/doh.zig",
        "platform/compat/dot.zig",
        "platform/compat/tcp.zig",
        "platform/compat/udp.zig",
        "platform/compat/fs.zig",
    };
    // 32-bit release targets (arm/x86 Linux, x86 Windows) reject atomics wider
    // than 32 bits; native 64-bit CI cannot catch this, so enforce it lexically.
    const wide_atomics = [_][]const u8{
        "atomic.Value(u64)",
        "atomic.Value(i64)",
        "atomic.Value(u128)",
        "atomic.Value(i128)",
        "@atomicLoad(u64",
        "@atomicLoad(i64",
        "@atomicStore(u64",
        "@atomicStore(i64",
        "@atomicRmw(u64",
        "@atomicRmw(i64",
        "@cmpxchgWeak(u64",
        "@cmpxchgWeak(i64",
        "@cmpxchgStrong(u64",
        "@cmpxchgStrong(i64",
    };
    const wide_atomic_owner = "platform/compat/atomic.zig";
    // translate-c renders mingw `FARPROC` as a variadic stdcall fn pointer,
    // which does not compile for x86-windows-gnu.
    const forbidden_translated = [_][]const u8{
        "c.GetProcAddress",
        "c.FARPROC",
        "c.NEARPROC",
        "c.PROC",
    };
    const forbidden_hooks = [_][]const u8{
        "std.testing",
        "pub const testing",
        "ForTest",
        "forTest",
        "onlyForTest",
        "test_mode",
    };

    var dir = try std.Io.Dir.cwd().openDir(std.testing.io, "src", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var walker = try dir.walk(std.testing.allocator);
    defer walker.deinit();

    while (try walker.next(std.testing.io)) |entry| {
        if (entry.kind != .file) continue;
        if (std.mem.endsWith(u8, entry.path, ".c")) {
            std.debug.print("src/{s}: C implementation files are not allowed\n", .{entry.path});
            return error.CImplementationFile;
        }
        if (!isZig(entry.path)) continue;
        if (std.mem.eql(u8, std.Io.Dir.path.basename(entry.path), "testing.zig")) {
            std.debug.print("src/{s}: testing.zig is not allowed in production sources\n", .{entry.path});
            return error.ProductionTestHook;
        }

        const norm_rel = try normalizeSlashes(entry.path);
        defer std.testing.allocator.free(norm_rel);
        const path = try sourcePath(norm_rel);
        defer std.testing.allocator.free(path);
        const text = try readSourceZ(path);
        defer std.testing.allocator.free(text);

        if (!std.mem.startsWith(u8, text, "// ")) {
            std.debug.print("{s}: source file must start with a functional comment\n", .{path});
            return error.MissingSourceHeader;
        }
        if (std.mem.find(u8, text, "wizdns") != null) {
            std.debug.print("{s}: production source references wizdns\n", .{path});
            return error.WizdnsSourceDependency;
        }
        for (old_compat) |needle| {
            if (std.mem.find(u8, text, needle) != null) {
                std.debug.print("{s}: old compat import `{s}`\n", .{ path, needle });
                return error.OldCompatPath;
            }
        }
        for (forbidden_hooks) |needle| {
            if (std.mem.find(u8, text, needle) != null) {
                std.debug.print("{s}: production test hook `{s}`\n", .{ path, needle });
                return error.ProductionTestHook;
            }
        }
        if (!std.mem.eql(u8, norm_rel, wide_atomic_owner)) {
            for (wide_atomics) |needle| {
                if (std.mem.find(u8, text, needle) != null) {
                    std.debug.print("{s}: `{s}` does not compile on 32-bit targets; use src/{s}\n", .{ path, needle, wide_atomic_owner });
                    return error.WideAtomicOutsideCompat;
                }
            }
        }
        for (forbidden_translated) |needle| {
            if (findQualified(text, needle)) {
                std.debug.print("{s}: translated `{s}` breaks x86-windows-gnu; declare a typed extern instead\n", .{ path, needle });
                return error.TranslatedFarProc;
            }
        }

        const in_platform = std.mem.startsWith(u8, norm_rel, "platform/");
        if (!in_platform) {
            for (cert_paths) |needle| {
                if (std.mem.find(u8, text, needle) != null) {
                    std.debug.print("{s}: system certificate path belongs in platform compat `{s}`\n", .{ path, needle });
                    return error.SystemCertificatePathOutsidePlatform;
                }
            }
        }

        try checkTokens(path, norm_rel, in_platform, text);
    }
}

test "tests import production code through qiz module rather than relative src paths" {
    var dir = try std.Io.Dir.cwd().openDir(std.testing.io, "tests", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var walker = try dir.walk(std.testing.allocator);
    defer walker.deinit();
    while (try walker.next(std.testing.io)) |entry| {
        if (entry.kind != .file or !isZig(entry.path)) continue;
        const path = try std.testing.allocator.print("tests/{s}", .{entry.path});
        defer std.testing.allocator.free(path);
        const text = try readSourceZ(path);
        defer std.testing.allocator.free(text);

        var tokenizer = std.zig.Tokenizer.init(text);
        var prev_tag: std.zig.Token.Tag = .invalid;
        var prev_slice: []const u8 = "";
        var expect_import_str = false;
        while (true) {
            const tok = tokenizer.next();
            if (tok.tag == .eof) break;
            const slice = text[tok.loc.start..tok.loc.end];
            if (expect_import_str) {
                expect_import_str = false;
                if (tok.tag == .string_literal and std.mem.find(u8, slice, "/src/") != null) {
                    std.debug.print("{s}: test must import via @import(\"qiz\"), found {s}\n", .{ path, slice });
                    return error.RelativeSrcImportInTest;
                }
            } else if (tok.tag == .l_paren and prev_tag == .builtin and std.mem.eql(u8, prev_slice, "@import")) {
                expect_import_str = true;
            }
            prev_tag = tok.tag;
            prev_slice = slice;
        }
    }
}

test "build does not fall back to wizdns dependency install" {
    const root_text = try readSource("build.zig");
    defer std.testing.allocator.free(root_text);
    if (std.mem.find(u8, root_text, "wizdns") != null or
        std.mem.find(u8, root_text, "wizdns_path, triple") != null or
        std.mem.find(u8, root_text, "{s}/deps/install/{s}") != null)
    {
        return error.WizdnsDependencyFallback;
    }
    var dir = try std.Io.Dir.cwd().openDir(std.testing.io, "build_support", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var walker = try dir.walk(std.testing.allocator);
    defer walker.deinit();
    while (try walker.next(std.testing.io)) |entry| {
        if (entry.kind != .file) continue;
        const path = try std.testing.allocator.print("build_support/{s}", .{entry.path});
        defer std.testing.allocator.free(path);
        const text = try readSource(path);
        defer std.testing.allocator.free(text);
        if (std.mem.find(u8, text, "wizdns") != null) {
            std.debug.print("{s}: build support references wizdns\n", .{path});
            return error.WizdnsDependencyFallback;
        }
    }
}

test "built-in B root hints match the reviewed IANA snapshot" {
    const text = try readSource("src/query/iterative.zig");
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.find(u8, text, "2801:1b8:10::b") != null);
    try std.testing.expect(std.mem.find(u8, text, "170.247.170.2") != null);
    try std.testing.expect(std.mem.find(u8, text, "2001:500:200::b") == null);
    try std.testing.expect(std.mem.find(u8, text, "199.9.14.201") == null);
}

test "built-in IANA root trust anchors match the reviewed snapshot" {
    const text = try readSource("src/dnssec/anchors.zig");
    defer std.testing.allocator.free(text);
    // KSK-2024 (key tag 38696)
    try std.testing.expect(std.mem.find(u8, text, "38696") != null);
    try std.testing.expect(std.mem.find(u8, text, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16") != null);
    // KSK-2017 (key tag 20326)
    try std.testing.expect(std.mem.find(u8, text, "20326") != null);
    try std.testing.expect(std.mem.find(u8, text, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D") != null);
}

fn checkTokens(path: []const u8, norm_rel: []const u8, in_platform: bool, text: [:0]const u8) !void {
    var tokenizer = std.zig.Tokenizer.init(text);
    var tokens: std.ArrayList(std.zig.Token) = .empty;
    defer tokens.deinit(std.testing.allocator);
    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;
        if (tok.tag == .doc_comment or tok.tag == .container_doc_comment) continue;
        try tokens.append(std.testing.allocator, tok);
    }

    // Track whether we are still in the top-of-file import header.
    var in_import_header = true;
    var brace_depth: usize = 0;
    var i: usize = 0;
    while (i < tokens.items.len) : (i += 1) {
        const tok = tokens.items[i];
        const slice = text[tok.loc.start..tok.loc.end];

        if (tok.tag == .l_brace) brace_depth += 1;
        if (tok.tag == .r_brace and brace_depth > 0) brace_depth -= 1;

        if (tok.tag == .keyword_test and brace_depth == 0) {
            std.debug.print("{s}: test block is not allowed in production sources\n", .{path});
            return error.ProductionTestHook;
        }

        // Reject `extern fn` and `extern "c" fn` outside platform layer.
        if (!in_platform and tok.tag == .keyword_extern) {
            if (i + 1 < tokens.items.len and tokens.items[i + 1].tag == .keyword_fn) {
                std.debug.print("{s}: third party C binding belongs in platform (`extern fn`)\n", .{path});
                return error.ThirdPartyBindingOutsidePlatform;
            }
            if (i + 2 < tokens.items.len and tokens.items[i + 1].tag == .string_literal and tokens.items[i + 2].tag == .keyword_fn) {
                std.debug.print("{s}: third party C binding belongs in platform (`extern \"...\" fn`)\n", .{path});
                return error.ThirdPartyBindingOutsidePlatform;
            }
        }

        // Reject direct std.posix / std.os / std.c / posix.system usage outside platform layer.
        if (!in_platform and tok.tag == .identifier and i + 2 < tokens.items.len and tokens.items[i + 1].tag == .period and tokens.items[i + 2].tag == .identifier) {
            const member = text[tokens.items[i + 2].loc.start..tokens.items[i + 2].loc.end];
            if (std.mem.eql(u8, slice, "std") and (std.mem.eql(u8, member, "posix") or std.mem.eql(u8, member, "os") or std.mem.eql(u8, member, "c"))) {
                std.debug.print("{s}: forbidden platform API `std.{s}`\n", .{ path, member });
                return error.ForbiddenPlatformApi;
            }
            if (std.mem.eql(u8, slice, "posix") and std.mem.eql(u8, member, "system")) {
                std.debug.print("{s}: forbidden platform API `posix.system`\n", .{path});
                return error.ForbiddenPlatformApi;
            }
        }

        // Check `@import("...")` placement and architectural layer boundaries.
        if (tok.tag == .builtin and std.mem.eql(u8, slice, "@import")) {
            if (!in_import_header) {
                std.debug.print("{s}: imports must stay at file top\n", .{path});
                return error.ImportOutsideHeader;
            }
            if (i + 2 < tokens.items.len and tokens.items[i + 1].tag == .l_paren and tokens.items[i + 2].tag == .string_literal) {
                const raw_lit = text[tokens.items[i + 2].loc.start..tokens.items[i + 2].loc.end];
                const target = std.mem.trim(u8, raw_lit, "\"");
                if (!in_platform and (std.mem.eql(u8, target, "c_quic") or std.mem.eql(u8, target, "c_windows_events"))) {
                    std.debug.print("{s}: third party C binding belongs in platform (`@import(\"{s}\")`)\n", .{ path, target });
                    return error.ThirdPartyBindingOutsidePlatform;
                }
                try checkLayerImport(path, norm_rel, target);
            }
        }

        // Once we see a top-level declaration that is not an import line, the header has ended.
        if (in_import_header and brace_depth == 0) {
            if (tok.tag == .keyword_fn or tok.tag == .keyword_var or tok.tag == .keyword_comptime) {
                in_import_header = false;
            } else if (tok.tag == .keyword_const) {
                if (!statementHasImport(tokens.items, text, i)) {
                    in_import_header = false;
                }
            }
        }
    }
}

fn statementHasImport(tokens: []const std.zig.Token, text: [:0]const u8, start: usize) bool {
    var j = start;
    while (j < tokens.len) : (j += 1) {
        const tag = tokens[j].tag;
        if (tag == .semicolon) return false;
        if (tag == .builtin and std.mem.eql(u8, text[tokens[j].loc.start..tokens[j].loc.end], "@import")) return true;
    }
    return false;
}

fn checkLayerImport(path: []const u8, norm_rel: []const u8, import_target: []const u8) !void {
    const src_layer = topLayer(norm_rel) orelse return;
    if (!std.mem.endsWith(u8, import_target, ".zig")) return;

    const resolved = try resolveRelative(norm_rel, import_target);
    defer std.testing.allocator.free(resolved);
    const dst_layer = topLayer(resolved) orelse return;
    if (std.mem.eql(u8, src_layer, dst_layer)) return;

    const forbidden = if (std.mem.eql(u8, src_layer, "platform"))
        isOneOf(dst_layer, &.{ "cli", "query", "output", "bench", "protocol", "transport", "dnssec" })
    else if (std.mem.eql(u8, src_layer, "transport") or std.mem.eql(u8, src_layer, "protocol"))
        isOneOf(dst_layer, &.{ "query", "output", "bench", "dnssec" })
    else if (std.mem.eql(u8, src_layer, "output"))
        isOneOf(dst_layer, &.{ "query", "transport", "protocol", "platform", "bench", "dnssec" })
    else if (std.mem.eql(u8, src_layer, "cli"))
        isOneOf(dst_layer, &.{ "query", "transport", "protocol", "bench", "output", "dnssec" })
    else if (std.mem.eql(u8, src_layer, "query"))
        isOneOf(dst_layer, &.{ "cli", "bench" })
    else if (std.mem.eql(u8, src_layer, "dns"))
        isOneOf(dst_layer, &.{ "cli", "query", "output", "bench", "protocol", "transport", "platform", "dnssec" })
    else if (std.mem.eql(u8, src_layer, "dnssec"))
        isOneOf(dst_layer, &.{ "cli", "query", "output", "bench", "protocol", "transport" }) or
            (std.mem.eql(u8, dst_layer, "platform") and !std.mem.eql(u8, resolved, "platform/compat/dnssec_crypto.zig"))
    else
        false;

    if (forbidden) {
        std.debug.print("{s}: forbidden layer import `{s}` ({s} -> {s})\n", .{ path, import_target, src_layer, dst_layer });
        return error.LayerBoundaryViolation;
    }
}

fn topLayer(norm_rel: []const u8) ?[]const u8 {
    const slash = std.mem.findScalar(u8, norm_rel, '/') orelse return null;
    return norm_rel[0..slash];
}

fn isOneOf(value: []const u8, list: []const []const u8) bool {
    for (list) |item| if (std.mem.eql(u8, value, item)) return true;
    return false;
}

fn resolveRelative(from_file: []const u8, rel: []const u8) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(std.testing.allocator);

    if (std.mem.findScalarLast(u8, from_file, '/')) |slash| {
        var it = std.mem.tokenizeScalar(u8, from_file[0..slash], '/');
        while (it.next()) |seg| try parts.append(std.testing.allocator, seg);
    }
    var rel_it = std.mem.tokenizeScalar(u8, rel, '/');
    while (rel_it.next()) |seg| {
        if (std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            _ = parts.pop();
        } else {
            try parts.append(std.testing.allocator, seg);
        }
    }
    return std.mem.join(std.testing.allocator, "/", parts.items);
}

fn normalizeSlashes(path: []const u8) ![]u8 {
    const out = try std.testing.allocator.dupe(u8, path);
    std.mem.replaceScalar(u8, out, '\\', '/');
    return out;
}

/// Finds `needle` not followed by an identifier character, so `c.PROC` does
/// not match `c.PROCESS_...`.
fn findQualified(text: []const u8, needle: []const u8) bool {
    var start: usize = 0;
    while (std.mem.find(u8, text[start..], needle)) |rel| {
        const pos = start + rel;
        const end = pos + needle.len;
        const boundary_before = pos == 0 or !isIdentChar(text[pos - 1]);
        const boundary_after = end >= text.len or !isIdentChar(text[end]);
        if (boundary_before and boundary_after) return true;
        start = end;
    }
    return false;
}

fn isIdentChar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '_';
}

fn isZig(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".zig");
}

fn sourcePath(path: []const u8) ![]u8 {
    return std.testing.allocator.print("src/{s}", .{path});
}

fn readSource(path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, std.testing.allocator, .limited(2 * 1024 * 1024));
}

fn readSourceZ(path: []const u8) ![:0]u8 {
    const raw = try readSource(path);
    defer std.testing.allocator.free(raw);
    const out = try std.testing.allocator.allocSentinel(u8, raw.len, 0);
    @memcpy(out, raw);
    return out;
}
