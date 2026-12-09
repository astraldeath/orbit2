//! The caller provides the workspace
const std = @import("std");

const builtin = @import("builtin");
const simd = builtin.cpu.arch == .wasm32 and std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128);
const parallel = false;

const protocol = @import("protocol.zig");
pub const Params = protocol.Params;
pub const Proof = protocol.Proof;
pub const Challenge = protocol.Challenge;
pub const Mode = protocol.Mode;
pub const verify = if (builtin.cpu.arch == .x86_64 and !builtin.cpu.hasAll(.x86, &.{.sha}) and builtin.zig_backend != .stage2_c) protocol.verifyFour else protocol.verify;
const Context = protocol.Context;
const Pair = protocol.Pair;
const Witness = protocol.Witness;

const indexProduct = protocol.indexProduct;

pub const Stats = struct {
    reuse_fallbacks: u32 = 0,
};

const Primary = struct { next: u32, data: u32 };
const Item = struct { next: u32, high: u32, indices: [15]u8 };

// Each row packs two 20-bit indices, a 21-bit link and three key bits
// A zero link marks the end of the chain
const Edges = struct {
    heads: []u32,
    rows: []u64,
    used: u32 = 0,
    tagged: bool = false,

    fn reset(t: *Edges) void {
        @memset(t.heads, 0);
        t.used = 0;
    }
    fn insert(t: *Edges, key: u32, pair: Pair) !void {
        if (t.used == t.rows.len) return error.EdgeCapacity;
        const head = &t.heads[if (t.tagged) key & 0x3ffff else key % t.heads.len];
        const tag: u64 = if (t.tagged) key >> 18 else key / t.heads.len;
        t.rows[t.used] = pair[0] | (@as(u64, pair[1]) << 20) | (@as(u64, head.* & 0x1fffff) << 40) | (tag << 61);
        t.used += 1;
        // Skip the chain if the tag bit is clear in the high byte
        head.* = if (t.tagged) (head.* & 0xff000000) | (@as(u32, 1 << 24) << @intCast(tag)) | t.used else t.used;
    }
    const Iterator = struct {
        rows: []const u64,
        link: u32,
        tag: u64,
        fn next(it: *Iterator) ?Pair {
            while (it.link != 0) {
                const v = it.rows[it.link - 1];
                it.link = @intCast((v >> 40) & 0x1fffff);
                if (v >> 61 == it.tag) return .{ @intCast(v & 0xfffff), @intCast((v >> 20) & 0xfffff) };
            }
            return null;
        }
    };
    fn matches(t: Edges, key: u32) Iterator {
        if (t.tagged) {
            const head = t.heads[key & 0x3ffff];
            const tag = key >> 18;
            const present = (head >> 24) & (@as(u32, 1) << @intCast(tag));

            return .{ .rows = t.rows, .link = if (present != 0) head & 0x1fffff else 0, .tag = tag };
        }
        return .{ .rows = t.rows, .link = t.heads[key % t.heads.len], .tag = key / t.heads.len };
    }
};

const split_waves = 8;

const Tables = struct {
    a: Edges,
    c: Edges,
    primary: []Primary,
    heads: []u32,
    labels: []u32,
    items: []Item,
    defer_links: bool = false,

    count: u32 = 0,
    c_runs: if (simd) Runs else void = if (simd) undefined else {},

    fn init(allocator: std.mem.Allocator, n: usize) !Tables {
        const a = try allocator.alloc(u64, n / 32 * 39);
        const c = try allocator.alloc(u64, n / 32 * 39);
        return .{
            .a = .{ .rows = a, .heads = try allocator.alloc(u32, n / 4) },
            .c = .{ .rows = c, .heads = try allocator.alloc(u32, n / 4) },
            .primary = try allocator.alloc(Primary, n / 4 * 3),
            .heads = try allocator.alloc(u32, n / 2),
            .labels = try allocator.alloc(u32, n / 8),
            .items = try allocator.alloc(Item, n / 16 * 7),
        };
    }

    fn matchRoot(t: *Tables, label: u64, side: u8, w: Witness) !?Witness {
        const head = &t.labels[@intCast(label % t.labels.len)];
        const high: u32 = @intCast(label / t.labels.len);
        if (side == 0) {
            if (t.count == t.items.len) return error.RootCapacity;
            if (t.defer_links) {
                // Store the bucket in the link field until all workers finish
                t.items[t.count] = .{ .next = @intCast(label % t.labels.len), .high = high, .indices = Join.payload(w) };
                t.count += 1;
                return null;
            }
            t.items[t.count] = .{ .next = head.*, .high = high, .indices = protocol.pack(w) };
            t.count += 1;
            head.* = t.count;
        } else {
            var link = head.*;
            while (link != 0) {
                const item = t.items[link - 1];
                if (item.high == high) return protocol.unpack(&item.indices);
                link = item.next;
            }
        }
        return null;
    }

    // Keep both queues in order so all solvers find the same first proof
    const Join = struct {
        start: if (simd) *const @import("sha4.zig").State else void = if (simd) undefined else {},
        ab: [4][4]u32 = undefined,
        keys: [4]u32 = undefined,
        pending: usize = 0,
        roots: [4]Witness = undefined,
        count: usize = 0,

        fn payload(indices: Witness) [15]u8 {
            var result: [15]u8 = undefined;
            inline for (0..3) |i| {
                const pair = @as(u40, indices[2 * i]) | (@as(u40, indices[2 * i + 1]) << 20);
                std.mem.writeInt(u40, result[5 * i ..][0..5], pair, .little);
            }
            return result;
        }

        fn probe(q: *Join, t: *Tables, ctx: Context, side: u8, key: u32, pair: Pair, batched: bool) !?[2]Witness {
            var a = Edges.matches(t.a, key);
            while (Edges.Iterator.next(&a)) |first| {
                const ab = first ++ pair;
                if (batched) {
                    q.ab[q.pending] = ab;
                    q.keys[q.pending] = key;
                    q.pending += 1;
                    if (q.pending == 4) {
                        if (try q.drainPairs(t, ctx, side)) |proof| return proof;
                    }
                    continue;
                }
                var c = t.c.matches(ctx.target(ab, key));
                while (c.next()) |last| {
                    const w = ab ++ last;

                    if (try t.matchRoot(ctx.root(w), side, w)) |left| return .{ left, w };
                }
            }
            return null;
        }

        fn drainRoots(q: *Join, t: *Tables, ctx: Context, side: u8) !?[2]Witness {
            const mask = (@as(u64, 1) << @intCast(2 * ctx.p.width + ctx.p.extra - 5)) - 1;
            var labels: [4]u64 = undefined;
            if (simd and q.count == 4) {
                labels = @import("sha4.zig").queued(ctx.prefix, 2, &q.roots, {}, q.start, simd);
            }
            for (q.roots[0..q.count], 0..) |root, i| {
                const label = if (q.count == 4) labels[i] & mask else ctx.root(root);
                if (try t.matchRoot(label, side, root)) |left| return .{ left, root };
            }
            q.count = 0;
            return null;
        }

        fn drainPairs(q: *Join, t: *Tables, ctx: Context, side: u8) !?[2]Witness {
            var labels: [4]u64 = undefined;
            if (simd and q.pending == 4) {
                labels = @import("sha4.zig").queued(ctx.prefix, 4, &q.ab, &q.keys, q.start, simd);
            }
            if (q.pending == 4) {
                inline for (0..4) |i| labels[i] = protocol.project(labels[i], q.keys[i]);
            }
            // A retry may use linked lists instead of the flat C table
            if (simd and t.c.tagged) {
                if (try q.probeRuns(t, ctx, side, &labels)) |proof| return proof;
                q.pending = 0;
                return null;
            }

            for (q.ab[0..q.pending], 0..) |ab, i| {
                var c = blk: {
                    const key = if (q.pending == 4) @as(u32, @truncate(labels[i])) & (protocol.bit(ctx.p.width + 1) - 1) else ctx.target(ab, q.keys[i]);
                    break :blk Edges.matches(t.c, key);
                };
                while (Edges.Iterator.next(&c)) |last| {
                    q.roots[q.count] = ab ++ last;
                    q.count += 1;

                    if (q.count == 4) {
                        if (try q.drainRoots(t, ctx, side)) |proof| return proof;
                    }
                }
            }
            q.pending = 0;
            return null;
        }

        fn probeRuns(q: *Join, t: *Tables, ctx: Context, side: u8, labels: *const [4]u64) !?[2]Witness {
            const r = t.c_runs;
            var entries: [4]u32 = undefined;
            if (parallel and q.pending == 4) {
                inline for (0..4) |i| entries[i] = r.range(@intCast(labels[i] & 0x1fffff));
            }
            for (q.ab[0..q.pending], 0..) |ab, i| {
                const entry = if (parallel and q.pending == 4) entries[i] else r.range(
                    if (q.pending == 4) @intCast(labels[i] & 0x1fffff) else ctx.target(ab, q.keys[i]),
                );

                for (r.pairs[entry & 0xffffff ..][0 .. entry >> 24]) |*packed_pair| {
                    const v = std.mem.readInt(u40, packed_pair, .little);

                    q.roots[q.count] = ab ++ Pair{ @intCast(v & 0xfffff), @intCast(v >> 20) };
                    q.count += 1;

                    if (q.count == 4) {
                        if (try q.drainRoots(t, ctx, side)) |proof| return proof;
                    }
                }
            }
            return null;
        }
    };

    // Count pairs by A key before reusing the primary table
    const Runs = struct {
        offsets: []u8,
        bases: []u32,
        pairs: [][5]u8,

        // Only the last 128 KiB still hold A data
        // Keep the 2 MiB just before it for B bucket heads
        fn buildC(scratch: []align(8) u8, input: []const u64) ?Runs {
            const n = 1 << 20;
            if (input.len > 39 * n / 64) return null;
            const r = Runs{
                .offsets = scratch[0 .. 2 * n],
                .bases = std.mem.bytesAsSlice(u32, scratch[2 * n .. 2 * n + n / 4]),
                .pairs = std.mem.bytesAsSlice([5]u8, scratch[2 * n + n / 4 .. 2 * n + n / 4 + 5 * (39 * n / 64)]),
            };
            @memset(r.offsets, 0);

            for (input) |row| {
                const key: u32 = @intCast(row >> 40);
                const count = &r.offsets[key];
                if (count.* == 255) return null;
                count.* += 1;
            }
            return if (r.build(input)) r else null;
        }

        fn build(r: Runs, input: []const u64) bool {
            if (input.len > r.pairs.len) return false;
            var base: u32 = 0;
            for (r.bases, 0..) |*block, group| {
                var total: u32 = 0;
                for (r.offsets[group * 32 ..][0..32]) |*cursor| {
                    total += cursor.*;
                    if (total > 255) return false;
                    cursor.* = @intCast(total);
                }
                block.* = base | (total << 24);
                base += total;
            }
            // Fill backwards to match insertion at the head of a list
            // Each cursor ends at the start of its range
            for (input) |row| {
                const key: u32 = @intCast(row >> 40);
                const cursor = &r.offsets[key];
                cursor.* -= 1;
                const dst = (r.bases[key >> 5] & 0xffffff) + cursor.*;
                std.mem.writeInt(u40, &r.pairs[dst], @truncate(row), .little);
            }
            return true;
        }

        fn range(r: Runs, key: u32) u32 {
            const block = r.bases[key >> 5];
            const start: u32 = r.offsets[key];
            const end: u32 = if (key & 31 == 31) block >> 24 else r.offsets[key + 1];
            return ((block & 0xffffff) + start) | ((end - start) << 24);
        }

        fn probe(r: Runs, q: *Join, t: *Tables, ctx: Context, side: u8, key: u32, pair: Pair) !?[2]Witness {
            const entry = r.range(key);

            const start = entry & 0xffffff;
            for (r.pairs[start..][0 .. entry >> 24]) |*packed_pair| {
                const v = std.mem.readInt(u40, packed_pair, .little);

                q.ab[q.pending] = .{ @intCast(v & 0xfffff), @intCast(v >> 20), pair[0], pair[1] };
                q.keys[q.pending] = key;
                q.pending += 1;
                if (q.pending == 4) {
                    if (try q.drainPairs(t, ctx, side)) |proof| return proof;
                }
            }
            return null;
        }
    };

    // Keep the last 11 MiB for left witnesses and reuse the rest on both sides
    fn reuse(t: *Tables, workspace: []align(8) u8, ctx: Context, side: u8, stats: *Stats) !?[2]Witness {
        const n = 1 << 20;
        const m = 3 * n / 4;
        var fixed = std.heap.FixedBufferAllocator.init(workspace[0 .. 29 * n + n / 2]);
        const alloc = fixed.allocator();
        var tmp = t.*;
        tmp.a.tagged = true;
        tmp.c.tagged = true;

        if (!simd) tmp.heads = try alloc.alloc(u32, n / 2);
        if (simd) tmp.c.rows = try alloc.alloc(u64, 39 * n / 64);
        const wide_start = fixed.end_index;
        tmp.a.heads = try alloc.alloc(u32, n / 4);
        tmp.c.heads = try alloc.alloc(u32, n / 4);
        if (!simd) tmp.c.rows = try alloc.alloc(u64, 39 * n / 64);
        const arena_start = fixed.end_index;
        if (simd) tmp.heads = try alloc.alloc(u32, n / 2);
        // C can use the empty space at the front of A without touching its lanes
        const region = try alloc.alloc(u64, 105 * n / 64);
        const bytes = std.mem.sliceAsBytes(region);
        const c_primary = std.mem.bytesAsSlice([6]u8, bytes[0 .. 6 * m]);
        const a_primary = std.mem.bytesAsSlice([5]u8, bytes[0 .. 5 * m]);
        tmp.a.rows = region[5 * m / 8 ..];
        var runs: Runs = undefined;
        if (simd) {
            const arena = workspace[arena_start..][0 .. 2 * n + 5 * m];
            const scratch = std.mem.bytesAsSlice(u32, std.mem.sliceAsBytes(tmp.a.rows));
            runs = .{
                .offsets = std.mem.sliceAsBytes(tmp.a.heads),
                .bases = scratch[scratch.len - n / 32 ..],
                .pairs = std.mem.bytesAsSlice([5]u8, arena[0 .. arena.len / 5 * 5]),
            };
        }
        const a_raw = std.mem.bytesAsSlice([5]u8, bytes[bytes.len - 10 * m ..]);
        const b_raw = try alloc.alloc([5]u8, 2 * m);
        const c_bytes = std.mem.sliceAsBytes(tmp.c.rows);
        const c_odd = std.mem.bytesAsSlice([6]u8, c_bytes[c_bytes.len - 6 * m ..]);
        tmp.a.reset();
        tmp.c.reset();
        @memset(tmp.heads, 0);
        // Before building A, use all three head arrays for C so each x has its own chain
        const c_heads: []u32 = if (simd)
            std.mem.bytesAsSlice(u32, workspace)[wide_start / 4 ..][0..n]
        else
            tmp.heads;
        const state = if (simd) @import("sha4.zig").prepare(ctx.prefix) else {};
        const start_state = if (simd) &state else {};
        var batch: [4][32]u8 = undefined;
        for (0..m) |i| {
            if (simd and i % 4 == 0) batch = @import("sha4.zig").leavesFrom(ctx.prefix, @intCast(i), start_state, simd);

            const d = if (simd) batch[i % 4] else ctx.leafDigest(@intCast(i));
            a_raw[i] = d[0..5].*;
            a_raw[m + i] = d[5..10].*;
            b_raw[i] = d[10..15].*;
            b_raw[m + i] = d[15..20].*;
            const even = ctx.decode(d, 4);
            const odd = ctx.decode(d, 5);
            const head = &c_heads[even.x & (if (simd) n - 1 else n / 2 - 1)];
            // The smaller index needs one more tag bit
            std.mem.writeInt(u48, &c_primary[i], head.* | (@as(u48, even.y) << 20) | (@as(u48, even.x >> 19) << 41), .little);
            head.* = @intCast(i + 1);
            std.mem.writeInt(u48, &c_odd[i], odd.x | (@as(u48, odd.y) << 20), .little);
        }

        var join = Join{ .start = start_state };

        inline for (.{ 2, 0, 1 }) |color| {
            const is_c = color == 2;
            if (simd and color == 0) tmp.a.reset();

            if (simd and color == 1) {
                // Keep the last 128 KiB free for the prefix array
                if (tmp.a.used > tmp.a.rows.len - n / 64 or !Runs.build(runs, tmp.a.rows[0..tmp.a.used])) {
                    stats.reuse_fallbacks += 1;
                    return t.search(ctx, side);
                }
                const raw_edges = std.mem.sliceAsBytes(tmp.a.rows);
                if (simd) {
                    const cut = raw_edges.len - n / 8 - 2 * n;

                    tmp.c_runs = Runs.buildC(raw_edges[0..cut], tmp.c.rows[0..tmp.c.used]) orelse {
                        stats.reuse_fallbacks += 1;
                        return t.search(ctx, side);
                    };
                    tmp.heads = std.mem.bytesAsSlice(u32, raw_edges)[cut / 4 ..][0 .. n / 2];
                } else tmp.heads = std.mem.bytesAsSlice(u32, raw_edges)[n .. n + n / 2];
            }
            const buckets = if (simd and is_c) c_heads else tmp.heads;
            const bucket_mask = if (simd and is_c) n - 1 else n / 2 - 1;
            const raw = if (color == 0) a_raw else b_raw;
            const primary = if (color == 0) a_primary else b_raw[0..m];
            if (!is_c) {
                @memset(tmp.heads, 0);
                // Replace each left B entry with a 20-bit link and a 20-bit value in place
                for (0..m) |i| {
                    const x = std.mem.readInt(u40, &raw[i], .little);
                    const h = &tmp.heads[@intCast(x & (n / 2 - 1))];
                    std.mem.writeInt(u40, &primary[i], h.* | ((x >> 19) << 20), .little);
                    h.* = @intCast(i + 1);
                }
            }
            const Row = if (is_c) u48 else u40;
            const source = if (is_c) c_odd else raw[m..];
            const rows = if (is_c) c_primary else primary;
            var odds: [8]Row = undefined;
            var links: [8]u32 = undefined;
            var first: [8]Row = undefined;
            for (0..m) |j| {

                // Read the next eight lanes before new edges overwrite them
                if (simd and j % 8 == 0) {
                    inline for (0..8) |k| {
                        odds[k] = std.mem.readInt(Row, &source[j + k], .little);
                        const bucket = &buckets[@intCast(odds[k] & bucket_mask)];
                        links[k] = bucket.*;
                    }
                    inline for (0..8) |k| first[k] =
                        std.mem.readInt(Row, &rows[links[k] -| 1], .little);
                }
                const odd = if (simd) odds[j % 8] else std.mem.readInt(Row, &source[j], .little);
                const y: u32 = @intCast((odd >> (if (is_c) 20 else 19)) & (if (is_c) 2 * n - 1 else n - 1));
                const head = &buckets[@intCast(odd & bucket_mask)];
                var link = if (simd) links[j % 8] else head.*;

                var initial = true;
                while (link != 0) {
                    const i = link - 1;
                    const row = if (simd and initial) first[j % 8] else std.mem.readInt(Row, &rows[i], .little);
                    initial = false;
                    link = @intCast(row & (n - 1));
                    if (is_c and !simd and row >> 41 != (odd >> 19) & 1) continue;
                    const pair = Pair{ i, @intCast(j) };
                    const z: u32 = @intCast((row >> 20) & (if (is_c) 2 * n - 1 else n - 1));
                    const degree = if (is_c) 21 else 20;
                    const product = indexProduct(pair[0], pair[1], degree);

                    const key = y ^ z ^ product;

                    if (color == 1) {
                        if (simd) {
                            if (try Runs.probe(runs, &join, &tmp, ctx, side, key, pair)) |result| return result;
                        } else if (try join.probe(&tmp, ctx, side, key, pair, simd)) |result| return result;
                    } else {
                        const table = if (is_c) &tmp.c else &tmp.a;
                        // Restart before writing any left witnesses if the edges
                        // would overwrite unread lanes
                        const unread = (m - 1 - j) * (if (is_c) 6 else 5);
                        if ((table.used + 1) * 8 + unread > table.rows.len * 8) {
                            stats.reuse_fallbacks += 1;
                            return t.search(ctx, side);
                        }
                        if (simd and is_c) {
                            table.rows[table.used] = (@as(u64, key) << 40) | (@as(u64, pair[1]) << 20) | pair[0];
                            table.used += 1;
                        } else if (simd and color == 0) {
                            const count = &runs.offsets[key];
                            if (count.* == 255) {
                                stats.reuse_fallbacks += 1;
                                return t.search(ctx, side);
                            }
                            count.* += 1;
                            table.rows[table.used] = (@as(u64, key) << 40) | (@as(u64, pair[1]) << 20) | pair[0];
                            table.used += 1;
                        } else try Edges.insert(table, key, pair);
                    }
                }
            }
        }
        if (simd) {
            if (try join.drainPairs(&tmp, ctx, side)) |result| return result;
            if (try join.drainRoots(&tmp, ctx, side)) |result| return result;
        }
        t.count = tmp.count;
        return null;
    }

    // Cache odd lanes at the end of each edge table
    // Recompute any entries overwritten by new edges
    fn search(t: *Tables, ctx: Context, side: u8) !?[2]Witness {
        t.a.reset();
        t.c.reset();
        const state = if (simd) @import("sha4.zig").prepare(ctx.prefix) else {};
        var join = Join{ .start = if (simd) &state else {} };
        const batched = simd;
        for ([_]usize{ 0, 2, 1 }) |color| {
            @memset(t.heads, 0);
            const mask: u32 = @intCast(t.heads.len - 1);
            // B runs last and can use the free space in C
            // Cache early entries first since a match can end the search
            const staging = if (color == 0) &t.a else &t.c;
            const start = @max(staging.used, staging.rows.len - t.primary.len);
            const cached = staging.rows[start..];
            var batch: [4][32]u8 = undefined;
            for (t.primary, 0..) |*row, i| {
                if (simd and i % 4 == 0) batch = @import("sha4.zig").leaves(ctx.prefix, @intCast(i));
                const digest = if (simd) batch[i % 4] else ctx.leafDigest(@intCast(i));
                const x = ctx.decode(digest, 2 * color);
                if (i < cached.len) {
                    const odd = ctx.decode(digest, 2 * color + 1);
                    cached[i] = (@as(u64, odd.y) << 32) | odd.x;
                }
                const h = &t.heads[x.x & mask];
                // C may need one more bit than the bucket index
                row.* = .{ .next = h.*, .data = x.y | ((x.x & ~mask) << 8) };
                h.* = @intCast(i + 1);
            }

            for (0..t.primary.len) |j| {
                const y: protocol.Lane = if (j < cached.len and staging.used <= start + j) blk: {
                    const saved = cached[j];
                    break :blk .{ .x = @truncate(saved), .y = @truncate(saved >> 32) };
                } else blk: {
                    break :blk ctx.leaf(@intCast(j), 2 * color + 1);
                };
                var link = t.heads[y.x & mask];
                while (link != 0) {
                    const pair = Pair{ link - 1, @intCast(j) };
                    const row = t.primary[link - 1];
                    link = row.next;
                    if (row.data >> 22 != ((y.x & ~mask) << 8) >> 22) continue;
                    const key = ctx.key(color, pair, row.data & 0x3fffff, y.y);

                    if (color == 0) {
                        try t.a.insert(key, pair);
                    } else if (color == 2) {
                        try t.c.insert(key, pair);
                    } else {
                        if (try join.probe(t, ctx, side, key, pair, batched)) |proof| return proof;
                    }
                }
            }
        }
        if (batched) {
            if (try join.drainPairs(t, ctx, side)) |proof| return proof;
            return join.drainRoots(t, ctx, side);
        }
        return null;
    }
};

pub fn requiredMemory(p: Params) !usize {
    if (!p.valid()) return error.InvalidParameters;
    const n: usize = p.n();

    return (n / 32 * 39 * 2) * @sizeOf(u64) + (n + n / 8) * @sizeOf(u32) +
        n / 4 * 3 * @sizeOf(Primary) + n / 16 * 7 * @sizeOf(Item);
}

pub fn solve(p: Params, challenge: Challenge, workspace: []align(8) u8, max_trials: u32, stats: *Stats) !Proof {
    stats.* = .{};
    if (workspace.len < try requiredMemory(p)) return error.InsufficientMemory;
    var fixed = std.heap.FixedBufferAllocator.init(workspace);
    var tables = try Tables.init(fixed.allocator(), p.n());

    for (0..max_trials) |i| {
        const trial: u32 = @intCast(i);

        @memset(tables.labels, 0);
        tables.count = 0;
        for (0..2) |s| {
            const side: u8 = @intCast(s);
            const ctx = Context.init(p, challenge, trial, side);
            const hit = try tables.reuse(workspace, ctx, side, stats);

            if (hit) |result| {
                return p.header(challenge) ++ std.mem.toBytes(std.mem.nativeToLittle(u32, trial)) ++
                    protocol.pack(result[0]) ++ protocol.pack(result[1]);
            }
        }
    }
    return error.TrialLimit;
}
