//! The caller provides the workspace
const std = @import("std");

const builtin = @import("builtin");
const simd = builtin.cpu.arch == .wasm32 and std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128);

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
    };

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
            const hit = try tables.search(ctx, side);

            if (hit) |result| {
                return p.header(challenge) ++ std.mem.toBytes(std.mem.nativeToLittle(u32, trial)) ++
                    protocol.pack(result[0]) ++ protocol.pack(result[1]);
            }
        }
    }
    return error.TrialLimit;
}
