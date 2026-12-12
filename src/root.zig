//! The caller provides the workspace
const std = @import("std");

const builtin = @import("builtin");
const simd = builtin.cpu.arch == .wasm32 and std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128);
const parallel = builtin.cpu.arch == .wasm32 and std.mem.eql(u8, @import("wasm_options").layout, "parallel");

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
    saved: ?*Arm = null,

    a: Edges,
    c: Edges,
    primary: []Primary,
    heads: []u32,
    labels: []u32,
    items: []Item,
    defer_links: bool = false,

    count: u32 = 0,
    c_runs: if (simd) Runs else void = if (simd) undefined else {},

    const Arm = struct {
        tables: Tables,
        runs: Runs,
        b: [][5]u8,
        ctx: Context,

        fn build(arm: *Arm, t: *Tables, space: []align(8) u8, ctx: Context, side: u8, stats: *Stats) !void {
            t.saved = arm;
            defer t.saved = null;
            _ = try t.reuse(space, ctx, side, stats);
        }

        // Side zero selects separate output buffers for each worker
        // The saved context still determines which side to hash
        fn emit(arm: *Arm, base: usize, span: usize, buffer: []Item) ![]Item {
            var local = arm.tables;
            local.items = buffer;
            var task = Task{ .ctx = arm.ctx, .b = arm.b, .phase = .{ .probe = .{
                .tables = &local,
                .runs = arm.runs,
                .side = 0,
                .base = base,
                .span = span,
            } } };

            if (parallel) {
                task.chunks = if (span == wave) (if (buffer.len < 36000) 8 else 16) else 64;
                std.debug.assert(span % (8 * task.chunks) == 0);
            }
            const workers = if (parallel) Task.dispatch(&task) else blk: {
                task.execute(0, 1);
                break :blk @as(usize, 1);
            };
            var used: usize = 0;
            for (task.results[0..workers], 0..) |res, id| {
                if (res.overflow) return error.BalanceRetry;

                if (parallel) continue;
                const start = id * buffer.len / workers;
                if (start != used) std.mem.copyForwards(Item, buffer[used..][0..res.count], buffer[start..][0..res.count]);
                used += res.count;
            }

            // Merge in input order so worker timing cannot change the proof
            // Writes stay behind the next unread slice
            for (task.counts[0..task.chunks], 0..) |count, k| {
                const start = k * buffer.len / task.chunks;
                if (start != used) std.mem.copyForwards(Item, buffer[used..][0..count], buffer[start..][0..count]);
                used += count;
            }
            return buffer[0..used];
        }
    };

    const wave = 3 << 14;
    const scratch_size = 29 * 1048576 + 524288;
    const right_half = 39 * 1048576 / 64 * 8 / @sizeOf(Item);

    fn publish(t: *Tables, rows: []Item) void {
        for (rows) |*row| {
            const head = &t.labels[row.next];
            row.next = head.*;
            t.count += 1;
            head.* = t.count;
        }
    }

    fn probeWave(other: *const Tables, rows: []const Item, side: usize) ?[2]Witness {
        for (rows) |row| {
            var link = other.labels[row.next];
            while (link != 0) {
                const prev = &other.items[link - 1];
                if (prev.high == row.high) {
                    var pair: [2]Witness = undefined;
                    pair[side] = protocol.unpack(&row.indices);
                    pair[1 - side] = protocol.unpack(&prev.indices);
                    return pair;
                }
                link = prev.next;
            }
        }
        return null;
    }

    fn balanced(t: *Tables, space: []align(8) u8, p: Params, challenge: Challenge, trial: u32, stats: *Stats) !?[2]Witness {
        const left = Context.init(p, challenge, trial, 0);
        const right = Context.init(p, challenge, trial, 1);
        var a: Arm = undefined;
        try a.build(t, space, left, 0, stats);

        // Leave the last 212,992 slots for the right side
        const tail = t.items.len - right_half;
        const lhs = try a.emit(0, split_waves * wave, t.items[0..tail]);
        t.publish(lhs);
        try a.build(t, space, right, 1, stats);
        // Reuse the edge buffer after buildC copies the edges
        const scratch = std.mem.bytesAsSlice(Item, space[0 .. right_half * @sizeOf(Item)]);
        var counts: [2]usize = .{ 0, 0 };
        for (0..16) |i| {
            const half = i / 8;
            const dest = if (half == 0) t.items[tail..] else scratch;
            const rows = try a.emit(i * wave, wave, dest[counts[half]..]);
            if (probeWave(t, rows, 1)) |hit| return hit;
            counts[half] += rows.len;
        }
        // Index the right side and check the rest of the left side against it
        @memset(t.labels, 0);
        t.count = 0;
        @memcpy(t.items[0..counts[0]], t.items[tail..][0..counts[0]]);
        @memcpy(t.items[counts[0]..][0..counts[1]], scratch[0..counts[1]]);
        t.publish(t.items[0 .. counts[0] + counts[1]]);
        try a.build(t, space, left, 0, stats);
        for (split_waves..16) |i| {
            const rows = try a.emit(i * wave, wave, scratch);
            if (probeWave(t, rows, 0)) |hit| return hit;
        }
        return null;
    }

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

    const Task = struct {
        const m = 3 << 18;
        // Store input at the back so the edge list can grow from the front
        const parts = 12;
        const Section = struct {
            dest: []u64,
            heads: []const u32,
            primary: []const u8,
            is_c: bool,
        };

        fn generate(job: *Task, section: Section, comptime is_c: bool) !void {
            const Row = if (is_c) u48 else u40;
            const bytes = @sizeOf([@bitSizeOf(Row) / 8]u8);
            const rows = std.mem.bytesAsSlice([bytes]u8, section.primary);
            const length = m / parts;
            const capacity = section.dest.len / parts;
            const mask = if (is_c) 0xfffff else 0x7ffff;
            const shift = if (is_c) 20 else 19;
            const secondary = if (is_c) 0x1fffff else 0xfffff;
            while (true) {
                const part = job.claim();
                if (part >= parts) break;
                const out = section.dest[part * capacity ..][0..capacity];
                const raw = std.mem.sliceAsBytes(out);
                const source = std.mem.bytesAsSlice([bytes]u8, raw[raw.len - length * bytes ..]);
                var used: usize = 0;
                var j: usize = 0;
                while (j < length) : (j += 8) {
                    var odds: [8]Row = undefined;
                    var links: [8]u32 = undefined;
                    var first: [8]Row = undefined;
                    inline for (0..8) |k| {
                        odds[k] = std.mem.readInt(Row, &source[j + k], .little);
                        links[k] = section.heads[@intCast(odds[k] & mask)];
                    }
                    inline for (0..8) |k| first[k] = std.mem.readInt(Row, &rows[links[k] -| 1], .little);
                    for (0..8) |k| {
                        var link = links[k];
                        var row = first[k];
                        const y: u32 = @intCast((odds[k] >> shift) & secondary);
                        const index: u32 = @intCast(part * length + j + k);
                        while (link != 0) {
                            if ((used + 1) * 8 + (length - j - 8) * bytes > raw.len) return error.BalanceRetry;
                            const i = link - 1;
                            const z: u32 = @intCast((row >> 20) & secondary);
                            const key = y ^ z ^ indexProduct(i, index, if (is_c) 21 else 20);
                            out[used] = (@as(u64, key) << 40) | (@as(u64, index) << 20) | i;
                            used += 1;
                            link = @intCast(row & 0xfffff);
                            if (link != 0) row = std.mem.readInt(Row, &rows[link - 1], .little);
                        }
                    }
                }
                job.counts[part] = used;
            }
        }

        fn sections(ctx: Context, b: [][5]u8, table: *Edges, heads: []const u32, primary: []const u8, comptime is_c: bool, offsets: []u8) !void {
            const bytes = if (is_c) 6 else 5;
            const raw = std.mem.sliceAsBytes(table.rows);
            const size = raw.len / parts;
            const stride = m / parts * bytes;
            // Move odd lanes in order before helpers read them
            for (0..parts - 1) |i| {
                const src = raw.len - (parts - i) * stride;
                std.mem.copyForwards(u8, raw[(i + 1) * size - stride ..][0..stride], raw[src..][0..stride]);
            }
            var task = Task{ .ctx = ctx, .b = b, .phase = .{ .section = .{ .dest = table.rows, .heads = heads, .primary = primary, .is_c = is_c } } };
            const workers = Task.dispatch(&task);
            for (task.results[0..workers]) |res| if (res.overflow) return error.BalanceRetry;
            var total: usize = 0;
            for (task.counts[0..parts], 0..) |count, i| {
                const start = i * (table.rows.len / parts);
                const source = table.rows[start..][0..count];
                if (!is_c) {
                    for (source, 0..) |row, j| {
                        const slot = &offsets[@intCast(row >> 40)];
                        if (slot.* == 255) return error.BalanceRetry;
                        slot.* += 1;
                        table.rows[total + j] = row;
                    }
                } else if (start != total) std.mem.copyForwards(u64, table.rows[total..][0..count], source);
                total += count;
            }
            table.used = total;
        }

        const Result = struct {
            hit: ?[2]Witness = null,
            overflow: bool = false,
            count: usize = 0,
        };
        ctx: Context,
        b: [][5]u8,

        phase: union(enum) {
            section: Section,
            finalize: struct { scratch: []align(8) u8, input: []const u64, heads: []u32, output: *?Runs },
            leaves: struct { a: [][5]u8, even: [][6]u8, odd: [][6]u8 },
            probe: struct { tables: *const Tables, runs: Runs, side: u8, base: usize, span: usize },
        },

        results: [4]Result = undefined,
        next: usize = 0,
        chunks: usize = 0,
        counts: [64]usize = undefined,

        fn claim(job: *Task) usize {
            return @atomicRmw(usize, &job.next, .Add, 1, .monotonic);
        }

        // Each helper has its own stack and result slot
        // Wait for all helpers before reading their results
        extern "env" fn dispatch(task: *Task) usize;

        fn execute(job: *Task, id: usize, workers: usize) void {
            const result = &job.results[id];
            result.* = .{};
            const state = @import("sha4.zig").prepare(job.ctx.prefix);
            switch (job.phase) {
                .section => |section| {
                    if (section.is_c) {
                        job.generate(section, true) catch {
                            result.overflow = true;
                        };
                    } else {
                        job.generate(section, false) catch {
                            result.overflow = true;
                        };
                    }
                },
                .finalize => |f| {
                    if (id == 0) {
                        f.output.* = Runs.buildC(f.scratch, f.input);
                    } else if (id == 1) {
                        @memset(f.heads, 0);
                        for (job.b[0..m], 0..) |*row, i| {
                            const x = std.mem.readInt(u40, row, .little);
                            const h = &f.heads[@intCast(x & 0x7ffff)];
                            std.mem.writeInt(u40, row, h.* | ((x >> 19) << 20), .little);
                            h.* = @intCast(i + 1);
                        }
                    }
                },
                .leaves => |out| {
                    while (true) {
                        const block = job.claim();
                        const size = 4096;
                        if (block >= m / size) break;
                        var index = size * block;
                        while (index < (block + 1) * size) : (index += 4) {
                            const batch = @import("sha4.zig").leavesFrom(job.ctx.prefix, @intCast(index), &state, true);
                            for (batch, 0..) |d, k| {
                                const i = index + k;
                                out.a[i] = d[0..5].*;
                                out.a[m + i] = d[5..10].*;
                                job.b[i] = d[10..15].*;
                                job.b[m + i] = d[15..20].*;
                                const even = job.ctx.decode(d, 4);
                                const odd = job.ctx.decode(d, 5);
                                std.mem.writeInt(u48, &out.even[i], even.x | (@as(u48, even.y) << 20), .little);
                                std.mem.writeInt(u48, &out.odd[i], odd.x | (@as(u48, odd.y) << 20), .little);
                            }
                        }
                    }
                },
                .probe => |p| {
                    var local = p.tables.*;
                    if (job.chunks != 0) {
                        const rows = local.items;
                        const stride = p.span / job.chunks;
                        local.defer_links = true;
                        while (true) {
                            const k = job.claim();
                            if (k >= job.chunks) break;
                            local.items = rows[k * rows.len / job.chunks .. (k + 1) * rows.len / job.chunks];
                            local.count = 0;
                            const start = p.base + k * stride;
                            _ = job.probe(&local, &state, start, start + stride) catch {
                                result.overflow = true;
                                return;
                            };
                            job.counts[k] = local.count;
                        }
                        return;
                    }
                    if (p.side == 0) {
                        const rows = local.items;
                        local.items = rows[id * rows.len / workers .. (id + 1) * rows.len / workers];
                        local.defer_links = true;
                        local.count = 0;
                    }
                    const length = p.span / workers;
                    const first = p.base + id * length;
                    result.hit = job.probe(&local, &state, first, first + length) catch {
                        result.overflow = true;
                        return;
                    };
                    result.count = local.count;
                },
            }
        }

        fn probe(job: *const Task, t: *Tables, state: *const @import("sha4.zig").State, first: usize, end: usize) !?[2]Witness {
            const p = job.phase.probe;
            var join = Join{ .start = if (simd) state else {} };
            var j = first;
            while (j < end) : (j += 8) {
                var odds: [8]u40 = undefined;
                var links: [8]u32 = undefined;
                var rows: [8]u40 = undefined;
                inline for (0..8) |k| {
                    odds[k] = std.mem.readInt(u40, &job.b[m + j + k], .little);
                    links[k] = t.heads[@intCast(odds[k] & 0x7ffff)];
                }
                inline for (0..8) |k| rows[k] = std.mem.readInt(u40, &job.b[links[k] -| 1], .little);
                for (0..8) |k| {
                    var link = links[k];
                    var row = rows[k];
                    const y: u32 = @intCast((odds[k] >> 19) & 0xfffff);
                    while (link != 0) {
                        const pair = Pair{ link - 1, @intCast(j + k) };
                        const key = y ^ @as(u32, @intCast(row >> 20)) ^ indexProduct(pair[0], pair[1], 20);

                        if (try p.runs.probe(&join, t, job.ctx, p.side, key, pair)) |found| return found;
                        link = @intCast(row & 0xfffff);
                        if (link != 0) row = std.mem.readInt(u40, &job.b[link - 1], .little);
                    }
                }
            }
            if (try join.drainPairs(t, job.ctx, p.side)) |found| return found;
            return join.drainRoots(t, job.ctx, p.side);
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
        if (parallel) {
            var task = Task{ .ctx = ctx, .b = b_raw, .phase = .{ .leaves = .{ .a = a_raw, .even = c_primary, .odd = c_odd } } };
            _ = Task.dispatch(&task);
            for (c_primary, 0..) |*row, i| {
                const raw = std.mem.readInt(u48, row, .little);
                const head = &c_heads[@intCast(raw & (n - 1))];
                std.mem.writeInt(u48, row, (raw & ~@as(u48, n - 1)) | head.*, .little);
                head.* = @intCast(i + 1);
            }
        } else for (0..m) |i| {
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

            var built_b = false;
            if (simd and color == 1) {
                // Keep the last 128 KiB free for the prefix array
                if (tmp.a.used > tmp.a.rows.len - n / 64 or !Runs.build(runs, tmp.a.rows[0..tmp.a.used])) {
                    stats.reuse_fallbacks += 1;
                    if (t.saved != null) return error.BalanceRetry;
                    return t.search(ctx, side);
                }
                const raw_edges = std.mem.sliceAsBytes(tmp.a.rows);
                if (simd) {
                    const cut = raw_edges.len - n / 8 - 2 * n;

                    if (parallel and t.saved != null) {
                        var output: ?Runs = null;
                        var task = Task{ .ctx = ctx, .b = b_raw, .phase = .{ .finalize = .{
                            .scratch = raw_edges[0..cut],
                            .input = tmp.c.rows[0..tmp.c.used],
                            .heads = std.mem.bytesAsSlice(u32, raw_edges)[cut / 4 ..][0 .. n / 2],
                            .output = &output,
                        } } };
                        built_b = Task.dispatch(&task) >= 2;
                        tmp.c_runs = output orelse return error.BalanceRetry;
                    } else tmp.c_runs = Runs.buildC(raw_edges[0..cut], tmp.c.rows[0..tmp.c.used]) orelse {
                        stats.reuse_fallbacks += 1;
                        if (t.saved != null) return error.BalanceRetry;
                        return t.search(ctx, side);
                    };
                    tmp.heads = std.mem.bytesAsSlice(u32, raw_edges)[cut / 4 ..][0 .. n / 2];
                } else tmp.heads = std.mem.bytesAsSlice(u32, raw_edges)[n .. n + n / 2];
            }
            const buckets = if (simd and is_c) c_heads else tmp.heads;
            const bucket_mask = if (simd and is_c) n - 1 else n / 2 - 1;
            const raw = if (color == 0) a_raw else b_raw;
            const primary = if (color == 0) a_primary else b_raw[0..m];
            if (!is_c and !built_b) {
                @memset(tmp.heads, 0);
                // Replace each left B entry with a 20-bit link and a 20-bit value in place
                for (0..m) |i| {
                    const x = std.mem.readInt(u40, &raw[i], .little);
                    const h = &tmp.heads[@intCast(x & (n / 2 - 1))];
                    std.mem.writeInt(u40, &primary[i], h.* | ((x >> 19) << 20), .little);
                    h.* = @intCast(i + 1);
                }
            }
            if (color == 1 and simd) {
                if (t.saved) |arm| {
                    tmp.saved = null;
                    arm.* = .{ .tables = tmp, .runs = runs, .b = b_raw, .ctx = ctx };
                    return null;
                }
            }
            if (parallel and color == 1) {
                // Check the right side in batches so we can stop at the first match
                const span: usize = if (side == 0) m else 3 << 14;
                var base: usize = 0;
                while (base < m) : (base += span) {
                    var task = Task{ .ctx = ctx, .b = b_raw, .phase = .{ .probe = .{ .tables = &tmp, .runs = runs, .side = side, .base = base, .span = span } } };
                    const workers = Task.dispatch(&task);
                    var hit: ?[2]Witness = null;
                    var overflow = false;
                    for (task.results[0..workers]) |res| {
                        if (hit == null) hit = res.hit;
                        overflow = overflow or res.overflow;
                    }
                    if (overflow) {
                        stats.reuse_fallbacks += 1;
                        if (t.saved != null) return error.BalanceRetry;
                        return t.search(ctx, side);
                    }
                    if (side == 0) {
                        for (task.results[0..workers], 0..) |res, id| {
                            const first = id * t.items.len / workers;
                            for (t.items[first..][0..res.count], first..) |*item, i| {
                                const head = &t.labels[item.next];
                                item.next = head.*;
                                head.* = @intCast(i + 1);
                            }
                            t.count += @intCast(res.count);
                        }
                    }
                    if (hit != null) return hit;
                }
                return null;
            }

            serial_edges: {
                if (comptime parallel and color != 1) {
                    if (t.saved != null) {
                        const table = if (is_c) &tmp.c else &tmp.a;
                        const lanes = if (is_c) std.mem.sliceAsBytes(c_primary) else std.mem.sliceAsBytes(a_primary);
                        try Task.sections(ctx, b_raw, table, buckets, lanes, is_c, runs.offsets);

                        break :serial_edges;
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
                                if (t.saved != null) return error.BalanceRetry;
                                return t.search(ctx, side);
                            }
                            if (simd and is_c) {
                                table.rows[table.used] = (@as(u64, key) << 40) | (@as(u64, pair[1]) << 20) | pair[0];
                                table.used += 1;
                            } else if (simd and color == 0) {
                                const count = &runs.offsets[key];
                                if (count.* == 255) {
                                    stats.reuse_fallbacks += 1;
                                    if (t.saved != null) return error.BalanceRetry;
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

/// The task pointer is valid only until dispatch returns
pub fn runTask(address: usize, id: usize, workers: usize) void {
    if (!parallel) @compileError("only available in the shared-memory module");
    const task: *Tables.Task = @ptrFromInt(address);
    task.execute(id, workers);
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
        if (simd) {
            var retry = false;
            const hit = tables.balanced(workspace, p, challenge, trial, stats) catch |err| blk: {
                if (err != error.BalanceRetry and err != error.RootCapacity) return err;
                retry = true;
                stats.reuse_fallbacks += 1;
                break :blk null;
            };
            if (hit) |result| return p.header(challenge) ++ std.mem.toBytes(std.mem.nativeToLittle(u32, trial)) ++
                protocol.pack(result[0]) ++ protocol.pack(result[1]);
            if (!retry) continue;
            @memset(tables.labels, 0);
            tables.count = 0;
        }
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
