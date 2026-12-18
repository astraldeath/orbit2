//! all integers are little-endian
const std = @import("std");
const Sha = std.crypto.hash.sha2.Sha256;
const leaf_pair = @import("leaf_pair.zig");
pub const Mode = enum(u8) { dependent = 0x94 };
pub const Challenge = [32]u8;
pub const Proof = [72]u8;
pub const Witness = [6]u32;
pub const Pair = [2]u32;
pub const Lane = struct { x: u32, y: u32 };

pub const Params = struct {
    pub fn validDifficulty(bits: u32) bool {
        return bits >= 32 and bits <= 40;
    }

    mode: Mode,
    width: u8,
    difficulty: u8 = 35,

    pub fn valid(p: Params) bool {
        return p.width == 20 and validDifficulty(p.difficulty);
    }
    pub fn n(p: Params) u32 {
        return bit(p.width);
    }
    pub fn limit(p: Params) u32 {
        return 3 * p.n() / 4;
    }
    pub fn xBits(p: Params, color: usize) u8 {
        return if (color == 2) p.width else p.width - 1;
    }
    pub fn yBits(p: Params, color: usize) u8 {
        return if (color != 2) p.width else p.width + 1;
    }
    pub fn header(p: Params, challenge: Challenge) [38]u8 {
        return "CPW".* ++ [3]u8{ @backingInt(p.mode), p.width, p.difficulty } ++ challenge;
    }
};

pub fn bit(b: u8) u32 {
    return @as(u32, 1) << @intCast(b);
}
fn hash(data: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha.hash(data, &digest, .{});
    return digest;
}

// space the bits three places apart so up to seven terms can add up
// without carrying into the next digit
// keep the parity bits, then reduce the polynomial twice
pub fn indexProduct(a: u32, b: u32, comptime degree: u5) u32 {
    const stride: u64 = 0x1249249249;
    var product: u64 = 0;
    inline for (0..3) |i| {
        const x = @as(u64, a) & (stride << i);
        inline for (0..3) |j| {
            const y = @as(u64, b) & (stride << j);
            product ^= (x * y) & (stride << ((i + j) % 3));
        }
    }
    const mask = (@as(u64, 1) << degree) - 1;
    const shift = switch (degree) {
        20 => 3,
        21 => 2,
        else => @compileError("width 20 only"),
    };
    inline for (0..2) |_| {
        const high = product >> degree;
        product = (product & mask) ^ high ^ (high << shift);
    }
    return @intCast(product);
}

pub fn pack(w: Witness) [15]u8 {
    var bytes: [15]u8 = @splat(0);
    for (w, 0..) |v, i| std.mem.writePackedInt(u20, &bytes, 20 * i, @intCast(v), .little);
    return bytes;
}
pub fn unpack(bytes: *const [15]u8) Witness {
    var w: Witness = undefined;
    for (&w, 0..) |*v, i| v.* = std.mem.readPackedInt(u20, bytes, 20 * i, .little);
    return w;
}

const orbit = @import("orbit.zig");
pub fn project(raw: u64, key: u32) u64 {
    const seed = (raw >> 21) *% 0xd1b54a32d192ed03;
    const k: u64 = key;
    return raw ^ orbit.mask(seed +% k *% 0x94d049bb133111eb, seed +% k *% 0xbf58476d1ce4e5b9);
}

pub const Context = struct {
    p: Params,
    prefix: [37]u8,

    pub fn init(p: Params, challenge: Challenge, trial: u32, side: u8) Context {
        const context_hash = hash(&p.header(challenge));
        return .{ .p = p, .prefix = context_hash ++ std.mem.toBytes(std.mem.nativeToLittle(u32, trial)) ++ [1]u8{side} };
    }
    fn digest(ctx: Context, domain: u8, bytes: []const u8) [32]u8 {
        var message: [55]u8 = undefined;
        message[0..37].* = ctx.prefix;
        message[36] |= domain;
        @memcpy(message[37..][0..bytes.len], bytes);
        return hash(message[0 .. 37 + bytes.len]);
    }
    pub fn leaf(ctx: Context, index: u32, lane: usize) Lane {
        return ctx.decode(ctx.leafDigest(index), lane);
    }
    pub fn leafDigest(ctx: Context, index: u32) [32]u8 {
        return ctx.digest(0, &std.mem.toBytes(std.mem.nativeToLittle(u32, index)));
    }
    pub fn decode(ctx: Context, data: [32]u8, lane: usize) Lane {
        // each c lane gets its extra bit from byte 30
        const extra: u64 = (data[30] >> @intCast(lane)) & 1;
        const raw: u64 = std.mem.readInt(u40, data[5 * lane ..][0..5], .little) | (extra << 40);
        const xb = ctx.p.xBits(lane / 2);
        return .{ .x = @as(u32, @truncate(raw)) & (bit(xb) - 1), .y = @as(u32, @truncate(raw >> @intCast(xb))) & (bit(ctx.p.yBits(lane / 2)) - 1) };
    }
    pub fn key(ctx: Context, color: usize, ij: Pair, y: u32, z: u32) u32 {
        const product = if (ctx.p.yBits(color) == 20) indexProduct(ij[0], ij[1], 20) else indexProduct(ij[0], ij[1], 21);
        return y ^ z ^ product;
    }
    pub fn target(ctx: Context, ab: [4]u32, k: u32) u32 {
        const mask = bit(ctx.p.width + 1) - 1;
        const packed_ab = pack(ab ++ Pair{ 0, 0 });
        const d = ctx.digest(4, &(packed_ab[0..10].* ++ std.mem.toBytes(std.mem.nativeToLittle(u32, k))));
        return @as(u32, @truncate(project(std.mem.readInt(u64, d[0..8], .little), k))) & mask;
    }
    pub fn root(ctx: Context, w: Witness) u64 {
        const d = ctx.digest(2, &pack(w));
        const mask = (@as(u64, 1) << @intCast(ctx.p.difficulty)) - 1;
        return std.mem.readInt(u64, d[0..8], .little) & mask;
    }
};

pub fn verify(p: Params, challenge: Challenge, proof: *const Proof) bool {
    if (!p.valid() or !std.mem.eql(u8, &p.header(challenge), proof[0..38])) return false;
    const trial = std.mem.readInt(u32, proof[38..42], .little);
    // only the domain byte changes between sides
    var ctx = Context.init(p, challenge, trial, 0);
    var labels: [2]u64 = undefined;
    for (&labels, 0..) |*label, side| {
        ctx.prefix[36] = @intCast(side);
        const w = unpack(proof[42 + 15 * side ..][0..15]);
        var keys: [3]u32 = undefined;
        for (&keys, 0..) |*k, c| {
            const pair = w[2 * c ..][0..2].*;
            if (pair[0] >= p.limit() or pair[1] >= p.limit()) return false;
            const leaves = if (leaf_pair.supported) @call(.never_inline, leaf_pair.leaves, .{ ctx.prefix, pair }) else [2][32]u8{ ctx.leafDigest(pair[0]), ctx.leafDigest(pair[1]) };
            const a = ctx.decode(leaves[0], 2 * c);
            const b = ctx.decode(leaves[1], 2 * c + 1);
            if (a.x != b.x) return false;
            k.* = ctx.key(c, pair, a.y, b.y);
        }
        if (keys[0] != keys[1] or keys[2] != ctx.target(w[0..4].*, keys[0])) return false;
        label.* = ctx.root(w);
    }
    return labels[0] == labels[1];
}

/// hash both pairs of the same color together to fill all four lanes
pub fn verifyFour(p: Params, challenge: Challenge, proof: *const Proof) bool {
    if (!p.valid() or !std.mem.eql(u8, &p.header(challenge), proof[0..38])) return false;
    const witnesses = [2]Witness{ unpack(proof[42..57]), unpack(proof[57..72]) };
    for (witnesses) |w| {
        for (w) |index| if (index >= p.limit()) return false;
    }
    const sha4 = @import("sha4.zig");
    const trial = std.mem.readInt(u32, proof[38..42], .little);
    var ctx = Context.init(p, challenge, trial, 0);
    const start = sha4.prepare(ctx.prefix);
    var keys: [2][3]u32 = undefined;
    inline for (0..3) |c| {
        const left = witnesses[0][2 * c ..][0..2].*;
        const right = witnesses[1][2 * c ..][0..2].*;
        const leaves = @call(.never_inline, sha4.proofLeaves, .{ ctx.prefix, left ++ right, &start });
        inline for (0..2) |side| {
            const a = ctx.decode(leaves[2 * side], 2 * c);
            const b = ctx.decode(leaves[2 * side + 1], 2 * c + 1);
            if (a.x != b.x) return false;
            const pair = witnesses[side][2 * c ..][0..2].*;
            keys[side][c] = a.y ^ b.y ^ indexProduct(pair[0], pair[1], if (c == 2) 21 else 20);
        }
    }
    var labels: [2]u64 = undefined;
    for (witnesses, keys, 0..) |w, k, side| {
        ctx.prefix[36] = @intCast(side);
        if (k[0] != k[1] or k[2] != ctx.target(w[0..4].*, k[0])) return false;
        labels[side] = ctx.root(w);
    }
    return labels[0] == labels[1];
}

test "four proof leaves preserve both side tags and all digest bytes" {
    const sha4 = @import("sha4.zig");
    const p = Params{ .mode = .dependent, .width = 20 };
    const indices = [4]u32{ 0, 0x10203, 0x10203, p.limit() - 1 };
    for ([_]u32{ 0, 0x12345678, 0xffffffff }) |trial| {
        var ctx = Context.init(p, @splat(0xa5), trial, 0);
        const start = sha4.prepare(ctx.prefix);
        const batch = sha4.proofLeaves(ctx.prefix, indices, &start);
        for (indices, batch, 0..) |index, digest, lane| {
            ctx.prefix[36] = @intCast(lane / 2);
            try std.testing.expectEqual(ctx.leafDigest(index), digest);
        }
    }
}
