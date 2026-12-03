//! Hash four single-block SHA-256 messages at once
const std = @import("std");
const V = @Vector(4, u32);
pub const constants = [_]u32{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
pub const iv = [_]u32{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

fn rotate(x: V, comptime n: u5) V {
    return (x >> @splat(n)) | (x << @splat(0 -% n));
}

pub const State = [8]V;
fn initial() State {
    var state: State = undefined;
    inline for (iv, 0..) |value, i| state[i] = @splat(value);
    return state;
}

// Both sides share the first 32 bytes across all domains
// Keep the original words for the full schedule
pub fn prepare(prefix: [37]u8) State {
    var state = initial();
    inline for (0..8) |i| step(&state, @splat(std.mem.readInt(u32, prefix[i * 4 ..][0..4], .big)), i);
    return state;
}

inline fn step(out: *State, word: V, i: usize) void {
    const state = out.*;
    const a, const b, const c, const d, const e, const f, const g, const h = state;
    const choose = g ^ (e & (f ^ g));
    const majority = (a & b) ^ (c & (a ^ b));
    const t1 = h +% (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) +% choose +% @as(V, @splat(constants[i])) +% word;
    const t2 = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) +% majority;
    out.* = .{ t1 +% t2, a, b, c, d +% t1, e, f, g };
}

fn compress(w: *[64]V, start: anytype, comptime expanded: bool) State {
    const group = if (expanded) 8 else 1;
    for (0..48 / group) |block| {
        inline for (0..group) |offset| {
            const i = 16 + block * group + offset;
            const a = w[i - 15];
            const b = w[i - 2];
            const s0 = rotate(a, 7) ^ rotate(a, 18) ^ (a >> @splat(3));
            const s1 = rotate(b, 17) ^ rotate(b, 19) ^ (b >> @splat(10));
            w[i] = w[i - 16] +% s0 +% w[i - 7] +% s1;
        }
    }
    const prepared = @TypeOf(start) != void;
    var state = if (prepared) start.* else initial();
    for (@as(usize, @intFromBool(prepared))..8) |block| {
        inline for (0..8) |round| {
            const i = block * 8 + round;
            step(&state, w[i], i);
        }
    }
    inline for (iv, 0..) |value, i| state[i] +%= @as(V, @splat(value));
    return state;
}

/// Hash both endpoints on both sides, with the side byte first in word nine
pub fn proofLeaves(prefix: [37]u8, indices: [4]u32, start: *const State) [4][32]u8 {
    var w: [64]V = undefined;
    inline for (0..9) |i| w[i] = @splat(std.mem.readInt(u32, prefix[4 * i ..][0..4], .big));
    inline for (0..4) |lane| {
        const id = @byteSwap(indices[lane]);
        w[9][lane] = (@as(u32, lane / 2) << 24) | (id >> 8);
        w[10][lane] = (id << 24) | 0x00800000;
    }
    inline for (11..15) |i| w[i] = @splat(0);
    w[15] = @splat(41 * 8);
    const state = compress(&w, start, true);
    var result: [4][32]u8 = undefined;
    inline for (state, 0..) |word, i| {
        inline for (0..4) |lane| std.mem.writeInt(u32, result[lane][4 * i ..][0..4], word[lane], .big);
    }
    return result;
}
