//! Interleave two single-block SHA-256 messages
const std = @import("std");
const builtin = @import("builtin");
const sha = @import("sha4.zig");
const V = @Vector(4, u32);
pub const supported = builtin.cpu.arch == .x86_64 and builtin.zig_backend != .stage2_c and
    builtin.cpu.hasAll(.x86, &.{ .sha, .avx2 });

inline fn advance(first: V, second: V, third: V, fourth: V) V {
    const partial = asm ("sha256msg1 %[b], %[a]"
        : [a] "=x" (-> V),
        : [_] "0" (first),
          [b] "x" (second),
    );
    const shifted = @shuffle(u32, third, fourth, [4]i32{ 1, 2, 3, -1 });
    return asm ("sha256msg2 %[d], %[a]"
        : [a] "=x" (-> V),
        : [_] "0" (partial +% shifted),
          [d] "x" (fourth),
    );
}

inline fn rounds(cdgh: V, abef: V, words: V) V {
    return asm ("sha256rnds2 %[state], %[out]"
        : [out] "=x" (-> V),
        : [_] "0" (cdgh),
          [state] "x" (abef),
          [_] "{xmm0}" (words),
    );
}

pub fn leaves(prefix: [37]u8, pair: [2]u32) [2][32]u8 {
    var w: [2][4]V = undefined;
    inline for (0..2) |lane| {
        inline for (0..8) |i| w[lane][i / 4][i % 4] = std.mem.readInt(u32, prefix[i * 4 ..][0..4], .big);
        const index = @byteSwap(pair[lane]);
        w[lane][2] = .{ std.mem.readInt(u32, prefix[32..36], .big), (@as(u32, prefix[36]) << 24) | (index >> 8), (index << 24) | 0x800000, 0 };
        w[lane][3] = .{ 0, 0, 0, 41 * 8 };
    }
    return compress(w);
}

fn compress(input: [2][4]V) [2][32]u8 {
    if (!supported) @compileError("native SHA extensions required");
    const init_x: V = .{ sha.iv[5], sha.iv[4], sha.iv[1], sha.iv[0] };
    const init_y: V = .{ sha.iv[7], sha.iv[6], sha.iv[3], sha.iv[2] };
    var x = [2]V{ init_x, init_x };
    var y = [2]V{ init_y, init_y };
    var w = input;
    inline for (0..16) |i| {
        const j = i % 4;
        var words: [2]V = undefined;
        inline for (0..2) |lane| {
            const q = &w[lane];
            if (i >= 4) q[j] = advance(q[j], q[(j + 1) % 4], q[(j + 2) % 4], q[(j + 3) % 4]);
            words[lane] = q[j] +% @as(V, sha.constants[i * 4 ..][0..4].*);
            y[lane] = rounds(y[lane], x[lane], words[lane]);
        }
        inline for (0..2) |lane|
            x[lane] = rounds(x[lane], y[lane], @shuffle(u32, words[lane], undefined, [4]i32{ 2, 3, 0, 1 }));
    }
    var result: [2][32]u8 = undefined;
    inline for (0..2) |lane| {
        const a = x[lane] +% init_x;
        const b = y[lane] +% init_y;
        const digest = [8]u32{ a[3], a[2], b[3], b[2], a[1], a[0], b[1], b[0] };
        // Keep the byte swap at 128 bits to avoid serializing SHA rounds
        // when the shuffle mask stays in a YMM register
        inline for (0..2) |i| {
            const words: V = digest[i * 4 ..][0..4].*;
            const reverse: V = .{ 0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f };
            const swapped = asm ("vpshufb %[mask], %[words], %[out]"
                : [out] "=x" (-> V),
                : [words] "x" (words),
                  [mask] "x" (reverse),
            );
            result[lane][16 * i ..][0..16].* = @bitCast(swapped);
        }
    }
    return result;
}
