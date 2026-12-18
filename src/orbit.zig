const width = if (@import("builtin").cpu.arch == .wasm32) 2 else 4;
const I = @Vector(width, u64);
const F = @Vector(width, f64);
const stride = 0x9e3779b97f4a7c15;

pub fn mask(even: u64, odd: u64) u64 {
    // use the low 52 bits as the fractional part of a number in [1, 2)
    var x: [16 / width]F = undefined;
    inline for (&x, 0..) |*v, j| {
        var words: I = undefined;
        inline for (0..width) |l| {
            const i = j * width + l;
            const seed = if (i % 2 == 0) even else odd;
            words[l] = seed +% (@as(u64, i) *% stride);
        }
        v.* = @bitCast((words & @as(I, @splat(0xfffffffffffff))) | @as(I, @splat(0x3ff0000000000000)));
    }

    // round the product before subtracting two
    @setFloatMode(.strict);
    const unroll = if (width == 2) 4 else 1;
    for (0..160 / unroll) |_| {
        inline for (0..unroll) |_| {
            inline for (&x) |*v| v.* = v.* * v.* - @as(F, @splat(2.0));
        }
    }

    var folded: I = @splat(0);
    inline for (x) |v| folded ^= @as(I, @bitCast(v));
    return @reduce(.Xor, folded);
}
