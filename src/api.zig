//! Verify a proof against the challenge issued by the server
const std = @import("std");
const pow = @import("root.zig");

pub const config = pow.Params{ .mode = .dependent, .width = 20, .extra = 0 };
pub const workspace_bytes = pow.requiredMemory(config) catch unreachable;
pub const Challenge = pow.Challenge;
pub const Proof = pow.Proof;
comptime {
    if (@backingInt(config.mode) != 0x94 or workspace_bytes != 42467328 or @sizeOf(Proof) != 72) @compileError("O160 protocol drift");
}

pub fn verify(challenge: Challenge, proof: *const Proof) bool {
    return pow.verify(config, challenge, proof);
}

export fn o160_verify(challenge: [*]const u8, challenge_len: usize, proof: [*]const u8, proof_len: usize) u8 {
    if (challenge_len != 32 or proof_len != 72) return 0;
    return @intFromBool(verify(challenge[0..32].*, proof[0..72]));
}

test "fixed O160 browser proof and exact ABI sizes" {
    var p: Proof = undefined;
    _ = try std.fmt.hexToBytes(&p, "435057941400979ea90187b997ff72556a250def2b41673661bb195faf3d3f09e38af2d66f5b00000000694b022e31e0e059c54e11bff64d47d3b7d00da164db232b2e6c6e0753a8");
    const c = p[6..38].*;
    try std.testing.expect(o160_verify(&c, 32, &p, 72) == 1);
    try std.testing.expect(o160_verify(&c, 31, &p, 72) == 0);
    try std.testing.expect(o160_verify(&c, 32, &p, 71) == 0);
    for (0..576) |i| {
        const mask = @as(u8, 1) << @intCast(i % 8);
        p[i / 8] ^= mask;
        try std.testing.expect(!verify(c, &p));
        p[i / 8] ^= mask;
    }
}
