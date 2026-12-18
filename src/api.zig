//! verify a proof against the original challenge
const std = @import("std");
const pow = @import("root.zig");

pub const config = pow.Params{ .mode = .dependent, .width = 20 };
pub const workspace_bytes = pow.requiredMemory(config) catch unreachable;
pub const Challenge = pow.Challenge;
pub const Proof = pow.Proof;
comptime {
    if (@backingInt(config.mode) != 0x94 or workspace_bytes != 42467328 or @sizeOf(Proof) != 72) @compileError("O160 protocol drift");
}

pub fn verify(challenge: Challenge, proof: *const Proof, difficulty: u32) bool {
    if (!pow.Params.validDifficulty(difficulty)) return false;
    var p = config;
    p.difficulty = @intCast(difficulty);
    return pow.verify(p, challenge, proof);
}

export fn o160_verify(challenge: [*]const u8, challenge_len: usize, proof: [*]const u8, proof_len: usize, difficulty: u32) u8 {
    if (challenge_len != 32 or proof_len != 72) return 0;
    return @intFromBool(verify(challenge[0..32].*, proof[0..72], difficulty));
}

test "fixed O160 browser proof and exact ABI sizes" {
    var p: Proof = undefined;
    _ = try std.fmt.hexToBytes(&p, "4350579414236f7aaf39bae8d11115e2585559839bfe22186e0c49c90cb5d82d89f43985b5fe00000000898c998a677c21124663bec591937a3460dace1630c7db69016c2aa3a74e");
    const c = p[6..38].*;
    try std.testing.expect(o160_verify(&c, 32, &p, 72, 35) == 1);
    try std.testing.expect(o160_verify(&c, 31, &p, 72, 35) == 0);
    try std.testing.expect(o160_verify(&c, 32, &p, 71, 35) == 0);
    for (0..576) |i| {
        const mask = @as(u8, 1) << @intCast(i % 8);
        p[i / 8] ^= mask;
        try std.testing.expect(!verify(c, &p, 35));
        p[i / 8] ^= mask;
    }
}

test "all difficulties keep the same workspace and require an exact match" {
    var proof: Proof = undefined;
    _ = try std.fmt.hexToBytes(&proof, "435057941428371e39388a3c4311e598d63cdd449c234a8c7bc93ba0a48e00ca56107964e62e00000000c5487087b45490206235bfae21ab05033be4ce3415c6861091200bf76544");
    const challenge = proof[6..38].*;
    try std.testing.expectEqual(0, o160_verify(&challenge, 32, &proof, 72, 35));
    for (32..41) |difficulty| {
        var p = config;
        p.difficulty = @intCast(difficulty);
        try std.testing.expectEqual(workspace_bytes, try pow.requiredMemory(p));
        try std.testing.expectEqual(@as(u8, @intFromBool(difficulty == 40)), o160_verify(&challenge, 32, &proof, 72, @intCast(difficulty)));
    }
    try std.testing.expectEqual(0, o160_verify(&challenge, 32, &proof, 72, 296));
}
