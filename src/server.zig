const api = @import("api.zig");
const protocol = @import("protocol.zig");

// use wasm simd to hash four leaves at once
export fn check(challenge: *const api.Challenge, proof: *const api.Proof, difficulty: u32) u32 {
    if (!protocol.Params.validDifficulty(difficulty)) return 0;
    var p = api.config;
    p.difficulty = @intCast(difficulty);
    return @intFromBool(protocol.verifyFour(p, challenge.*, proof));
}
