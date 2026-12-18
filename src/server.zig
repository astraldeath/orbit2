const api = @import("api.zig");
const protocol = @import("protocol.zig");

// use wasm simd to hash four leaves at once
export fn check(challenge: *const api.Challenge, proof: *const api.Proof, extra: u32) u32 {
    if (extra > protocol.Params.max_extra) return 0;
    var p = api.config;
    p.extra = @intCast(extra);
    return @intFromBool(protocol.verifyFour(p, challenge.*, proof));
}
