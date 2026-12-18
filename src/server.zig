const api = @import("api.zig");
const protocol = @import("protocol.zig");

// use wasm simd to hash four leaves at once
export fn check(challenge: *const api.Challenge, proof: *const api.Proof) u32 {
    return @intFromBool(protocol.verifyFour(api.config, challenge.*, proof));
}
