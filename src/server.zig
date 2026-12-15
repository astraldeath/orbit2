const api = @import("api.zig");
const protocol = @import("protocol.zig");

// Hash four leaves at a time with WASM SIMD
export fn check(challenge: *const api.Challenge, proof: *const api.Proof) u32 {
    return @intFromBool(protocol.verifyFour(api.config, challenge.*, proof));
}
