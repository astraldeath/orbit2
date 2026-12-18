const std = @import("std");
const pow = @import("root.zig");

comptime {
    if (pow.parallel) @export(&runTask, .{ .name = "runTask" });
}

fn runTask(ptr: usize, id: usize, workers: usize) callconv(.c) void {
    if (workers < 1 or workers > 4 or id >= workers) @trap();
    pow.runTask(ptr, id, workers);
}

var challenge: pow.Challenge = undefined;
var proof: pow.Proof = undefined;
var stats: pow.Stats = .{};

export fn reuseFallbacks() u32 {
    return stats.reuse_fallbacks;
}

extern var __heap_base: u8;

export fn challengePtr() usize {
    return @intFromPtr(&challenge);
}

export fn proofPtr() usize {
    return @intFromPtr(&proof);
}

export fn workspacePtr() usize {
    return std.mem.alignForward(usize, @intFromPtr(&__heap_base), 8);
}

fn params(mode: u32, w: u32, difficulty: u32) ?pow.Params {
    if (mode != 0x94 or w != 20 or !pow.Params.validDifficulty(difficulty)) return null;
    return .{ .mode = .dependent, .width = 20, .difficulty = @intCast(difficulty) };
}

export fn workspaceSize(mode: u32, w: u32, difficulty: u32) usize {
    return pow.requiredMemory(params(mode, w, difficulty) orelse return 0) catch 0;
}

export fn solve(mode: u32, w: u32, difficulty: u32, trials: u32) u32 {
    stats = .{};
    proof = @splat(0);
    if (trials == 0 or trials > 64) return 1;
    const p = params(mode, w, difficulty) orelse return 1;
    const bytes = pow.requiredMemory(p) catch return 1;
    const start = workspacePtr();
    if (@as(u64, @wasmMemorySize(0)) * 65536 < start + bytes) return 2;
    const ptr: [*]align(8) u8 = @ptrFromInt(start);
    proof = pow.solve(p, challenge, ptr[0..bytes], trials, &stats) catch |err| return switch (err) {
        error.TrialLimit => 3,
        else => 4,
    };
    return 0;
}

export fn verify(mode: u32, w: u32, difficulty: u32) u32 {
    return @intFromBool(pow.verify(params(mode, w, difficulty) orelse return 0, challenge, &proof));
}
