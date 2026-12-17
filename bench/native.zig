const std = @import("std");

extern fn o160_verify(challenge: [*]const u8, challenge_len: usize, proof: [*]const u8, proof_len: usize) u8;

const Input = struct {
    challenge: [32]u8,
    proof: [72]u8,
};

fn run(inputs: []const Input, rounds: usize, expected: u8) !void {
    for (0..rounds) |_| {
        for (inputs) |*input| {
            if (o160_verify(&input.challenge, 32, &input.proof, 72) != expected)
                return error.VerificationMismatch;
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 4) return error.ExpectedRoundsResultAndInputs;
    const rounds = try std.fmt.parseInt(usize, args[1], 10);
    const expected = try std.fmt.parseInt(u8, args[2], 10);
    const inputs = try init.arena.allocator().alloc(Input, args.len - 3);
    for (inputs, args[3..]) |*input, hex| {
        if (hex.len != 208) return error.InvalidLength;
        _ = try std.fmt.hexToBytes(&input.challenge, hex[0..64]);
        _ = try std.fmt.hexToBytes(&input.proof, hex[64..]);
    }
    try run(inputs, 1024 / inputs.len + 1, expected);
    const start = std.Io.Clock.awake.now(init.io);
    try run(inputs, rounds, expected);
    const elapsed = start.durationTo(std.Io.Clock.awake.now(init.io)).nanoseconds;
    std.debug.print("{d}\n", .{elapsed});
}
