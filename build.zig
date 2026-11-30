const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const module = b.addModule("orbit2-pow", .{
        .root_source_file = b.path("src/api.zig"),
        .strip = true,
        .target = target,
        .optimize = .ReleaseFast,
    });
    const verify = b.addLibrary(.{ .name = "orbit2-pow", .linkage = .dynamic, .root_module = module });
    b.installArtifact(verify);
    const tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/api.zig"),
        .target = target,
        .optimize = .Debug,
    }) });
    b.step("test", "Test the native verifier").dependOn(&b.addRunArtifact(tests).step);
}
