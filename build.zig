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
    const server = b.addExecutable(.{
        .name = "verify",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/server.zig"),
            .target = b.resolveTargetQuery(.{
                .cpu_arch = .wasm32,
                .os_tag = .freestanding,
                .cpu_features_add = std.Target.wasm.featureSet(&.{.simd128}),
            }),
            .optimize = .ReleaseFast,
            .strip = true,
        }),
    });
    server.entry = .disabled;
    server.stack_size = 32 * 1024;
    server.initial_memory = 65536;
    server.max_memory = 65536;
    server.root_module.export_symbol_names = &.{ "check", "__heap_base" };
    b.getInstallStep().dependOn(&b.addInstallArtifact(server, .{ .dest_dir = .{ .override = .{ .custom = "server" } } }).step);

    const bench = b.addExecutable(.{
        .name = "verify-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/native.zig"),
            .target = target,
            .optimize = .ReleaseFast,
        }),
    });
    bench.root_module.linkLibrary(verify);
    const benchmark = b.step("benchmark", "Build the verifier benchmark");
    benchmark.dependOn(b.getInstallStep());
    benchmark.dependOn(&b.addInstallArtifact(bench, .{}).step);

    const tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/api.zig"),
        .target = target,
        .optimize = .Debug,
    }) });
    b.step("test", "Test the native verifier").dependOn(&b.addRunArtifact(tests).step);
    for ([_][]const u8{ "orbit2.js", "worker.js", "verify.js", "helper.mjs", "team.mjs", "operations.mjs" }) |name| {
        b.installFile(b.fmt("browser/{s}", .{name}), b.fmt("web/{s}", .{name}));
    }
    inline for (.{ "parallel", "combined", "indexed" }, .{ "orbit2", "orbit2-simd", "orbit2-scalar" }) |layout, name| {
        const shared = comptime std.mem.eql(u8, layout, "parallel");
        const scalar = comptime std.mem.eql(u8, layout, "indexed");
        const options = b.addOptions();
        options.addOption([]const u8, "layout", layout);
        const wasm = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/wasm.zig"),
                .strip = true,
                .target = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding, .cpu_features_add = if (shared) std.Target.wasm.featureSet(&.{ .simd128, .atomics, .bulk_memory, .mutable_globals }) else if (scalar) .empty else std.Target.wasm.featureSet(&.{.simd128}) }),
                .optimize = .ReleaseFast,
            }),
        });
        wasm.root_module.addOptions("wasm_options", options);
        if (shared) {
            wasm.import_memory = true;
            wasm.shared_memory = true;
            wasm.max_memory = 44 * 1024 * 1024;
            wasm.stack_size = 1024 * 1024;
            wasm.root_module.export_symbol_names = &.{"__stack_pointer"};
        }
        wasm.entry = .disabled;
        wasm.rdynamic = true;
        b.getInstallStep().dependOn(&b.addInstallArtifact(wasm, .{ .dest_dir = .{ .override = .{ .custom = "web" } } }).step);
    }
}
