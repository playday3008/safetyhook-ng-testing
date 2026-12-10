# Cross-built musl RV64 and ARM32

## Intent

The musl RV64 and ARM32 presets build inside an emulated Alpine container, so the compiler runs under qemu and each preset takes about an hour in Debug alone. The glibc presets for the same targets already cross-build at native speed and only run their tests under qemu. The musl ones should do the same, so CI can run them in Debug and Release and merge their link forms into one job per compiler like every other target.

## Decisions

- Toolchain: Bootlin's prebuilt `stable-2026.08-1` toolchains, `riscv64-lp64d--musl` and `armv7-eabihf--musl` (GCC 15.3.0, binutils 2.45.1, musl 1.2.6), installed under `/opt/<arch>--musl` and checked against the sha256 pinned in `tools/bootlin.sha256`, which `tools/install-bootlin.sh` reads for both the container and CI. GCC 15.3 matches the CI floor of GCC 15.
- Their Linux 5.10 headers lack the `perf_event_attr` fields hardware breakpoints use (`sigtrap`, `sig_data`, `inherit_thread`, `remove_on_exec`, from Linux 5.13), so the install replaces the sysroot's kernel headers with those of Ubuntu's `linux-libc-dev-<arch>-cross` package, the kernel's own `headers_install` output, as Alpine pairs with musl. The `bleeding-edge` release has Linux 6.12 headers but GCC 16.2.0, which fails to compile the ARM32 inline hook tests (a template whose members carry `[[gnu::target("arm")]]` sees its static member as incomplete); GCC 15 compiles them.
- Clang 22 builds against the same sysroot and libstdc++ through `--sysroot` and `--gcc-install-dir`, so both compilers test one musl.
- `cmake/toolchains/linux-rv64-musl.cmake` and `linux-arm32-musl.cmake` reuse `linux-cross.cmake`, which gains a sysroot variable in place of the fixed `/usr/<triple>`. On a native host they do nothing, as the glibc ones do. The musl RV64 and ARM32 presets take them and lose their processor guard; their GCC presets name the triple-prefixed driver.
- `tools/cross.Containerfile` installs both toolchains. `tools/rv64-container.sh` and `tools/arm32-container.sh` hand musl presets to `tools/cross-container.sh`, and `tools/rv64-musl.Containerfile` and `tools/arm32-musl.Containerfile` go away. `tools/debug-container.sh` follows.
- CI: `setup-cross` optionally downloads and verifies a Bootlin toolchain; four jobs download 96 to 130 MB each, so it is not cached. The musl RV64 and ARM32 jobs become one job per compiler with every link form, in Debug and Release.
- Unchanged: ARM64 musl, which builds natively in its container on the ARM64 runners, and x86 and x64 musl.

## Approaches

1. Bootlin toolchains for both compilers (picked): GCC and Clang both cross-build, one sysroot, a widely used and checksummed source.
2. An Alpine sysroot unpacked with `apk --arch`, for Clang only: no third-party binaries, but GCC musl stays emulated at an hour per form.
3. Building a musl cross GCC with musl-cross-make: no third-party binaries, but a long build to cache and maintain for what Bootlin already ships.

## Left to the builder

The Clang target triple and driver flags that find Bootlin's GCC installation (`--gcc-install-dir`, since Clang does not recognize the `buildroot` vendor triple) and how the toolchain reaches PATH (its `bin` directory itself, since Buildroot's wrappers look for the real compiler next to their own path).
