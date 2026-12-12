# Toolchain versions

## Intent

CI builds with compiler versions that people on current mainstream distributions actually have: one major version behind the maintainer's Fedora 45 setup (GCC 16.2, LLVM 23), and the newest release Ubuntu 26.04 LTS packages properly rather than a pre-release snapshot. The maintainer's own machine covers the newest compilers; CI covers the supported floor.

## Decisions

- CI: `GCC_VERSION: 15`, `LLVM_VERSION: 22`, both from Ubuntu 26.04's own repositories. `apt-get update` runs before every install, so each run gets the latest point release.
- `setup-llvm` installs `clang-22`, `clang-tools-22`, `clang-format-22`, `clang-tidy-22`, `lld-22` and `llvm-22` from Ubuntu instead of running apt.llvm.org's `llvm.sh`, and keeps the update-alternatives it sets up today.
- `setup-gcc` installs `g++-15`; `setup-cross` installs `g++-15-<triple>`.
- `tools/cross.Containerfile` uses the same versions from Ubuntu (`g++-15-<triple>`, `clang-22`, `clang-tools-22`) and Ubuntu's `qemu-user`, with no `llvm.sh`.
- GCC before 15.3 (Ubuntu 26.04 ships 15.2) ICEs in `nonnull_arg_p` when a translation unit that imports the module is built with `_FORTIFY_SOURCE` on, which Ubuntu's GCC enables by default. Fixed in 15.3 (verified with Fedora's 15.3.1 and 16.2.1). The module consumer test target gets `-U_FORTIFY_SOURCE` when the compiler is GCC older than 15.3, so the workaround leaves on its own when the floor moves. The README notes that importing the module with GCC before 15.3 needs fortify off. `_FORTIFY_SOURCE` cannot be split between the standard library and the project's code: it selects glibc's inline wrappers for a whole translation unit.
- Documented floor: GCC 15, LLVM 22, MSVC as on VS 2026.
- Unchanged: Windows jobs, FreeBSD (base system clang, except that the riscv64 cross build pins `-march=rv64gc -mabi=lp64d` because Ubuntu's clang 22 defaults riscv64 triples to RVA23), the musl containers (Alpine's compilers), and ARM32 with its full CI.

## Approaches

1. Ubuntu's own packages (picked): no third-party repositories, and the versions match what Ubuntu users have.
2. apt.llvm.org and the newest GCC: newer, but Ubuntu 26.04's GCC 16 is a trunk snapshot (16.0.1, March 2026) that ICEs on the module consumer.
3. Fedora containers for every job: matches the maintainer's machine, but adds an image build to each job.

## Measured compatibility (2026-12-10)

Release build plus the full test run, Ubuntu 26.04 containers unless noted:

- GCC 13: the library and tests pass; the examples need `<print>` (libstdc++ 14).
- GCC 14: x64, x86, ARM64, RV64 and ARM32 pass; modules fail class template argument deduction of `std::unexpected` at `include/shng/inline_hook.hpp:370`.
- GCC 15.2 and the 16 snapshot: pass; modules ICE with fortify on. Fedora's 15.3.1: modules pass with `-D_FORTIFY_SOURCE=3`.
- clang 17 and 18 with libstdc++ 15: fail, libstdc++'s `<expected>` requires `__cpp_concepts >= 202002`.
- clang 19 to 22: pass, modules included; clang 19 also on x86, ARM64, RV64 and ARM32.
