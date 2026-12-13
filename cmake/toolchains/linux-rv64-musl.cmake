# Linux RV64 (musl): native on an RV64 host, cross-built with Bootlin's toolchain and run under
# qemu-user elsewhere.
set(SHNG_CROSS_PROCESSOR riscv64)
set(SHNG_CROSS_NATIVE "^riscv64$")
set(SHNG_CROSS_TRIPLE riscv64-buildroot-linux-musl)
set(SHNG_CROSS_CLANG riscv64-linux-musl)
set(SHNG_CROSS_QEMU qemu-riscv64)
set(SHNG_CROSS_GCC_ROOT /opt/riscv64-lp64d--musl)
set(SHNG_CROSS_GCC_FLAGS "-march=rv64gc -mabi=lp64d")
set(SHNG_CROSS_CLANG_FLAGS "-march=rv64gc -mabi=lp64d")
include(${CMAKE_CURRENT_LIST_DIR}/linux-cross.cmake)
