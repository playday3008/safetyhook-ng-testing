# Linux RV64 (glibc): native on an RV64 host, cross-built and run under qemu-user elsewhere.
set(SHNG_CROSS_PROCESSOR riscv64)
set(SHNG_CROSS_NATIVE "^riscv64$")
set(SHNG_CROSS_TRIPLE riscv64-linux-gnu)
set(SHNG_CROSS_CLANG riscv64-linux-gnu)
set(SHNG_CROSS_QEMU qemu-riscv64)
include(${CMAKE_CURRENT_LIST_DIR}/linux-cross.cmake)
