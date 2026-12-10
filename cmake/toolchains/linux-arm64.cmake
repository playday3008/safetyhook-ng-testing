# Linux ARM64 (glibc): native on an ARM64 host, cross-built and run under qemu-user elsewhere.
set(SHNG_CROSS_PROCESSOR aarch64)
set(SHNG_CROSS_NATIVE "^(aarch64|arm64)$")
set(SHNG_CROSS_TRIPLE aarch64-linux-gnu)
set(SHNG_CROSS_CLANG aarch64-linux-gnu)
set(SHNG_CROSS_QEMU qemu-aarch64)
include(${CMAKE_CURRENT_LIST_DIR}/linux-cross.cmake)
