# Linux ARM32 (musl, hard float): native on an ARMv7 host, cross-built with Bootlin's toolchain
# and run under qemu-user elsewhere.
set(SHNG_CROSS_PROCESSOR armv7l)
set(SHNG_CROSS_NATIVE "^armv[78]l$")
set(SHNG_CROSS_TRIPLE arm-buildroot-linux-musleabihf)
set(SHNG_CROSS_CLANG armv7a-linux-musleabihf)
set(SHNG_CROSS_QEMU qemu-arm)
set(SHNG_CROSS_GCC_ROOT /opt/armv7-eabihf--musl)
# Bootlin's GCC defaults to A32; armhf distributions build theirs for Thumb-2, as the tests expect.
set(SHNG_CROSS_GCC_FLAGS -mthumb)
include(${CMAKE_CURRENT_LIST_DIR}/linux-cross.cmake)
