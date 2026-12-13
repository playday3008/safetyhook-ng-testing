# Linux ARM32 (glibc, armhf): native on an ARMv7 host, cross-built elsewhere.
set(SHNG_CROSS_PROCESSOR armv7l)
set(SHNG_CROSS_NATIVE "^armv[78]l$")
set(SHNG_CROSS_TRIPLE arm-linux-gnueabihf)
set(SHNG_CROSS_CLANG armv7a-linux-gnueabihf)
include(${CMAKE_CURRENT_LIST_DIR}/linux-cross.cmake)
