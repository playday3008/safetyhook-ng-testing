set(CMAKE_SYSTEM_PROCESSOR ARM64)
set(TOOLCHAIN_ARCH arm64)
# wine on an x86 host cannot run ARM64 binaries, so the tests are built but never run.
set(MSVC_WINE_BUILD_ONLY ON)
include("${CMAKE_CURRENT_LIST_DIR}/msvc-wine-cl.cmake")
