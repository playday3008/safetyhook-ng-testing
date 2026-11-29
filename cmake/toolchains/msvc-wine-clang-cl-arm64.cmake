set(CMAKE_SYSTEM_PROCESSOR ARM64)
set(TOOLCHAIN_ARCH arm64)
set(CMAKE_C_COMPILER_TARGET   aarch64-pc-windows-msvc)
set(CMAKE_CXX_COMPILER_TARGET aarch64-pc-windows-msvc)
# wine on an x86 host cannot run ARM64 binaries, so the tests are built but never run.
set(MSVC_WINE_BUILD_ONLY ON)
include("${CMAKE_CURRENT_LIST_DIR}/msvc-wine-clang-cl.cmake")
