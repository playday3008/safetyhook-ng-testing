# FreeBSD 15.1 on RV64, cross-built with the host clang and lld against a sysroot extracted from
# the release's base.txz. tools/freebsd-vm.sh fetches the sysroot into the default location below;
# SHNG_FREEBSD_RV64_SYSROOT names another.
set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR riscv64)

if(DEFINED ENV{XDG_CACHE_HOME} AND NOT "$ENV{XDG_CACHE_HOME}" STREQUAL "")
    set(_shng_cache "$ENV{XDG_CACHE_HOME}")
else()
    set(_shng_cache "$ENV{HOME}/.cache")
endif()
set(SHNG_FREEBSD_RV64_SYSROOT
    "${_shng_cache}/safetyhook-ng/freebsd/sysroot-riscv64-15.1-RELEASE"
    CACHE PATH "FreeBSD 15.1 riscv64 sysroot")
# try_compile projects read this file again and need the same sysroot.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES SHNG_FREEBSD_RV64_SYSROOT)

if(NOT EXISTS "${SHNG_FREEBSD_RV64_SYSROOT}/usr/include/stdlib.h")
    message(FATAL_ERROR "No FreeBSD riscv64 sysroot at ${SHNG_FREEBSD_RV64_SYSROOT}. Run "
        "tools/freebsd-vm.sh riscv64 <preset>, which fetches it, or set "
        "SHNG_FREEBSD_RV64_SYSROOT.")
endif()

set(CMAKE_SYSROOT "${SHNG_FREEBSD_RV64_SYSROOT}")
set(_shng_target riscv64-unknown-freebsd15.1)
set(CMAKE_C_COMPILER_TARGET   ${_shng_target})
set(CMAKE_CXX_COMPILER_TARGET ${_shng_target})
set(CMAKE_ASM_COMPILER_TARGET ${_shng_target})
# clang's default for a riscv64 triple can be newer than the RV64GC the FreeBSD guest's CPU
# implements.
set(CMAKE_C_FLAGS_INIT   "-march=rv64gc -mabi=lp64d")
set(CMAKE_CXX_FLAGS_INIT "-march=rv64gc -mabi=lp64d")
set(CMAKE_ASM_FLAGS_INIT "-march=rv64gc -mabi=lp64d")
# The FreeBSD driver would otherwise run the host's "ld", which cannot link for this target.
set(CMAKE_EXE_LINKER_FLAGS_INIT    "-fuse-ld=lld")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=lld")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=lld")

set(CMAKE_FIND_ROOT_PATH "${SHNG_FREEBSD_RV64_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
