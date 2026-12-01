# FreeBSD 15.1 on ARM32 (armv7, hard float), cross-built with the host clang and lld. The sysroot
# holds the headers of the arm64 release's base.txz, with the arm machine headers it ships for
# 32-bit builds as <machine/...>, and the armv7 libraries and crt objects of its lib32.txz.
# tools/freebsd-vm.sh assembles it into the default location below; SHNG_FREEBSD_ARM32_SYSROOT
# names another.
set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR armv7)

if(DEFINED ENV{XDG_CACHE_HOME} AND NOT "$ENV{XDG_CACHE_HOME}" STREQUAL "")
    set(_shng_cache "$ENV{XDG_CACHE_HOME}")
else()
    set(_shng_cache "$ENV{HOME}/.cache")
endif()
set(SHNG_FREEBSD_ARM32_SYSROOT
    "${_shng_cache}/safetyhook-ng/freebsd/sysroot-armv7-15.1-RELEASE"
    CACHE PATH "FreeBSD 15.1 armv7 sysroot")
# try_compile projects read this file again and need the same sysroot.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES SHNG_FREEBSD_ARM32_SYSROOT)

if(NOT EXISTS "${SHNG_FREEBSD_ARM32_SYSROOT}/usr/include/machine/sysarch.h")
    message(FATAL_ERROR "No FreeBSD armv7 sysroot at ${SHNG_FREEBSD_ARM32_SYSROOT}. Run "
        "tools/freebsd-vm.sh armv7 --sysroot, which assembles it, or set "
        "SHNG_FREEBSD_ARM32_SYSROOT.")
endif()

set(CMAKE_SYSROOT "${SHNG_FREEBSD_ARM32_SYSROOT}")
set(_shng_target armv7-unknown-freebsd15.1-gnueabihf)
set(CMAKE_C_COMPILER_TARGET   ${_shng_target})
set(CMAKE_CXX_COMPILER_TARGET ${_shng_target})
set(CMAKE_ASM_COMPILER_TARGET ${_shng_target})
# The FreeBSD driver would otherwise run the host's "ld", which cannot link for this target.
set(CMAKE_EXE_LINKER_FLAGS_INIT    "-fuse-ld=lld")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=lld")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=lld")

set(CMAKE_FIND_ROOT_PATH "${SHNG_FREEBSD_ARM32_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
