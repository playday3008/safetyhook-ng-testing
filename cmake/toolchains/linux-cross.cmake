# Included by the linux-arm64, linux-rv64, linux-arm32, linux-rv64-musl and linux-arm32-musl
# toolchain files, which set:
#   SHNG_CROSS_PROCESSOR  CMAKE_SYSTEM_PROCESSOR of the target
#   SHNG_CROSS_NATIVE     regex for a host processor that runs the target's code natively
#   SHNG_CROSS_TRIPLE     triple of the GNU cross toolchain, and the prefix of the GCC driver
#                         the presets name
#   SHNG_CROSS_CLANG      clang's --target for the same ABI
#   SHNG_CROSS_GCC_ROOT   optional: the root of a self-contained GCC toolchain, such as one of
#                         Bootlin's, with its sysroot in <root>/<triple>/sysroot
#   SHNG_CROSS_GCC_FLAGS  optional: flags for that toolchain's GCC
#   SHNG_CROSS_CLANG_FLAGS optional: flags for Clang with that toolchain, such as an -march
#                         older than Clang's default for the triple
# On a native host this does nothing. Elsewhere the build cross-compiles, against the sysroot of
# Debian's and Ubuntu's cross packages (g++-<version>-<triple>), /usr/<triple>, or that of the
# toolchain in SHNG_CROSS_GCC_ROOT; the tests run in a guest (tools/linux-vm.sh).
if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "${SHNG_CROSS_NATIVE}")
    return()
endif()

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR ${SHNG_CROSS_PROCESSOR})

# The GCC presets name the triple-prefixed driver; Clang takes the target instead.
set(CMAKE_C_COMPILER_TARGET ${SHNG_CROSS_CLANG})
set(CMAKE_CXX_COMPILER_TARGET ${SHNG_CROSS_CLANG})

if(SHNG_CROSS_GCC_ROOT)
    set(shng_sysroot ${SHNG_CROSS_GCC_ROOT}/${SHNG_CROSS_TRIPLE}/sysroot)
    set(CMAKE_SYSROOT ${shng_sysroot})
    # Clang finds no GCC installation under a vendor triple it does not know, so it is named.
    file(GLOB shng_gcc_install_dir LIST_DIRECTORIES true
        ${SHNG_CROSS_GCC_ROOT}/lib/gcc/${SHNG_CROSS_TRIPLE}/*)
    if(CMAKE_C_COMPILER MATCHES "clang")
        set(shng_clang_flags "--gcc-install-dir=${shng_gcc_install_dir} ${SHNG_CROSS_CLANG_FLAGS}")
        set(CMAKE_C_FLAGS_INIT "${shng_clang_flags}")
        set(CMAKE_CXX_FLAGS_INIT "${shng_clang_flags}")
        set(CMAKE_ASM_FLAGS_INIT "${shng_clang_flags}")
    else()
        set(CMAKE_C_FLAGS_INIT "${SHNG_CROSS_GCC_FLAGS}")
        set(CMAKE_CXX_FLAGS_INIT "${SHNG_CROSS_GCC_FLAGS}")
    endif()
else()
    set(shng_sysroot /usr/${SHNG_CROSS_TRIPLE})
endif()

set(CMAKE_FIND_ROOT_PATH ${shng_sysroot})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
