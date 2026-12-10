# Included by the linux-arm64, linux-rv64 and linux-arm32 toolchain files, which set:
#   SHNG_CROSS_PROCESSOR  CMAKE_SYSTEM_PROCESSOR of the target
#   SHNG_CROSS_NATIVE     regex for a host processor that runs the target's code natively
#   SHNG_CROSS_TRIPLE     triple of the GNU cross toolchain, whose sysroot is /usr/<triple>,
#                         and the prefix of the GCC driver the presets name
#   SHNG_CROSS_CLANG      clang's --target for the same ABI
#   SHNG_CROSS_QEMU       the qemu-user binary that runs the target's code
# On a native host this does nothing. Elsewhere the build cross-compiles, against the sysroot
# of Debian's and Ubuntu's cross packages (g++-<version>-<triple>), and runs under qemu-user.
if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "${SHNG_CROSS_NATIVE}")
    return()
endif()

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR ${SHNG_CROSS_PROCESSOR})

# The GCC presets name the triple-prefixed driver; Clang takes the target instead.
set(CMAKE_C_COMPILER_TARGET ${SHNG_CROSS_CLANG})
set(CMAKE_CXX_COMPILER_TARGET ${SHNG_CROSS_CLANG})

set(CMAKE_FIND_ROOT_PATH /usr/${SHNG_CROSS_TRIPLE})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# The processes a test starts run through binfmt_misc, which needs QEMU_LD_PREFIX as well to
# find the target's dynamic loader. SHNG_TEST_UNDER_QEMU is read by the tests.
set(CMAKE_CROSSCOMPILING_EMULATOR
    env QEMU_LD_PREFIX=/usr/${SHNG_CROSS_TRIPLE} SHNG_TEST_UNDER_QEMU=1 ${SHNG_CROSS_QEMU})
