#pragma once

#if defined(_M_X64) || defined(__x86_64__)
#    define SHNG_ARCH_X64
#elif defined(_M_IX86) || defined(__i386__)
#    define SHNG_ARCH_X86
#elif defined(_M_ARM64) || defined(__aarch64__)
#    define SHNG_ARCH_ARM64
#elif defined(__arm__)
#    define SHNG_ARCH_ARM32
#elif defined(__riscv) && __riscv_xlen == 64
#    define SHNG_ARCH_RV64
#else
#    error "safetyhook-ng: unsupported architecture"
#endif

#if defined(_WIN32)
#    define SHNG_OS_WINDOWS
#elif defined(__linux__)
#    define SHNG_OS_LINUX
#elif defined(__FreeBSD__)
#    define SHNG_OS_FREEBSD
#else
#    error "safetyhook-ng: unsupported operating system"
#endif

#if !(defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)) || \
    !(defined(SHNG_OS_WINDOWS) || defined(SHNG_OS_LINUX))
#    error "safetyhook-ng: step 1 supports x86 and x64 on Windows and Linux only"
#endif

#if defined(SHNG_SHARED)
#    if defined(SHNG_OS_WINDOWS)
#        if defined(SHNG_BUILDING)
#            define SHNG_API __declspec(dllexport)
#        else
#            define SHNG_API __declspec(dllimport)
#        endif
#    else
#        define SHNG_API __attribute__((visibility("default")))
#    endif
#else
#    define SHNG_API
#endif
