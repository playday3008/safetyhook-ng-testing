#pragma once

// ARM64EC defines _M_X64 as well, and would otherwise be taken for x64.
#ifdef _M_ARM64EC
#    error "safetyhook-ng: ARM64EC is not supported"
#endif

#if defined(_M_X64) || defined(__x86_64__)
#    define SHNG_ARCH_X64
#elif defined(_M_IX86) || defined(__i386__)
#    define SHNG_ARCH_X86
#elif defined(_M_ARM64) || defined(__aarch64__)
#    define SHNG_ARCH_ARM64
#elifdef __arm__
#    define SHNG_ARCH_ARM32
#elif defined(__riscv) && __riscv_xlen == 64
#    define SHNG_ARCH_RV64
#else
#    error "safetyhook-ng: unsupported architecture"
#endif

#ifdef _WIN32
#    define SHNG_OS_WINDOWS
#elifdef __linux__
#    define SHNG_OS_LINUX
#elifdef __FreeBSD__
#    define SHNG_OS_FREEBSD
#else
#    error "safetyhook-ng: unsupported operating system"
#endif

#if !(defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || \
      defined(SHNG_ARCH_RV64)) ||                                                     \
    !(defined(SHNG_OS_WINDOWS) || defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD))
#    error "safetyhook-ng: supports x86, x64, ARM64 and RV64 on Windows, Linux and FreeBSD only"
#endif

#if defined(SHNG_ARCH_RV64) && defined(SHNG_OS_WINDOWS)
#    error "safetyhook-ng: RV64 is supported on Linux and FreeBSD only"
#endif

// The mid-hook stub saves the f registers as doubles and the context holds them as such.
#if defined(SHNG_ARCH_RV64) && (!defined(__riscv_flen) || __riscv_flen < 64)
#    error "safetyhook-ng: RV64 needs the D extension (RV64GC, LP64D)"
#endif

#ifdef SHNG_SHARED
#    ifdef SHNG_OS_WINDOWS
#        ifdef SHNG_BUILDING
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

/// Calling convention the mid-hook stub calls its callback with: cdecl on x86, so a build whose
/// default convention differs (/Gz, /Gr, /Gv, -mregparm) still matches the stub. Empty on x64.
#ifdef SHNG_ARCH_X86
#    ifdef _MSC_VER
#        define SHNG_MID_CC __cdecl
#    else
#        define SHNG_MID_CC __attribute__((cdecl))
#    endif
#else
#    define SHNG_MID_CC
#endif
