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
      defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)) ||                         \
    !(defined(SHNG_OS_WINDOWS) || defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD))
#    error \
        "safetyhook-ng: supports x86, x64, ARM64, ARM32 and RV64 on Windows, Linux and FreeBSD only"
#endif

#if defined(SHNG_ARCH_ARM32) && defined(SHNG_OS_WINDOWS)
#    error "safetyhook-ng: ARM32 is supported on Linux and FreeBSD only"
#endif

// The mid-hook stub saves the VFP registers, the code assumes the Thumb-2 and A32 encodings of
// ARMv7, and the context fields and the stub are little-endian.
#if defined(SHNG_ARCH_ARM32) && (!defined(__ARM_ARCH) || __ARM_ARCH < 7 || \
                                 !defined(__ARM_ARCH_PROFILE) || __ARM_ARCH_PROFILE != 'A')
#    error "safetyhook-ng: ARM32 needs ARMv7-A or later"
#endif

#if defined(SHNG_ARCH_ARM32) && !defined(__ARM_PCS_VFP)
#    error "safetyhook-ng: ARM32 needs the hard-float ABI (armhf)"
#endif

#if defined(SHNG_ARCH_ARM32) && \
    (!defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#    error "safetyhook-ng: ARM32 needs little-endian"
#endif

#if defined(SHNG_ARCH_RV64) && defined(SHNG_OS_WINDOWS)
#    error "safetyhook-ng: RV64 is supported on Linux and FreeBSD only"
#endif

// The mid-hook stub saves the f registers as doubles and the context holds them as such.
#if defined(SHNG_ARCH_RV64) && (!defined(__riscv_flen) || __riscv_flen < 64)
#    error "safetyhook-ng: RV64 needs the D extension (RV64GC, LP64D)"
#endif

// Whether breakpoint_kind::hardware exists: hardware breakpoint hooks are implemented on Linux
// x86, x64, ARM64 and ARM32 through perf_event_open, and on Windows x86 and x64 through the
// debug registers. Linux has no perf breakpoints on RV64, FreeBSD lets only a tracing process
// set debug registers, and Windows ARM64 has no implementation.
#if (defined(SHNG_OS_LINUX) && !defined(SHNG_ARCH_RV64)) || \
    (defined(SHNG_OS_WINDOWS) && (defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)))
#    define SHNG_HAS_HARDWARE_BREAKPOINTS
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
