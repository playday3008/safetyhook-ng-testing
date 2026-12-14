#pragma once

#include <csignal>
#include <cstdint>

#include <array>
#include <sys/syscall.h>

#include <shng/config.hpp>

/// System calls issued straight to the kernel, for the breakpoint trap handler's hit path: a
/// breakpoint hook on libc's syscall() or pthread_sigmask() would otherwise trap inside the
/// handler that runs it, without end. Async-signal-safe; errno is never touched.
namespace shng::detail::linux_sys {
    /// Issues system call `nr` with up to four arguments; returns the kernel's result, -errno in
    /// [-4095, -1] on failure. The registers each architecture uses and preserves are those
    /// raw_mprotect in policy/linux/memory.cpp documents.
    inline auto call(long           nr, // NOLINT(google-runtime-int): the kernel's number type.
                     std::uintptr_t a0 = 0,
                     std::uintptr_t a1 = 0,
                     std::uintptr_t a2 = 0,
                     std::uintptr_t a3 = 0) -> std::intptr_t {
#ifdef SHNG_ARCH_X64
        // The asm statements below modify these, which the check does not see.
        // NOLINTBEGIN(misc-const-correctness)
        std::intptr_t           ret                = nr;
        register std::uintptr_t r10 __asm__("r10") = a3;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("syscall"
                             : "+a"(ret)
                             : "D"(a0), "S"(a1), "d"(a2), "r"(r10)
                             : "rcx", "r11", "memory");
        return ret;
#elifdef SHNG_ARCH_X86
        // ebx may hold the PIC base, so the first argument travels in edi and is swapped into
        // ebx only around the trap.
        std::intptr_t ret = nr; // NOLINT(misc-const-correctness)
        __asm__ __volatile__("xchgl %%ebx, %%edi\n\t"
                             "int $0x80\n\t"
                             "xchgl %%ebx, %%edi"
                             : "+a"(ret)
                             : "D"(a0), "c"(a1), "d"(a2), "S"(a3)
                             : "memory");
        return ret;
#elifdef SHNG_ARCH_ARM64
        // NOLINTBEGIN(misc-const-correctness)
        register std::intptr_t  x8 __asm__("x8") = nr;
        register std::uintptr_t x0 __asm__("x0") = a0;
        register std::uintptr_t x1 __asm__("x1") = a1;
        register std::uintptr_t x2 __asm__("x2") = a2;
        register std::uintptr_t x3 __asm__("x3") = a3;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
        return static_cast<std::intptr_t>(x0);
#elifdef SHNG_ARCH_RV64
        // NOLINTBEGIN(misc-const-correctness)
        register std::intptr_t  a7 __asm__("a7") = nr;
        register std::uintptr_t r0 __asm__("a0") = a0;
        register std::uintptr_t r1 __asm__("a1") = a1;
        register std::uintptr_t r2 __asm__("a2") = a2;
        register std::uintptr_t r3 __asm__("a3") = a3;
        // NOLINTEND(misc-const-correctness)
#    ifdef __riscv_vector
        __asm__ __volatile__("ecall"
                             : "+r"(r0)
                             : "r"(a7), "r"(r1), "r"(r2), "r"(r3)
                             : "memory",
                               "vl",
                               "vtype",
                               "v0",
                               "v1",
                               "v2",
                               "v3",
                               "v4",
                               "v5",
                               "v6",
                               "v7",
                               "v8",
                               "v9",
                               "v10",
                               "v11",
                               "v12",
                               "v13",
                               "v14",
                               "v15",
                               "v16",
                               "v17",
                               "v18",
                               "v19",
                               "v20",
                               "v21",
                               "v22",
                               "v23",
                               "v24",
                               "v25",
                               "v26",
                               "v27",
                               "v28",
                               "v29",
                               "v30",
                               "v31");
#    else
        __asm__ __volatile__("ecall" : "+r"(r0) : "r"(a7), "r"(r1), "r"(r2), "r"(r3) : "memory");
#    endif
        return static_cast<std::intptr_t>(r0);
#elifdef SHNG_ARCH_ARM32
        // r7 is the frame pointer in Thumb code, so it is parked in r12 around the trap instead
        // of being named as an operand.
        // NOLINTBEGIN(misc-const-correctness)
        register std::uintptr_t r0 __asm__("r0") = a0;
        register std::uintptr_t r1 __asm__("r1") = a1;
        register std::uintptr_t r2 __asm__("r2") = a2;
        register std::uintptr_t r3 __asm__("r3") = a3;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("mov r12, r7\n\t"
                             "mov r7, %[nr]\n\t"
                             "svc #0\n\t"
                             "mov r7, r12"
                             : "+r"(r0)
                             : [nr] "r"(nr), "r"(r1), "r"(r2), "r"(r3)
                             : "r12", "memory");
        return static_cast<std::intptr_t>(r0);
#else
#    error "safetyhook-ng: no raw system call for this architecture"
#endif
    }

    /// call() with six arguments.
    inline auto call6(long           nr, // NOLINT(google-runtime-int): the kernel's number type.
                      std::uintptr_t a0,
                      std::uintptr_t a1,
                      std::uintptr_t a2,
                      std::uintptr_t a3,
                      std::uintptr_t a4,
                      std::uintptr_t a5) -> std::intptr_t {
#ifdef SHNG_ARCH_X64
        // NOLINTBEGIN(misc-const-correctness)
        std::intptr_t           ret                = nr;
        register std::uintptr_t r10 __asm__("r10") = a3;
        register std::uintptr_t r8 __asm__("r8")   = a4;
        register std::uintptr_t r9 __asm__("r9")   = a5;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("syscall"
                             : "+a"(ret)
                             : "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                             : "rcx", "r11", "memory");
        return ret;
#elifdef SHNG_ARCH_X86
        // ebx may hold the PIC base and ebp the frame pointer, so the arguments that go there,
        // and the one in edi, travel in memory and are loaded only around the trap.
        const std::array<std::uintptr_t, 3> rest {a0, a4, a5};
        // NOLINTBEGIN(misc-const-correctness)
        std::intptr_t         ret = nr;
        const std::uintptr_t *p   = rest.data();
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("pushl %%ebp\n\t"
                             "pushl %%ebx\n\t"
                             "movl 0(%%edi), %%ebx\n\t"
                             "movl 8(%%edi), %%ebp\n\t"
                             "movl 4(%%edi), %%edi\n\t"
                             "int $0x80\n\t"
                             "popl %%ebx\n\t"
                             "popl %%ebp"
                             : "+a"(ret), "+D"(p)
                             : "c"(a1), "d"(a2), "S"(a3)
                             : "memory");
        return ret;
#elifdef SHNG_ARCH_ARM64
        // NOLINTBEGIN(misc-const-correctness)
        register std::intptr_t  x8 __asm__("x8") = nr;
        register std::uintptr_t x0 __asm__("x0") = a0;
        register std::uintptr_t x1 __asm__("x1") = a1;
        register std::uintptr_t x2 __asm__("x2") = a2;
        register std::uintptr_t x3 __asm__("x3") = a3;
        register std::uintptr_t x4 __asm__("x4") = a4;
        register std::uintptr_t x5 __asm__("x5") = a5;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("svc #0"
                             : "+r"(x0)
                             : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                             : "memory");
        return static_cast<std::intptr_t>(x0);
#elifdef SHNG_ARCH_RV64
        // NOLINTBEGIN(misc-const-correctness)
        register std::intptr_t  a7 __asm__("a7") = nr;
        register std::uintptr_t r0 __asm__("a0") = a0;
        register std::uintptr_t r1 __asm__("a1") = a1;
        register std::uintptr_t r2 __asm__("a2") = a2;
        register std::uintptr_t r3 __asm__("a3") = a3;
        register std::uintptr_t r4 __asm__("a4") = a4;
        register std::uintptr_t r5 __asm__("a5") = a5;
        // NOLINTEND(misc-const-correctness)
#    ifdef __riscv_vector
        __asm__ __volatile__("ecall"
                             : "+r"(r0)
                             : "r"(a7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                             : "memory",
                               "vl",
                               "vtype",
                               "v0",
                               "v1",
                               "v2",
                               "v3",
                               "v4",
                               "v5",
                               "v6",
                               "v7",
                               "v8",
                               "v9",
                               "v10",
                               "v11",
                               "v12",
                               "v13",
                               "v14",
                               "v15",
                               "v16",
                               "v17",
                               "v18",
                               "v19",
                               "v20",
                               "v21",
                               "v22",
                               "v23",
                               "v24",
                               "v25",
                               "v26",
                               "v27",
                               "v28",
                               "v29",
                               "v30",
                               "v31");
#    else
        __asm__ __volatile__("ecall"
                             : "+r"(r0)
                             : "r"(a7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                             : "memory");
#    endif
        return static_cast<std::intptr_t>(r0);
#elifdef SHNG_ARCH_ARM32
        // r7 is parked in r12 around the trap, as in call().
        // NOLINTBEGIN(misc-const-correctness)
        register std::uintptr_t r0 __asm__("r0") = a0;
        register std::uintptr_t r1 __asm__("r1") = a1;
        register std::uintptr_t r2 __asm__("r2") = a2;
        register std::uintptr_t r3 __asm__("r3") = a3;
        register std::uintptr_t r4 __asm__("r4") = a4;
        register std::uintptr_t r5 __asm__("r5") = a5;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("mov r12, r7\n\t"
                             "mov r7, %[nr]\n\t"
                             "svc #0\n\t"
                             "mov r7, r12"
                             : "+r"(r0)
                             : [nr] "r"(nr), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                             : "r12", "memory");
        return static_cast<std::intptr_t>(r0);
#else
#    error "safetyhook-ng: no raw system call for this architecture"
#endif
    }

    /// The calling thread's id.
    inline auto gettid() -> std::uint32_t {
        return static_cast<std::uint32_t>(call(SYS_gettid));
    }

    /// Blocks every signal on the calling thread (the kernel leaves SIGKILL and SIGSTOP alone).
    inline void block_all_signals() {
        // The kernel's sigset: 64 bits on every architecture here.
        const std::uint64_t all = ~std::uint64_t {0};
        call(SYS_rt_sigprocmask, SIG_BLOCK, reinterpret_cast<std::uintptr_t>(&all), 0, sizeof(all));
    }
} // namespace shng::detail::linux_sys
