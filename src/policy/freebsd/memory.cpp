#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>
#include <sys/syscall.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "policy/freebsd/procfs_mem.hpp"
#include "policy/posix/mem_fd.hpp"
#include "policy/posix/mprotect_core.hpp"

namespace shng::detail::mprotect_core {
    auto kept_prot_at(std::uintptr_t /*address*/, os::access /*prot*/)
        -> std::expected<kept_prot, error> {
        // FreeBSD has no protection bit beyond read, write and execute for mprotect to drop.
        return kept_prot {.bits = 0, .end = ~std::uintptr_t {0}};
    }
} // namespace shng::detail::mprotect_core

namespace shng::detail::procfs_mem {
    namespace {
        constinit path_override *g_override = nullptr;
    } // namespace

    path_override::path_override(const char *path) : path_(path) {
        g_override = this;
    }

    path_override::~path_override() {
        g_override = nullptr;
    }

    auto path_override::active() -> path_override * {
        return g_override;
    }

    auto path_override::get() -> std::expected<int, error> {
        return cache_.get(std::span<const char *const> {&path_, 1});
    }
} // namespace shng::detail::procfs_mem

namespace shng::memory {
    namespace {
        auto raw_mprotect(std::uintptr_t address, std::size_t size, int prot) -> int {
            static_assert(SYS_mprotect == 74);
            // The asm statements below modify these, which the check does not see.
            // NOLINTBEGIN(misc-const-correctness)
            std::uintptr_t ret    = SYS_mprotect;
            bool           failed = false;
            // NOLINTEND(misc-const-correctness)
#ifdef SHNG_ARCH_X64
            // The kernel hands back a second result in rdx, so it is an output as well, and its
            // sysret path zeroes r8, r9 and r10, which Linux preserves.
            auto rdx = static_cast<std::uintptr_t>(prot);
            __asm__ __volatile__("syscall"
                                 : "+a"(ret), "+d"(rdx), "=@ccc"(failed)
                                 : "D"(address), "S"(size)
                                 : "rcx", "r8", "r9", "r10", "r11", "memory");
#elifdef SHNG_ARCH_X86
            // The kernel reads the arguments from one word above the stack pointer, where a
            // libc stub's return address sits, and hands back a second result in edx. lea moves
            // the stack pointer back without touching the carry flag.
            __asm__ __volatile__("pushl %[prot]\n\t"
                                 "pushl %[size]\n\t"
                                 "pushl %[addr]\n\t"
                                 "pushl $0\n\t"
                                 "int $0x80\n\t"
                                 "leal 16(%%esp), %%esp"
                                 : "+a"(ret), "=@ccc"(failed)
                                 : [addr] "r"(address), [size] "r"(size), [prot] "r"(prot)
                                 : "edx", "memory");
#elifdef SHNG_ARCH_ARM64
            // The number travels in x8 and the arguments in x0-x2. The kernel restores every
            // register from the trap frame but writes a second result into x1, so x1 is an
            // output as well. Explicit register variables pin the operands; they stay plain,
            // non-const locals.
            // NOLINTBEGIN(misc-const-correctness)
            register std::uintptr_t nr __asm__("x8") = ret;
            register std::uintptr_t x0 __asm__("x0") = address;
            register std::size_t    x1 __asm__("x1") = size;
            register std::intptr_t  x2 __asm__("x2") = prot;
            // NOLINTEND(misc-const-correctness)
            __asm__ __volatile__("svc #0"
                                 : "+r"(x0), "+r"(x1), "=@cccs"(failed)
                                 : "r"(nr), "r"(x2)
                                 : "memory");
            ret = x0;
#elifdef SHNG_ARCH_RV64
            // cpu_fetch_syscall_args (sys/riscv/riscv/trap.c) takes the number from t0 and the
            // arguments from a0-a2. cpu_set_syscall_retval (vm_machdep.c) writes a0 and a1 and
            // clears t0 on success, or writes the errno to a0 and sets t0 to 1 on failure, and
            // load_registers (exception.S) restores every other register from the trap frame.
            // So t0, a0 and a1 are the outputs and nothing else is clobbered.
            // NOLINTBEGIN(misc-const-correctness)
            register std::uintptr_t t0 __asm__("t0") = ret;
            register std::uintptr_t a0 __asm__("a0") = address;
            register std::size_t    a1 __asm__("a1") = size;
            register std::intptr_t  a2 __asm__("a2") = prot;
            // NOLINTEND(misc-const-correctness)
            __asm__ __volatile__("ecall" : "+r"(t0), "+r"(a0), "+r"(a1) : "r"(a2) : "memory");
            failed = t0 != 0;
            ret    = a0;
#elifdef SHNG_ARCH_ARM32
            // The native arm kernel and the freebsd32 layer of an arm64 kernel agree. The number
            // travels in r7 and the arguments in r0-r3 (cpu_fetch_syscall_args in
            // sys/arm/arm/syscall.c; freebsd32_fetch_syscall_args in
            // sys/arm64/arm64/elf32_machdep.c, where x0-x14 hold r0-r14). On success the kernel
            // writes r0 and r1 and clears the carry flag in the saved PSR; on failure it writes
            // the errno to r0 and sets the carry flag (cpu_set_syscall_retval in
            // sys/arm/arm/vm_machdep.c; freebsd32_set_syscall_retval). Every other register comes
            // back from the trap frame: PUSHFRAME and PULLFRAME around swi_entry
            // (sys/arm/arm/exception.S), save_registers and restore_registers around
            // handle_el0_sync (sys/arm64/arm64/exception.S). The arm64 svc_handler (trap.c)
            // raises SIGILL for an svc whose immediate is not 0. So r0, r1 and the flags are the
            // outputs. r7 is the frame pointer in Thumb code, so it is parked in r12 around the
            // trap instead of being named as an operand. clang has no flag outputs on ARM32,
            // so adc reads the carry flag into a register.
            // NOLINTBEGIN(misc-const-correctness)
            register std::uintptr_t r0 __asm__("r0") = address;
            register std::size_t    r1 __asm__("r1") = size;
            register std::intptr_t  r2 __asm__("r2") = prot;
            std::uintptr_t          carry            = 0;
            // NOLINTEND(misc-const-correctness)
            __asm__ __volatile__("mov r12, r7\n\t"
                                 "mov r7, %[nr]\n\t"
                                 "svc #0\n\t"
                                 "mov r7, r12\n\t"
                                 "mov %[carry], #0\n\t"
                                 "adc %[carry], %[carry], #0"
                                 : "+r"(r0), "+r"(r1), [carry] "=&r"(carry)
                                 : [nr] "r"(ret), "r"(r2)
                                 : "r12", "cc", "memory");
            failed = carry != 0;
            ret    = r0;
#else
#    error "safetyhook-ng: no raw mprotect system call for this architecture"
#endif
            // On failure the error flag (the carry flag, or t0 on RV64) is set and the result
            // register holds a positive errno.
            return failed ? static_cast<int>(ret) : 0;
        }

        constexpr std::array<const char *, 1> k_mem_paths {"/proc/curproc/mem"};
        constinit shng::detail::mem_fd::cache g_mem;

        auto mem_descriptor() -> std::expected<int, error> {
            if (auto *o = shng::detail::procfs_mem::path_override::active()) {
                return o->get();
            }
            return g_mem.get(k_mem_paths);
        }
    } // namespace

    void freebsd_raw_syscall::prepare() {
        static_cast<void>(os::info());
    }

    void freebsd_procfs_mem::prepare() {
        static_cast<void>(os::info());
        [[maybe_unused]] const auto warmed = mem_descriptor();
    }

    auto freebsd_raw_syscall::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return shng::detail::mprotect_core::protect_with<&raw_mprotect>(address, size, prot);
    }

    void freebsd_raw_syscall::restore(const restore_token &token) {
        shng::detail::mprotect_core::restore_with<&raw_mprotect>(token);
    }

    auto freebsd_raw_syscall::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return shng::detail::mprotect_core::write_with<&raw_mprotect>(address, bytes);
    }

    auto freebsd_procfs_mem::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return posix_mprotect::protect(address, size, prot);
    }

    void freebsd_procfs_mem::restore(const restore_token &token) {
        posix_mprotect::restore(token);
    }

    auto freebsd_procfs_mem::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        if (bytes.empty()) {
            return {};
        }
        auto fd = mem_descriptor();
        if (!fd) {
            return std::unexpected(fd.error());
        }
        return shng::detail::mem_fd::write(*fd, address, bytes);
    }
} // namespace shng::memory
