#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>
#include <sys/mman.h>
#include <sys/syscall.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "os/linux/maps.hpp"
#include "policy/posix/mem_fd.hpp"
#include "policy/posix/mprotect_core.hpp"

namespace shng::detail::mprotect_core {
    namespace {
#ifdef SHNG_ARCH_ARM64
#    ifdef PROT_BTI
        constexpr int k_prot_bti = PROT_BTI;
#    else
        // <asm/mman.h> on AArch64; older libc headers lack it.
        constexpr int k_prot_bti = 0x10;
#    endif
#else
        // No guard bit to keep elsewhere.
        constexpr int k_prot_bti = 0;
#endif
    } // namespace

    auto kept_prot_at(std::uintptr_t address, os::access prot) -> std::expected<kept_prot, error> {
        kept_prot out {.bits = 0, .end = ~std::uintptr_t {0}};
        // mprotect without PROT_BTI clears the guard, and /proc/self/maps does not show it.
        if (k_prot_bti != 0 && os::has(prot, os::access::execute)) {
            const auto g = maps::bti_guard(address);
            if (!g) {
                return std::unexpected(g.error());
            }
            out = {.bits = g->guarded ? k_prot_bti : 0, .end = g->end};
        }
        return out;
    }
} // namespace shng::detail::mprotect_core

namespace shng::memory {
    namespace {
        auto raw_mprotect(std::uintptr_t address, std::size_t size, int prot) -> int {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_X86)
            // The asm statements below modify `ret`, which the check does not see.
            // NOLINTNEXTLINE(misc-const-correctness)
            std::intptr_t ret = SYS_mprotect;
#    ifdef SHNG_ARCH_X64
            __asm__ __volatile__("syscall"
                                 : "+a"(ret)
                                 : "D"(address), "S"(size), "d"(static_cast<std::intptr_t>(prot))
                                 : "rcx", "r11", "memory");
#    else
            // ebx may hold the PIC base, so the first argument travels in edi and is swapped
            // into ebx only around the trap.
            __asm__ __volatile__("xchgl %%ebx, %%edi\n\t"
                                 "int $0x80\n\t"
                                 "xchgl %%ebx, %%edi"
                                 : "+a"(ret)
                                 : "D"(address), "c"(size), "d"(prot)
                                 : "memory");
#    endif
#elifdef SHNG_ARCH_ARM64
            static_assert(SYS_mprotect == 226);
            // The number travels in x8, the arguments in x0-x2, and the result comes back in x0.
            // Explicit register variables pin the operands; they stay plain, non-const locals.
            // NOLINTBEGIN(misc-const-correctness)
            register std::intptr_t  nr __asm__("x8") = SYS_mprotect;
            register std::uintptr_t x0 __asm__("x0") = address;
            register std::size_t    x1 __asm__("x1") = size;
            register std::intptr_t  x2 __asm__("x2") = prot;
            // NOLINTEND(misc-const-correctness)
            __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(nr), "r"(x1), "r"(x2) : "memory");
            const auto ret = static_cast<std::intptr_t>(x0);
#elifdef SHNG_ARCH_RV64
            // The RV64 raw system call arrives in a later step; fail as an unsupported call.
            static_cast<void>(address);
            static_cast<void>(size);
            static_cast<void>(prot);
            const std::intptr_t ret = -ENOSYS;
#else
#    error "safetyhook-ng: no raw mprotect system call for this architecture"
#endif
            // The kernel returns -errno in [-4095, -1].
            if (ret < 0 && ret >= -4095) {
                return static_cast<int>(-ret);
            }
            return 0;
        }

        // The descriptor holds the address space, not the opening thread, so it stays valid
        // after that thread exits. /proc/self/mem cannot be opened once the leader is a
        // zombie; kernels before 3.17 lack thread-self.
        constexpr std::array<const char *, 2> k_mem_paths {"/proc/thread-self/mem",
                                                           "/proc/self/mem"};
        constinit shng::detail::mem_fd::cache g_mem;
    } // namespace

    void linux_raw_syscall::prepare() {
        static_cast<void>(os::info());
    }

    void linux_proc_self_mem::prepare() {
        static_cast<void>(os::info());
        [[maybe_unused]] const auto warmed = g_mem.get(k_mem_paths);
    }

    auto linux_raw_syscall::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return shng::detail::mprotect_core::protect_with<&raw_mprotect>(address, size, prot);
    }

    void linux_raw_syscall::restore(const restore_token &token) {
        shng::detail::mprotect_core::restore_with<&raw_mprotect>(token);
    }

    auto linux_raw_syscall::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return shng::detail::mprotect_core::write_with<&raw_mprotect>(address, bytes);
    }

    auto linux_proc_self_mem::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return posix_mprotect::protect(address, size, prot);
    }

    void linux_proc_self_mem::restore(const restore_token &token) {
        posix_mprotect::restore(token);
    }

    auto linux_proc_self_mem::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        if (bytes.empty()) {
            return {};
        }
        auto fd = g_mem.get(k_mem_paths);
        if (!fd) {
            return std::unexpected(fd.error());
        }
        return shng::detail::mem_fd::write(*fd, address, bytes);
    }
} // namespace shng::memory
