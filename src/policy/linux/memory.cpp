#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <expected>
#include <span>
#include <sys/mman.h>
#include <sys/syscall.h>

#include <shng/error.hpp>
#include <shng/os.hpp>
#include <shng/policy/memory.hpp>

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
            static_assert(SYS_mprotect == 226);
            // The number travels in a7, the arguments in a0-a2, and the result comes back in a0.
            // Every other integer register survives: handle_exception in
            // arch/riscv/kernel/entry.S stores x1, x3, x5 and x6-x31 (save_from_x6_to_x31) plus
            // sp and tp into pt_regs, and ret_from_exception loads all of them back before sret;
            // do_trap_ecall_u (arch/riscv/kernel/traps.c) changes only epc and a0 in between.
            // The f-registers and fcsr are not touched on this path. The vector state is: with
            // the V extension in use, do_trap_ecall_u calls riscv_v_vstate_discard, which sets
            // v0-v31 to all ones and vtype to vill (Linux 7.0).
            // NOLINTBEGIN(misc-const-correctness)
            register std::intptr_t  nr __asm__("a7") = SYS_mprotect;
            register std::uintptr_t a0 __asm__("a0") = address;
            register std::size_t    a1 __asm__("a1") = size;
            register std::intptr_t  a2 __asm__("a2") = prot;
            // NOLINTEND(misc-const-correctness)
#    ifdef __riscv_vector
            __asm__ __volatile__("ecall"
                                 : "+r"(a0)
                                 : "r"(nr), "r"(a1), "r"(a2)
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
            __asm__ __volatile__("ecall" : "+r"(a0) : "r"(nr), "r"(a1), "r"(a2) : "memory");
#    endif
            const auto ret = static_cast<std::intptr_t>(a0);
#elifdef SHNG_ARCH_ARM32
            static_assert(SYS_mprotect == 125);
            // The EABI number travels in r7, the arguments in r0-r2 and the result comes back
            // in r0; the kernel preserves every other register and the flags. On an ARM kernel,
            // vector_swi (arch/arm/kernel/entry-common.S) stores r0-r12, sp, lr, pc and cpsr
            // in pt_regs, and both returns go through restore_user_regs (entry-header.S): the
            // fast one reloads r1-lr and cpsr from there with r0 holding the result, the slow
            // one stores r0 into pt_regs first and reloads r0-lr. On an arm64 kernel, the
            // compat svc saves and restores x0-x30, which hold r0-r14, in kernel_entry and
            // kernel_exit (arch/arm64/kernel/entry.S), and invoke_syscall (syscall.c) writes
            // only regs[0]. Checked against Linux 6.12. r7 is the frame pointer in Thumb code,
            // so it is parked in r12 around the trap instead of being named as an operand.
            // NOLINTBEGIN(misc-const-correctness)
            register std::uintptr_t r0 __asm__("r0") = address;
            register std::size_t    r1 __asm__("r1") = size;
            register std::intptr_t  r2 __asm__("r2") = prot;
            // NOLINTEND(misc-const-correctness)
            __asm__ __volatile__("mov r12, r7\n\t"
                                 "mov r7, %[nr]\n\t"
                                 "svc #0\n\t"
                                 "mov r7, r12"
                                 : "+r"(r0)
                                 : [nr] "r"(SYS_mprotect), "r"(r1), "r"(r2)
                                 : "r12", "memory");
            const auto ret = static_cast<std::intptr_t>(r0);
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
        constexpr std::array<const char *, 2> k_mem_paths {
            "/proc/thread-self/mem",
            "/proc/self/mem",
        };
        constinit shng::detail::mem_fd::cache g_mem;

        /// Whether a write through the memory file may ignore page protection (FOLL_FORCE).
        /// CONFIG_PROC_MEM_FORCE_PTRACE and CONFIG_PROC_MEM_NO_FORCE refuse it with EIO.
        enum class mem_force : std::uint8_t { unknown, allowed, refused };
        constinit std::atomic<mem_force> g_force {mem_force::unknown};

        /// Writes one byte through `fd` to a private read-only page of its own, once per
        /// process. A probe that fails for another reason leaves the answer unknown, and the
        /// next call probes again.
        auto forced_writes(int fd) -> mem_force {
            const auto known = g_force.load(std::memory_order_relaxed);
            if (known != mem_force::unknown) {
                return known;
            }
            const std::size_t page  = os::info().page_size;
            const auto        probe = os::allocate(page, os::access::read);
            if (!probe) {
                return mem_force::unknown;
            }
            constexpr std::array<std::uint8_t, 1> k_zero {};
            const auto written = shng::detail::mem_fd::write(fd, *probe, k_zero);
            os::free(*probe, page);
            auto found = mem_force::unknown;
            if (written) {
                found = mem_force::allowed;
            } else if (written.error().os_code == EIO) {
                found = mem_force::refused;
            }
            if (found != mem_force::unknown) {
                g_force.store(found, std::memory_order_relaxed);
            }
            return found;
        }
    } // namespace

    void linux_raw_syscall::prepare() {
        static_cast<void>(os::info());
    }

    void linux_proc_self_mem::prepare() {
        static_cast<void>(os::info());
        if (const auto fd = g_mem.get(k_mem_paths)) {
            static_cast<void>(forced_writes(*fd));
        }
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
        auto written = shng::detail::mem_fd::write(*fd, address, bytes);
        // Only prepare() probes, as write() may run while threads are frozen.
        if (!written && written.error().os_code == EIO &&
            g_force.load(std::memory_order_relaxed) == mem_force::refused) {
            // Every kernel refuses an unmapped page, and a page no forced write reaches, with
            // EIO too.
            const auto at        = written.error().address;
            const auto region    = os::query(at);
            const auto cow_space = shng::detail::maps::private_memory(at);
            if (region && !region->free && !os::has(region->prot, os::access::write) && cow_space &&
                *cow_space) {
                return make_error(errc::not_supported, at, EIO);
            }
        }
        return written;
    }
} // namespace shng::memory
