// /proc/self/mem offsets are addresses, which overflow a 32-bit off_t on i386 glibc.
#ifndef _FILE_OFFSET_BITS
// NOLINTNEXTLINE(bugprone-reserved-identifier,cppcoreguidelines-macro-usage)
#    define _FILE_OFFSET_BITS 64
#endif

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <atomic>
#include <expected>
#include <fcntl.h>
#include <span>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "os/posix/maps.hpp"

namespace shng::memory {
    namespace {
        static_assert(sizeof(off_t) >= sizeof(std::uintptr_t));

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

        /// Changes protection; returns 0 or an errno value.
        using mprotect_fn = int (*)(std::uintptr_t, std::size_t, int);

        auto libc_mprotect(std::uintptr_t address, std::size_t size, int prot) -> int {
            // The caller picks the protection, and a library that places code needs RWX at times.
            // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
            if (::mprotect(reinterpret_cast<void *>(address), size, prot) == 0) {
                return 0;
            }
            return errno;
        }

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
#else
#    error "safetyhook-ng: no raw mprotect system call for this architecture"
#endif
            // The kernel returns -errno in [-4095, -1].
            if (ret < 0 && ret >= -4095) {
                return static_cast<int>(-ret);
            }
            return 0;
        }

        template<mprotect_fn Mprotect>
        void restore_with(const restore_token &token) {
            for (std::uint8_t i = 0; i < token.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const auto &e = token.entries[i];
                Mprotect(e.base, e.size, static_cast<int>(e.native));
            }
        }

        /// Records each run of the range with its protection, then applies `prot` run by run.
        /// On AArch64 a run of executable pages with the BTI guard keeps PROT_BTI in both, since
        /// mprotect without it clears the guard and /proc/self/maps does not show it; such runs
        /// are split where the guard changes.
        template<mprotect_fn Mprotect>
        auto protect_with(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error> {
            const auto page  = os::info().page_size;
            const auto start = address & ~(page - 1);
            const auto end   = (address + size + page - 1) & ~(page - 1);

            restore_token token {};
            for (auto cur = start; cur < end;) {
                auto r = shng::detail::maps::find(cur);
                if (!r) {
                    return std::unexpected(r.error());
                }
                if (r->free) {
                    return make_error(errc::failed_to_protect, cur, ENOMEM);
                }
                if (token.count == token.entries.size()) {
                    return make_error(errc::failed_to_protect, cur);
                }
                auto run_end = std::min(r->base + r->size, end);
                int  native  = shng::detail::to_prot(r->prot);
                if (k_prot_bti != 0 && os::has(r->prot, os::access::execute)) {
                    const auto g = shng::detail::maps::bti_guard(cur);
                    if (!g) {
                        return std::unexpected(g.error());
                    }
                    run_end = std::min(run_end, g->end);
                    if (g->guarded) {
                        native |= k_prot_bti;
                    }
                }
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                token.entries[token.count++] = {
                    .base   = cur,
                    .size   = run_end - cur,
                    .native = static_cast<std::uint32_t>(native),
                };
                cur = run_end;
            }

            const int to = shng::detail::to_prot(prot);
            for (std::uint8_t i = 0; i < token.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const auto &e = token.entries[i];
                if (const int err =
                        Mprotect(e.base, e.size, to | (static_cast<int>(e.native) & k_prot_bti));
                    err != 0) {
                    // mprotect can fail partway, after earlier runs changed: put every run back.
                    restore_with<Mprotect>(token);
                    return make_error(errc::failed_to_protect,
                                      e.base,
                                      static_cast<std::uint32_t>(err));
                }
            }
            return token;
        }

        template<mprotect_fn Mprotect>
        auto write_with(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            if (bytes.empty()) {
                return {};
            }
            auto token =
                protect_with<Mprotect>(address,
                                       bytes.size(),
                                       os::access::read | os::access::write | os::access::execute);
            if (!token) {
                return std::unexpected(token.error());
            }
            std::memcpy(reinterpret_cast<void *>(address), bytes.data(), bytes.size());
            restore_with<Mprotect>(*token);
            os::flush_icache(address, bytes.size());
            return {};
        }

        // /proc/self/mem is bound to the process that opened it, so a forked child must not
        // write through its parent's descriptor. High half: owning pid; low half: descriptor;
        // zero: none yet.
        constinit std::atomic<std::uint64_t> g_mem {0};
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);

        auto mem_fd() -> std::expected<int, error> {
            const auto pid  = static_cast<std::uint32_t>(::getpid());
            auto       cur  = g_mem.load(std::memory_order_acquire);
            auto       mine = [&](std::uint64_t v) -> bool {
                return v != 0 && static_cast<std::uint32_t>(v >> 32) == pid;
            };
            if (mine(cur)) {
                return static_cast<int>(static_cast<std::uint32_t>(cur));
            }

            // The descriptor holds the address space, not the opening thread, so it stays valid
            // after that thread exits. /proc/self/mem cannot be opened once the leader is a
            // zombie; kernels before 3.17 lack thread-self.
            int fd = ::open("/proc/thread-self/mem", O_RDWR | O_CLOEXEC);
            if (fd < 0) {
                fd = ::open("/proc/self/mem", O_RDWR | O_CLOEXEC);
            }
            if (fd < 0) {
                return make_error(errc::failed_to_write, 0, static_cast<std::uint32_t>(errno));
            }
            const auto entry = (std::uint64_t {pid} << 32) | static_cast<std::uint32_t>(fd);
            for (;;) {
                if (mine(cur)) {
                    ::close(fd);
                    return static_cast<int>(static_cast<std::uint32_t>(cur));
                }
                if (g_mem.compare_exchange_weak(cur,
                                                entry,
                                                std::memory_order_acq_rel,
                                                std::memory_order_acquire)) {
                    if (cur != 0) {
                        // Inherited from the parent and unusable here.
                        ::close(static_cast<int>(static_cast<std::uint32_t>(cur)));
                    }
                    return fd;
                }
            }
        }
    } // namespace

    void posix_mprotect::prepare() {
        // info() is a function-local static: its first call may take the guard lock.
        static_cast<void>(os::info());
    }

    void linux_raw_syscall::prepare() {
        static_cast<void>(os::info());
    }

    void linux_proc_self_mem::prepare() {
        static_cast<void>(os::info());
        [[maybe_unused]] const auto warmed = mem_fd();
    }

    auto posix_mprotect::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_with<&libc_mprotect>(address, size, prot);
    }

    void posix_mprotect::restore(const restore_token &token) {
        restore_with<&libc_mprotect>(token);
    }

    auto posix_mprotect::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_with<&libc_mprotect>(address, bytes);
    }

    auto linux_raw_syscall::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_with<&raw_mprotect>(address, size, prot);
    }

    void linux_raw_syscall::restore(const restore_token &token) {
        restore_with<&raw_mprotect>(token);
    }

    auto linux_raw_syscall::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_with<&raw_mprotect>(address, bytes);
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
        auto fd = mem_fd();
        if (!fd) {
            return std::unexpected(fd.error());
        }
        std::size_t done = 0;
        while (done < bytes.size()) {
            const ssize_t n = ::pwrite(*fd,
                                       bytes.data() + done,
                                       bytes.size() - done,
                                       static_cast<off_t>(address + done));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return make_error(errc::failed_to_write,
                                  address + done,
                                  static_cast<std::uint32_t>(errno));
            }
            if (n == 0) {
                return make_error(errc::failed_to_write, address + done, EIO);
            }
            done += static_cast<std::size_t>(n);
        }
        os::flush_icache(address, bytes.size());
        return {};
    }
} // namespace shng::memory
