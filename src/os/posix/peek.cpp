#include "os/posix/peek.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <fcntl.h>
#include <optional>
#include <span>
#include <sys/types.h>
// sys/types.h first: sys/syscall.h needs its types on FreeBSD.
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <shng/config.hpp>

#include "engine/breakpoint_registry.hpp"
#ifdef SHNG_OS_LINUX
#    include "os/linux/raw_syscall.hpp"
#endif

namespace shng::detail {
    namespace {
        /// How many of `n` bytes from `from` lie on its k_min_page page.
        auto on_page(std::uintptr_t from, std::size_t n) -> std::size_t {
            return std::min<std::size_t>(n, bp::k_min_page - (from & (bp::k_min_page - 1)));
        }

        // The system calls return the kernel's result, -errno on failure.
#ifdef SHNG_OS_LINUX
        // Not libc's wrappers or syscall(), which the handler would trap on if they were hooked.
        auto sys_pipe(std::array<int, 2> &fds) -> std::intptr_t {
            return linux_sys::call(SYS_pipe2,
                                   reinterpret_cast<std::uintptr_t>(fds.data()),
                                   O_CLOEXEC | O_NONBLOCK);
        }

        auto sys_write(int fd, std::uintptr_t from, std::size_t n) -> std::intptr_t {
            return linux_sys::call(SYS_write, static_cast<std::uintptr_t>(fd), from, n);
        }

        auto sys_read(int fd, std::uint8_t *to, std::size_t n) -> std::intptr_t {
            return linux_sys::call(SYS_read,
                                   static_cast<std::uintptr_t>(fd),
                                   reinterpret_cast<std::uintptr_t>(to),
                                   n);
        }

        void sys_close(int fd) {
            linux_sys::call(SYS_close, static_cast<std::uintptr_t>(fd));
        }
#else
        // syscall() rather than the libc wrappers, which libthr makes cancellation points.
        // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
        auto result(int r) -> std::intptr_t {
            return r < 0 ? -errno : r;
        }

        auto sys_pipe(std::array<int, 2> &fds) -> std::intptr_t {
            return result(::syscall(SYS_pipe2, fds.data(), O_CLOEXEC | O_NONBLOCK));
        }

        auto sys_write(int fd, std::uintptr_t from, std::size_t n) -> std::intptr_t {
            return result(::syscall(SYS_write, fd, reinterpret_cast<const void *>(from), n));
        }

        auto sys_read(int fd, std::uint8_t *to, std::size_t n) -> std::intptr_t {
            return result(::syscall(SYS_read, fd, to, n));
        }

        void sys_close(int fd) {
            ::syscall(SYS_close, fd);
        }
        // NOLINTEND(cppcoreguidelines-pro-type-vararg)
#endif

        /// What peek() falls back to when nothing tells it which bytes are readable: reading
        /// them, as if they all were.
        auto probe_or_read(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t {
            if (const auto n = posix::pipe_peek(address, out)) {
                return *n;
            }
            std::memcpy(out.data(), reinterpret_cast<const void *>(address), out.size());
            return out.size();
        }
    } // namespace

    auto posix::pipe_peek(std::uintptr_t address, std::span<std::uint8_t> out)
        -> std::optional<std::size_t> {
        std::array<int, 2> fds {-1, -1};
        if (sys_pipe(fds) < 0) {
            return std::nullopt;
        }
        std::optional<std::size_t> readable;
        std::size_t                done = 0;
        for (;;) {
            if (done == out.size()) {
                readable = done;
                break;
            }
            const std::uintptr_t from = address + done;
            const std::intptr_t  w = sys_write(fds.back(), from, on_page(from, out.size() - done));
            if (w == -EINTR) {
                continue;
            }
            if (w == -EFAULT) {
                // Each write stays on one page, so it is that page that cannot be read.
                readable = done;
                break;
            }
            if (w <= 0) {
                break;
            }
            std::intptr_t r = 0;
            do {
                r = sys_read(fds.front(), out.subspan(done).data(), static_cast<std::size_t>(w));
            } while (r == -EINTR);
            if (r != w) {
                break;
            }
            done += static_cast<std::size_t>(w);
        }
        sys_close(fds.front());
        sys_close(fds.back());
        return readable;
    }

#ifdef SHNG_OS_LINUX
    auto bp::peek(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t {
        const std::intptr_t pid  = linux_sys::call(SYS_getpid);
        std::size_t         done = 0;
        while (done < out.size()) {
            const std::uintptr_t from = address + done;
            const std::size_t    n    = on_page(from, out.size() - done);
            // One page per call, so a short count is exact whatever the kernel's granularity.
            iovec               local {.iov_base = out.subspan(done).data(), .iov_len = n};
            iovec               remote {.iov_base = reinterpret_cast<void *>(from), .iov_len = n};
            const std::intptr_t got = linux_sys::call6(SYS_process_vm_readv,
                                                       static_cast<std::uintptr_t>(pid),
                                                       reinterpret_cast<std::uintptr_t>(&local),
                                                       1,
                                                       reinterpret_cast<std::uintptr_t>(&remote),
                                                       1,
                                                       0);
            if (got == -EFAULT) {
                return done;
            }
            if (got <= 0) {
                // ENOSYS or EPERM from a seccomp filter, or anything else that says nothing
                // about the source.
                return done + probe_or_read(from, out.subspan(done));
            }
            done += static_cast<std::size_t>(got);
        }
        return done;
    }
#else
    auto bp::peek(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t {
        return probe_or_read(address, out);
    }
#endif
} // namespace shng::detail
