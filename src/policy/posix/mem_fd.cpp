// Memory file offsets are addresses, which overflow a 32-bit off_t on i386 glibc.
#ifndef _FILE_OFFSET_BITS
// NOLINTNEXTLINE(bugprone-reserved-identifier,cppcoreguidelines-macro-usage)
#    define _FILE_OFFSET_BITS 64
#endif

#include "policy/posix/mem_fd.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>
#include <fcntl.h>
#include <span>
#include <sys/types.h>
#include <unistd.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/posix/pid.hpp"

namespace shng::detail::mem_fd {
    static_assert(sizeof(off_t) >= sizeof(std::uintptr_t));

    auto cache::get(std::span<const char *const> paths) -> std::expected<int, error> {
        const auto pid  = static_cast<std::uint32_t>(posix::self_pid());
        auto       cur  = state_.load(std::memory_order_acquire);
        auto       mine = [&](std::uint64_t v) -> bool {
            return v != 0 && static_cast<std::uint32_t>(v >> 32) == pid;
        };
        if (mine(cur)) {
            return static_cast<int>(static_cast<std::uint32_t>(cur));
        }

        int fd = -1;
        for (const char *path : paths) {
            fd = ::open(path, O_RDWR | O_CLOEXEC);
            if (fd >= 0) {
                break;
            }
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
            if (state_.compare_exchange_weak(cur,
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

    auto write(int fd, std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        std::size_t done = 0;
        while (done < bytes.size()) {
            const ssize_t n = ::pwrite(fd,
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
} // namespace shng::detail::mem_fd
