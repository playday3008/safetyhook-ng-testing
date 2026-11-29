#pragma once

#include <cstdint>

#include <atomic>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>

namespace shng::detail::mem_fd {
    /// A descriptor on a procfs memory file of the process, opened on first use and kept for the
    /// life of the process. Such a file is bound to the process that opened it, so a forked
    /// child opens its own instead of writing through its parent's descriptor.
    class cache {
      public:
        /// The descriptor this process opened, or one opened now from the first of `paths` that
        /// opens. Fails with errc::failed_to_write and the errno of the last open if none does.
        auto get(std::span<const char *const> paths) -> std::expected<int, error>;

      private:
        /// High half: owning pid; low half: descriptor; zero: none yet.
        std::atomic<std::uint64_t> state_ {0};
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
    };

    /// Writes all of `bytes` at `address` with `pwrite` on the memory file `fd`, then flushes the
    /// instruction cache. Fails with errc::failed_to_write and the errno at the first byte not
    /// written.
    auto write(int fd, std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error>;
} // namespace shng::detail::mem_fd
