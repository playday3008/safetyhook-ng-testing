#pragma once

#include <cstddef>
#include <cstdint>

#include <optional>
#include <span>

namespace shng::detail::posix {
    /// Copies up to `out.size()` bytes from `address` through a pipe the kernel copies them
    /// into, one write per page, so a page that cannot be read fails its write instead of
    /// faulting; returns how many were readable before the first byte that is not. Empty when
    /// the probe cannot tell: no pipe could be made (descriptors run out), or the kernel failed
    /// it for a reason other than the source. Async-signal-safe; on FreeBSD it may change errno.
    auto pipe_peek(std::uintptr_t address, std::span<std::uint8_t> out)
        -> std::optional<std::size_t>;
} // namespace shng::detail::posix
