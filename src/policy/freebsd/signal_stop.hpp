#pragma once

#include <cstdint>

/// The thread listing behind the FreeBSD freeze backend. A freeze opens it under the freeze lock
/// before the first signal is sent and closes it after the thaw; enumerate() and sample() read
/// it in between.
namespace shng::detail::freeze {
    /// Maps the listing buffer, sized from a probe of the listing plus headroom, and starts the
    /// send deadline. Returns 0 or an errno value.
    auto open_listing(std::uint32_t freeze_timeout_ms) -> int;

    /// Unmaps the listing buffer.
    void close_listing();
} // namespace shng::detail::freeze
