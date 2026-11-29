#pragma once

#include <cstdint>

namespace shng {
    class arena;

    struct options {
        bool start_disabled = false;
        /// Used by freezing thread policies.
        std::uint32_t freeze_timeout_ms = 1000;
        /// Bounds the wait for the process-wide freeze lock when another install is in
        /// progress; freeze_timeout_ms keeps bounding the freeze itself.
        std::uint32_t lock_timeout_ms = 30000;
        /// Used by alloc::user.
        arena *user_arena = nullptr;
    };
} // namespace shng
