#pragma once

#include <cstdint>

namespace shng {
    class arena;

    struct options {
        bool start_disabled = false;
        /// Used by freezing thread policies.
        std::uint32_t freeze_timeout_ms = 1000;
        /// Used by alloc::user.
        arena *user_arena = nullptr;
    };
} // namespace shng
