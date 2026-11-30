#pragma once

#include <cstdint>

namespace shng::rv64 {
    /// Placeholder until the RV64 mid-hook stub lands; mid hooks cannot be created on RV64 yet.
    struct context {
        std::uint64_t pc;
    };
} // namespace shng::rv64
