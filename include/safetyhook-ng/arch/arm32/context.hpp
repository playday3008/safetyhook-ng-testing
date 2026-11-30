#pragma once

#include <cstdint>

namespace shng::arm32 {
    /// Placeholder until the ARM32 mid-hook stub lands; mid hooks cannot be created on ARM32 yet.
    struct context {
        std::uint32_t pc;
    };
} // namespace shng::arm32
