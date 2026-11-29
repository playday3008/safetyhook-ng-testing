#pragma once

#include <cstddef>
#include <cstdint>

#include <algorithm>

#include <safetyhook-ng/os.hpp>

namespace shng::detail {
    /// Number of bytes from `address` (at most `max`) that lie in readable pages.
    inline auto readable(std::uintptr_t address, std::size_t max) -> std::size_t {
        std::size_t n = 0;
        while (n < max) {
            const auto r = os::query(address + n);
            if (!r || r->free || !os::has(r->prot, os::access::read)) {
                break;
            }
            const std::uintptr_t end = r->base + r->size;
            if (end <= address + n) {
                break;
            }
            n = end - address;
        }
        return std::min(n, max);
    }
} // namespace shng::detail
