#pragma once

#include <cstddef>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng {
    /// Allocator used for every allocation the library makes.
    struct heap {
        /// Returns memory aligned to `alignment` (a power of two), or nullptr.
        void *(*allocate)(std::size_t size, std::size_t alignment) noexcept;
        /// Releases memory obtained from `allocate` with the same size and alignment.
        void (*deallocate)(void *ptr, std::size_t size, std::size_t alignment) noexcept;
    };

    /// Replaces the heap. Must be called before the first hook is created and at most once;
    /// returns errc::invalid_argument otherwise. Not thread-safe against concurrent library use.
    SHNG_API auto set_heap(const heap &h) -> std::expected<void, error>;

    SHNG_API auto current_heap() -> const heap &;
} // namespace shng
