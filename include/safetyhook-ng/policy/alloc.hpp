#pragma once

#include <cstddef>
#include <cstdint>

#include <concepts>
#include <expected>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>

namespace shng::alloc {
    /// An allocation must lie fully in [lo, hi).
    struct near_range {
        std::uintptr_t lo;
        std::uintptr_t hi;
    };

    inline constexpr near_range anywhere {0, ~std::uintptr_t {0}};

    /// Write and execute addresses are equal in RWX mode.
    struct allocation {
        std::uintptr_t exec;
        std::uintptr_t write;
        std::size_t    size;
    };

    template<class A>
    concept alloc_policy =
        requires(std::size_t n, near_range r, const options &o, const allocation &a) {
            { A::allocate(n, r, o) } -> std::same_as<std::expected<allocation, error>>;
            { A::free(a) } -> std::same_as<void>;
        };
} // namespace shng::alloc
