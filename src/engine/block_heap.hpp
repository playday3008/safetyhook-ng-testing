#pragma once

#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

namespace shng::detail {
    inline constexpr std::size_t granule = 16;

    inline constexpr std::size_t no_run = ~std::size_t {0};

    // The lock every allocate and free holds. Nothing that may call the heap or take another
    // lock runs under it.
    class alloc_lock {
      public:
        alloc_lock() noexcept;
        ~alloc_lock();
        alloc_lock(const alloc_lock &)                     = delete;
        auto operator=(const alloc_lock &) -> alloc_lock & = delete;
        alloc_lock(alloc_lock &&)                          = delete;
        auto operator=(alloc_lock &&) -> alloc_lock &      = delete;
    };

    // Granule bitmap over the `count` granules starting at `exec_base`; bit set means in use.
    // NOLINTBEGIN(misc-non-private-member-variables-in-classes): an aggregate built with
    // designated initializers.
    struct granule_map {
        std::span<std::uint64_t> bits;
        std::uintptr_t           exec_base {};
        std::size_t              first {};
        std::size_t              count {};

        // Index of the first free run of granules that holds `size` bytes inside `range`, or
        // no_run.
        [[nodiscard]] auto find(std::size_t size, alloc::near_range range) const -> std::size_t;
        void               mark(std::size_t index, std::size_t size, bool used) const;
        [[nodiscard]] auto contains(std::uintptr_t exec) const -> bool;
        [[nodiscard]] auto index_of(std::uintptr_t exec) const -> std::size_t;
        // True if no granule from `first` on is in use.
        [[nodiscard]] auto empty() const -> bool;
    };
    // NOLINTEND(misc-non-private-member-variables-in-classes)

    namespace block_heap {
        inline constexpr std::size_t chunk_size = std::size_t {64} * 1024;

        // Allocates from existing chunks inside `range`, then, unless `pinned_only`, maps a new
        // unpinned chunk there. Call without the alloc lock held.
        auto allocate(std::size_t size, alloc::near_range range, bool pinned_only)
            -> std::expected<alloc::allocation, error>;

        // Call without the alloc lock held.
        void free(const alloc::allocation &a);

        auto reserve(alloc::near_range range, std::size_t bytes) -> std::expected<void, error>;
    } // namespace block_heap
} // namespace shng::detail
