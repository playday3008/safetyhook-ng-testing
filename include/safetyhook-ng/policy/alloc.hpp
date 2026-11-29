#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <concepts>
#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>

namespace shng::alloc {
    /// An allocation must lie fully in [lo, hi).
    struct near_range {
        std::uintptr_t lo;
        std::uintptr_t hi;
    };

    inline constexpr near_range anywhere {.lo = 0, .hi = ~std::uintptr_t {0}};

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

    /// Allocates from the library's block heap: 64 KiB RWX chunks, pinned or not, found or mapped
    /// within `range`. Allocations are 16-byte aligned.
    struct nearby {
        /// Fails with errc::no_memory_in_range if no chunk inside `range` can hold `size` bytes
        /// and no new chunk can be mapped there, and with errc::invalid_argument for size 0.
        SHNG_API static auto allocate(std::size_t size, near_range range, const options &opts)
            -> std::expected<allocation, error>;
        /// Never uses the heap. A chunk left empty and unpinned is returned to the OS.
        SHNG_API static void free(const allocation &a);
    };

    /// Allocates only from chunks pinned by reserve_pool, and never maps new memory.
    struct pool {
        /// Fails with errc::no_memory_in_range if no pinned chunk inside `range` has room.
        SHNG_API static auto allocate(std::size_t size, near_range range, const options &opts)
            -> std::expected<allocation, error>;
        /// Pinned chunks stay mapped when empty.
        SHNG_API static void free(const allocation &a);
    };

    /// Allocates from the caller's memory in options::user_arena.
    struct user {
        /// Fails with errc::invalid_argument if options::user_arena is null.
        SHNG_API static auto allocate(std::size_t size, near_range range, const options &opts)
            -> std::expected<allocation, error>;
        /// Returns the space to whichever live arena contains it.
        SHNG_API static void free(const allocation &a);
    };

    /// Pins chunks totalling at least `bytes` inside `range` for alloc::pool (and nearby) to use.
    /// Pinned chunks already inside `range` count toward `bytes`. Pinned chunks are never released.
    SHNG_API auto reserve_pool(near_range range, std::size_t bytes) -> std::expected<void, error>;

    /// Range of addresses within +/-reach of both lo and hi (saturating), for reserve_pool around
    /// a module. Empty (hi <= lo) when lo and hi are more than 2 * reach apart.
    SHNG_API auto range_around(std::uintptr_t lo, std::uintptr_t hi, std::uintptr_t reach)
        -> near_range;

    static_assert(alloc_policy<nearby>);
    static_assert(alloc_policy<pool>);
    static_assert(alloc_policy<user>);
} // namespace shng::alloc

namespace shng {
    /// Caller-provided executable memory for alloc::user. The library keeps its bookkeeping in this
    /// object and never writes to the region except through allocations it hands out. Registered
    /// by address while alive, so it is neither copyable nor movable.
    class arena {
      public:
        /// Largest region an arena manages; bytes past it are ignored.
        static constexpr std::size_t max_size = std::size_t {64} * 1024;

        /// `exec_base` and `write_base` map the same `size` bytes (equal in RWX mode).
        SHNG_API arena(std::uintptr_t exec_base, std::uintptr_t write_base, std::size_t size);
        SHNG_API ~arena();

        arena(const arena &)                     = delete;
        auto operator=(const arena &) -> arena & = delete;
        arena(arena &&)                          = delete;
        auto operator=(arena &&) -> arena &      = delete;

      private:
        friend struct alloc::user;

        std::uintptr_t                                exec_base_;
        std::uintptr_t                                write_base_;
        std::size_t                                   granules_;
        arena                                        *next_ {};
        std::array<std::uint64_t, max_size / 16 / 64> bits_ {};
    };
} // namespace shng
