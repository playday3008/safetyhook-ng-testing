#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <expected>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "engine/block_heap.hpp"

namespace shng {
    namespace {
        constinit arena *g_arenas = nullptr;
    } // namespace

    arena::arena(std::uintptr_t exec_base, std::uintptr_t write_base, std::size_t size)
        : exec_base_((exec_base + detail::granule - 1) / detail::granule * detail::granule),
          write_base_(write_base + (exec_base_ - exec_base)),
          granules_(size > exec_base_ - exec_base
                        ? std::min(size - (exec_base_ - exec_base), max_size) / detail::granule
                        : 0) {
        const detail::alloc_lock lock;
        // Read under the lock, so it cannot be a member initializer.
        // NOLINTNEXTLINE(cppcoreguidelines-prefer-member-initializer)
        next_    = g_arenas;
        g_arenas = this;
    }

    arena::~arena() {
        const detail::alloc_lock lock;
        for (arena **link = &g_arenas; *link != nullptr; link = &(*link)->next_) {
            if (*link == this) {
                *link = next_;
                break;
            }
        }
    }
} // namespace shng

namespace shng::alloc {
    auto nearby::allocate(std::size_t size, near_range range, const options & /*opts*/)
        -> std::expected<allocation, error> {
        return detail::block_heap::allocate(size, range, false);
    }

    void nearby::free(const allocation &a) {
        detail::block_heap::free(a);
    }

    auto pool::allocate(std::size_t size, near_range range, const options & /*opts*/)
        -> std::expected<allocation, error> {
        return detail::block_heap::allocate(size, range, true);
    }

    void pool::free(const allocation &a) {
        detail::block_heap::free(a);
    }

    auto user::allocate(std::size_t size, near_range range, const options &opts)
        -> std::expected<allocation, error> {
        arena *a = opts.user_arena;
        if (a == nullptr || size == 0) {
            return make_error(errc::invalid_argument);
        }
        const detail::alloc_lock  lock;
        const detail::granule_map map {.bits      = a->bits_,
                                       .exec_base = a->exec_base_,
                                       .first     = 0,
                                       .count     = a->granules_};
        const auto                i = map.find(size, range);
        if (i == detail::no_run) {
            return make_error(errc::no_memory_in_range, range.lo);
        }
        map.mark(i, size, true);
        const std::size_t offset = i * detail::granule;
        return allocation {.exec  = a->exec_base_ + offset,
                           .write = a->write_base_ + offset,
                           .size  = size};
    }

    void user::free(const allocation &a) {
        const detail::alloc_lock lock;
        for (arena *ar = g_arenas; ar != nullptr; ar = ar->next_) {
            const detail::granule_map map {.bits      = ar->bits_,
                                           .exec_base = ar->exec_base_,
                                           .first     = 0,
                                           .count     = ar->granules_};
            if (map.contains(a.exec)) {
                map.mark(map.index_of(a.exec), a.size, false);
                return;
            }
        }
    }

    auto reserve_pool(near_range range, std::size_t bytes) -> std::expected<void, error> {
        return detail::block_heap::reserve(range, bytes);
    }

    auto range_around(std::uintptr_t lo, std::uintptr_t hi, std::uintptr_t reach) -> near_range {
        constexpr auto max    = ~std::uintptr_t {0};
        const auto     bottom = std::min(lo, hi);
        const auto     top    = std::max(lo, hi);
        return {.lo = top > reach ? top - reach : 0,
                .hi = bottom > max - reach ? max : bottom + reach};
    }
} // namespace shng::alloc
