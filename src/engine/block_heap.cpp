#include "engine/block_heap.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <atomic>
#include <expected>
#include <new>

#include <shng/error.hpp>
#include <shng/os.hpp>
#include <shng/policy/alloc.hpp>

namespace shng::detail {
    namespace {
        constinit std::atomic_flag g_lock;

        constexpr auto bit(std::size_t i) -> std::uint64_t {
            return std::uint64_t {1} << (i % 64);
        }
    } // namespace

    alloc_lock::alloc_lock() noexcept {
        while (g_lock.test_and_set(std::memory_order_acquire)) {
            while (g_lock.test(std::memory_order_relaxed)) {
            }
        }
    }

    alloc_lock::~alloc_lock() {
        g_lock.clear(std::memory_order_release);
    }

    auto granule_map::find(std::size_t size, alloc::near_range range) const -> std::size_t {
        if (size == 0 || size > (count - first) * granule || range.hi <= exec_base) {
            return no_run;
        }
        const std::size_t n  = (size + granule - 1) / granule;
        std::size_t       lo = first;
        if (range.lo > exec_base) {
            const std::uintptr_t skip = (range.lo - exec_base + granule - 1) / granule;
            if (skip >= count) {
                return no_run;
            }
            lo = std::max(lo, static_cast<std::size_t>(skip));
        }
        const auto hi = static_cast<std::size_t>(
            std::min<std::uintptr_t>(count, (range.hi - exec_base) / granule));

        std::size_t run = 0;
        for (std::size_t i = lo; i < hi; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if ((bits[i / 64] & bit(i)) != 0) {
                run = 0;
            } else if (++run == n) {
                return i + 1 - n;
            }
        }
        return no_run;
    }

    void granule_map::mark(std::size_t index, std::size_t size, bool used) const {
        const std::size_t end = index + ((size + granule - 1) / granule);
        for (std::size_t i = index; i < end && i < count; ++i) {
            if (used) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                bits[i / 64] |= bit(i);
            } else {
                bits[i / 64] &= ~bit(i);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
        }
    }

    auto granule_map::contains(std::uintptr_t exec) const -> bool {
        return exec >= exec_base + (first * granule) && exec < exec_base + (count * granule);
    }

    auto granule_map::index_of(std::uintptr_t exec) const -> std::size_t {
        return static_cast<std::size_t>((exec - exec_base) / granule);
    }

    auto granule_map::empty() const -> bool {
        for (std::size_t i = first; i < count; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if ((bits[i / 64] & bit(i)) != 0) {
                return false;
            }
        }
        return true;
    }

    namespace block_heap {
        namespace {
            constexpr std::size_t   chunk_granules = chunk_size / granule;
            constexpr std::uint64_t chunk_magic    = 0x4B4E4843474E4853; // "SHNGCHNK"
            constexpr auto          chunk_access   = os::access::read | os::access::write |
                                                     os::access::execute;

            // Lives at the start of its chunk, and is read and written through the write view.
            struct chunk {
                std::uint64_t                                  magic;
                chunk                                         *next;
                std::uintptr_t                                 exec_base;
                bool                                           pinned;
                std::array<std::uint64_t, chunk_granules / 64> bits;
            };

            constexpr std::size_t header_granules = (sizeof(chunk) + granule - 1) / granule;
            constexpr std::size_t max_payload     = (chunk_granules - header_granules) * granule;

            constinit chunk *g_chunks = nullptr;

            auto map_of(chunk &c) -> granule_map {
                return {
                    .bits      = c.bits,
                    .exec_base = c.exec_base,
                    .first     = header_granules,
                    .count     = chunk_granules,
                };
            }

            auto at(chunk &c, std::size_t index, std::size_t size) -> alloc::allocation {
                const std::size_t offset = index * granule;
                return {
                    .exec  = c.exec_base + offset,
                    .write = reinterpret_cast<std::uintptr_t>(&c) + offset,
                    .size  = size,
                };
            }

            auto align_down(std::uintptr_t x, std::uintptr_t g) -> std::uintptr_t {
                return x - (x % g);
            }

            auto end_of(const os::region &r) -> std::uintptr_t {
                const std::uintptr_t end = r.base + r.size;
                return end < r.base ? ~std::uintptr_t {0} : end;
            }

            // Maps one chunk at an address aligned to the allocation granularity, searching
            // outward from the middle of `range` after clamping it to the user address space.
            // The outward search keeps its two cursors and the retry loop together.
            // NOLINTNEXTLINE(readability-function-cognitive-complexity)
            auto map_near(alloc::near_range range) -> std::expected<std::uintptr_t, error> {
                const auto          &sys = os::info();
                const std::uintptr_t g   = std::max<std::uintptr_t>(sys.allocation_granularity, 1);
                const std::uintptr_t lo  = std::max(range.lo, sys.min_address);
                const std::uintptr_t hi  = std::min(range.hi, sys.max_address);
                if (hi <= lo || hi - lo < chunk_size || lo > ~std::uintptr_t {0} - g) {
                    return make_error(errc::no_memory_in_range, range.lo);
                }
                const std::uintptr_t first = align_down(lo + g - 1, g);
                const std::uintptr_t last  = align_down(hi - chunk_size, g);
                if (first > last) {
                    return make_error(errc::no_memory_in_range, range.lo);
                }
                const std::uintptr_t mid =
                    std::clamp(align_down(lo + ((hi - lo) / 2), g), first, last);

                std::uintptr_t up      = mid;
                std::uintptr_t down    = mid - g;
                bool           up_ok   = true;
                bool           down_ok = mid - first >= g;

                // Probes candidate `c`, moves `up` or `down` to the next candidate in that
                // direction, and returns whether the direction has candidates left.
                auto const step =
                    [&](std::uintptr_t c, bool upward, std::uintptr_t &found) -> bool {
                    const auto r = os::query(c);
                    if (!r) {
                        return false;
                    }
                    const std::uintptr_t end = end_of(*r);
                    if (r->free && end - c >= chunk_size) {
                        if (auto p = os::allocate_at(c, chunk_size, chunk_access)) {
                            found = *p;
                            return false;
                        }
                        if (upward) {
                            up = c + g;
                            return up <= last;
                        }
                        down = c - g;
                        return c - first >= g;
                    }
                    if (upward) {
                        // Past the obstacle that ends the free run, or past the mapped run.
                        if (end > last) {
                            return false;
                        }
                        up = align_down(end + g - 1, g);
                        return up > c && up <= last;
                    }
                    // Below the obstacle: the free run's end or the mapped run's base.
                    const std::uintptr_t ceiling = r->free ? end : r->base;
                    if (ceiling < first + chunk_size) {
                        return false;
                    }
                    down = align_down(ceiling - chunk_size, g);
                    return down < c && down >= first;
                };

                std::uintptr_t found = 0;
                while ((up_ok || down_ok) && found == 0) {
                    if (up_ok) {
                        up_ok = step(up, true, found);
                    }
                    if (down_ok && found == 0) {
                        down_ok = step(down, false, found);
                    }
                }
                if (found == 0) {
                    return make_error(errc::no_memory_in_range, range.lo);
                }
                return found;
            }

            // Maps and initialises a chunk that is not yet linked.
            auto new_chunk(alloc::near_range range, bool pinned) -> std::expected<chunk *, error> {
                auto base = map_near(range);
                if (!base) {
                    return std::unexpected(base.error());
                }
                // In RWX mode the write view is the exec view.
                // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): chunks live until process exit.
                auto *c      = new (reinterpret_cast<void *>(*base)) chunk {};
                c->magic     = chunk_magic;
                c->exec_base = *base;
                c->pinned    = pinned;
                return c;
            }

            auto inside(const chunk &c, alloc::near_range range) -> bool {
                return c.exec_base >= range.lo && c.exec_base + chunk_size <= range.hi;
            }
        } // namespace

        auto allocate(std::size_t size, alloc::near_range range, bool pinned_only)
            -> std::expected<alloc::allocation, error> {
            if (size == 0) {
                return make_error(errc::invalid_argument);
            }
            if (size > max_payload) {
                return make_error(errc::bad_allocation);
            }
            if (range.hi <= range.lo) {
                return make_error(errc::no_memory_in_range, range.lo);
            }
            {
                const alloc_lock lock;
                for (chunk *c = g_chunks; c != nullptr; c = c->next) {
                    if (pinned_only && !c->pinned) {
                        continue;
                    }
                    const auto map = map_of(*c);
                    if (const auto i = map.find(size, range); i != no_run) {
                        map.mark(i, size, true);
                        return at(*c, i, size);
                    }
                }
            }
            if (pinned_only) {
                return make_error(errc::no_memory_in_range, range.lo);
            }

            auto c = new_chunk(range, false);
            if (!c) {
                return std::unexpected(c.error());
            }
            const alloc_lock lock;
            (*c)->next     = g_chunks;
            g_chunks       = *c;
            const auto map = map_of(**c);
            const auto i   = map.find(size, range);
            if (i == no_run) {
                return make_error(errc::no_memory_in_range, range.lo);
            }
            map.mark(i, size, true);
            return at(**c, i, size);
        }

        void free(const alloc::allocation &a) {
            std::uintptr_t release = 0;
            {
                const alloc_lock lock;
                for (chunk **link = &g_chunks; *link != nullptr; link = &(*link)->next) {
                    chunk     &c   = **link;
                    const auto map = map_of(c);
                    if (c.magic != chunk_magic || !map.contains(a.exec)) {
                        continue;
                    }
                    map.mark(map.index_of(a.exec), a.size, false);
                    if (!c.pinned && map.empty()) {
                        *link   = c.next;
                        release = c.exec_base;
                    }
                    break;
                }
            }
            if (release != 0) {
                os::free(release, chunk_size);
            }
        }

        auto reserve(alloc::near_range range, std::size_t bytes) -> std::expected<void, error> {
            std::size_t have = 0;
            {
                const alloc_lock lock;
                for (const chunk *c = g_chunks; c != nullptr; c = c->next) {
                    if (c->pinned && inside(*c, range)) {
                        have += chunk_size;
                    }
                }
            }
            while (have < bytes) {
                auto c = new_chunk(range, true);
                if (!c) {
                    return std::unexpected(c.error());
                }
                const alloc_lock lock;
                (*c)->next = g_chunks;
                g_chunks   = *c;
                have += chunk_size;
            }
            return {};
        }
    } // namespace block_heap
} // namespace shng::detail
