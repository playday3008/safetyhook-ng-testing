#include "os/posix/regions.hpp"

#include <cstdint>

#include <algorithm>
#include <expected>

#include <shng/error.hpp>
#include <shng/os.hpp>

namespace shng::detail::regions {
    auto find(std::uintptr_t address) -> std::expected<os::region, error> {
        return find(address, &for_each_mapping);
    }

    auto find(std::uintptr_t address, walk_fn walk) -> std::expected<os::region, error> {
        enum class state : std::uint8_t { before, inside, done };

        // The run of touching, equally protected mappings that ends at the last mapping seen.
        mapping        run {};
        bool           have_run = false;
        std::uintptr_t gap_base = 0;
        state          st       = state::before;
        os::region     out {};

        auto touches = [&](const mapping &m) -> bool {
            return have_run && run.end == m.base && run.prot == m.prot;
        };

        auto r = walk([&](const mapping &m) -> bool {
            if (st == state::inside) {
                if (m.base == out.base + out.size && m.prot == out.prot) {
                    out.size = m.end - out.base;
                    return true;
                }
                st = state::done;
                return false;
            }
            if (m.end <= address) {
                if (touches(m)) {
                    run.end = m.end;
                } else {
                    run      = m;
                    have_run = true;
                }
                gap_base = m.end;
                return true;
            }
            if (m.base > address) {
                out = {.base = gap_base, .size = m.base - gap_base, .prot = {}, .free = true};
                st  = state::done;
                return false;
            }
            const auto base = touches(m) ? run.base : m.base;
            out             = {.base = base, .size = m.end - base, .prot = m.prot, .free = false};
            st              = state::inside;
            return true;
        });
        if (!r) {
            return std::unexpected(r.error());
        }
        if (st == state::before) {
            // Past the last mapping: the gap runs to the top of the address space, and unsigned
            // wraparound gives its size.
            out = {
                .base = gap_base,
                .size = std::uintptr_t {0} - gap_base,
                .prot = {},
                .free = true,
            };
        }
        return out;
    }

    auto highest_end() -> std::expected<std::uintptr_t, error> {
        std::uintptr_t end = 0;
        auto           r   = for_each_mapping([&](const mapping &m) -> bool {
            end = std::max(end, m.end);
            return true;
        });
        if (!r) {
            return std::unexpected(r.error());
        }
        return end;
    }
} // namespace shng::detail::regions
