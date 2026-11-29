#pragma once

#include <algorithm>
#include <expected>
#include <span>
#include <vector>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::test {
    /// Thread policy that freezes nothing, counts run_frozen calls and keeps the maps of the
    /// last one.
    struct counting_threads {
        static inline int                          calls = 0;
        static inline std::vector<threads::ip_map> maps;

        template<memory::memory_policy M>
        static auto run_frozen(std::span<const threads::ip_map>                   m,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options & /*opts*/) -> std::expected<void, error> {
            ++calls;
            maps.assign(m.begin(), m.end());
            return fn();
        }

        static auto has_map(std::uintptr_t from, std::uintptr_t to) -> bool {
            return std::ranges::any_of(maps, [&](const threads::ip_map &e) {
                return e.from == from && e.to == to;
            });
        }
    };

    static_assert(threads::thread_policy<counting_threads>);
} // namespace shng::test
