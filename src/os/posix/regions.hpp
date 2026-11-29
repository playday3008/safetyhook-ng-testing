#pragma once

#include <cstdint>

#include <expected>
#include <sys/mman.h>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::detail {
    /// PROT_* bits for an access set.
    constexpr auto to_prot(os::access a) noexcept -> int {
        int prot = PROT_NONE;
        if (os::has(a, os::access::read)) {
            prot |= PROT_READ;
        }
        if (os::has(a, os::access::write)) {
            prot |= PROT_WRITE;
        }
        if (os::has(a, os::access::execute)) {
            prot |= PROT_EXEC;
        }
        return prot;
    }
} // namespace shng::detail

namespace shng::detail::regions {
    /// One mapping of the process, `[base, end)`.
    struct mapping {
        std::uintptr_t base {};
        std::uintptr_t end {};
        os::access     prot {};
    };

    /// Called for each mapping in ascending address order; returns false to stop the walk.
    using mapping_fn = function_ref<bool(const mapping &)>;

    /// A walk over the mappings of the process, as for_each_mapping.
    using walk_fn = function_ref<std::expected<void, error>(mapping_fn)>;

    /// Calls `fn` for each mapping of the process until it returns false. Defined once per OS.
    /// Takes no userspace lock and never touches the heap, so it may run while threads are
    /// frozen.
    auto for_each_mapping(mapping_fn fn) -> std::expected<void, error>;

    /// Describes the mapping that contains `address`, merged with neighbouring mappings that
    /// touch it and share its protection, or the gap around `address` as a free region.
    auto find(std::uintptr_t address) -> std::expected<os::region, error>;

    /// find() over the mappings that `walk` reports.
    auto find(std::uintptr_t address, walk_fn walk) -> std::expected<os::region, error>;

    /// The end of the highest mapping of the process, or 0 if it has none.
    auto highest_end() -> std::expected<std::uintptr_t, error>;
} // namespace shng::detail::regions
