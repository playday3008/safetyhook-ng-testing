#pragma once

#include <cstdint>

#include <algorithm>
#include <bit>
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

    /// The highest address the library uses on RV64, given the end of the highest mapping of
    /// the process (0 if none is known): min(2^47, bit_ceil(highest_end)) - page, or 2^38 - page
    /// when nothing is known. Linux ends user space below 2^38 under Sv39, 2^47 under Sv48 and
    /// 2^56 under Sv57, but maps nothing above 2^47 without an address hint there, and the
    /// library never passes one. FreeBSD runs Sv39 or Sv48 and maps its shared page just below
    /// the top of user space, 2^38 or 2^47 (VM_MAX_USER_ADDRESS_SV39 and _SV48 in
    /// sys/riscv/include/vmparam.h).
    constexpr auto rv64_max_address(std::uint64_t highest_end, std::uint64_t page) noexcept
        -> std::uint64_t {
        constexpr std::uint64_t cap = std::uint64_t {1} << 47;
        if (highest_end == 0) {
            return (std::uint64_t {1} << 38) - page;
        }
        if (highest_end > cap) {
            return cap - page;
        }
        return std::min(cap, std::bit_ceil(highest_end)) - page;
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
