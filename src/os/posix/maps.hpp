#pragma once

#include <cstdint>

#include <expected>
#include <sys/mman.h>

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

namespace shng::detail::maps {
    /// Describes the mapping that contains `address`, merged with neighbouring mappings that
    /// touch it and share its protection, or the gap around `address` as a free region.
    /// Streams `/proc/self/maps`, or `/proc/thread-self/maps` if that reads empty because the
    /// thread-group leader has exited, through a stack buffer and never touches the heap.
    auto find(std::uintptr_t address) -> std::expected<os::region, error>;
} // namespace shng::detail::maps
