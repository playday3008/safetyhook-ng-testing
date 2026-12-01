#pragma once

#include <cstdint>

#include <expected>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>

#include "os/posix/regions.hpp"

namespace shng::detail {
    /// The highest address the library uses in a 32-bit ARM process, given the end of the
    /// highest mapping of the process (0 if none is known). The kernel maps the shared page just
    /// below the top of user space: VM_MAXUSER_ADDRESS, 0xBFC00000, under an arm kernel
    /// (sys/arm/include/vmparam.h), or FREEBSD32_MAXUSER, 4 GiB less a page, under the
    /// freebsd32 layer of an arm64 kernel (sys/arm64/arm64/elf32_machdep.c). A mapping that
    /// ends above the first means the second. Either limit less a page, as on the other
    /// architectures.
    constexpr auto freebsd_arm32_max_address(std::uint64_t highest_end, std::uint64_t page) noexcept
        -> std::uint64_t {
        constexpr std::uint64_t native = 0xBFC0'0000;
        if (highest_end > native) {
            return (std::uint64_t {1} << 32) - page - page;
        }
        return native - page;
    }
} // namespace shng::detail

namespace shng::detail::vmmap {
    /// regions::for_each_mapping over `kern.proc.vmmap`, which also calls `after_probe` once
    /// between the size probe and the first read of the listing, and counts each read of the
    /// listing in `reads`. A seam for testing the retry when mappings are added during a walk.
    auto for_each_mapping(regions::mapping_fn fn, function_ref<void()> after_probe, unsigned &reads)
        -> std::expected<void, error>;
} // namespace shng::detail::vmmap
