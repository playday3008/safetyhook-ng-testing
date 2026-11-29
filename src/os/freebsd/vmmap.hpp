#pragma once

#include <expected>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>

#include "os/posix/regions.hpp"

namespace shng::detail::vmmap {
    /// regions::for_each_mapping over `kern.proc.vmmap`, which also calls `after_probe` once
    /// between the size probe and the first read of the listing, and counts each read of the
    /// listing in `reads`. A seam for testing the retry when mappings are added during a walk.
    auto for_each_mapping(regions::mapping_fn fn, function_ref<void()> after_probe, unsigned &reads)
        -> std::expected<void, error>;
} // namespace shng::detail::vmmap
