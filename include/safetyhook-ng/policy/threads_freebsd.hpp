#pragma once

/// FreeBSD thread policies.

#include <safetyhook-ng/config.hpp>
// Only reached from threads.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::threads {
    /// threads::none until the FreeBSD signal freeze, freebsd_signal_stop, takes its place: hooks
    /// installed with the default policies on FreeBSD freeze no thread yet.
    using platform_default = none;
} // namespace shng::threads
