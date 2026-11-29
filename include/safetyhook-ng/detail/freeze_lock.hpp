#pragma once

#include <cstdint>

#include <safetyhook-ng/config.hpp>

namespace shng::detail {
    /// Takes the process-wide lock that every freezing thread policy holds from before its
    /// freeze until after its thaw, so two installs never freeze at once. Recursive for the
    /// owning thread; other threads spin until it is free. Allocates nothing.
    SHNG_API void freeze_lock_acquire();

    /// freeze_lock_acquire that gives up after `timeout_ms`. Returns true if the calling thread
    /// now owns the lock (immediately, if it already did); false leaves nothing to release.
    SHNG_API auto freeze_lock_try_acquire(std::uint32_t timeout_ms) -> bool;

    /// Undoes one freeze_lock_acquire by the calling thread, which must own the lock.
    SHNG_API void freeze_lock_release();
} // namespace shng::detail
