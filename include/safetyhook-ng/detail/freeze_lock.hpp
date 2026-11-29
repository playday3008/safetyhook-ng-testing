#pragma once

#include <safetyhook-ng/config.hpp>

namespace shng::detail {
    /// Takes the process-wide lock that every freezing thread policy holds from before its
    /// freeze until after its thaw, so two installs never freeze at once. Recursive for the
    /// owning thread; other threads spin until it is free. Allocates nothing.
    SHNG_API void freeze_lock_acquire();

    /// Undoes one freeze_lock_acquire by the calling thread, which must own the lock.
    SHNG_API void freeze_lock_release();
} // namespace shng::detail
