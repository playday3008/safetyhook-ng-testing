#pragma once

#include <cstdint>

#include <shng/config.hpp>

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

#ifndef _WIN32
    /// In the child of fork(), whose one thread is the one that forked, `forking_thread` by its
    /// id in the parent: keeps the lock for it under its new id if it owned it, and frees the
    /// lock of any other owner, which does not exist in the child. Async-signal-safe. Internal
    /// to the library.
    void freeze_lock_after_fork_child(std::uint32_t forking_thread);
#endif
} // namespace shng::detail
