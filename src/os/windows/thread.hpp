#pragma once

#include <windows.h>

namespace shng::detail {
    /// Whether `thread` has exited or is terminating. SuspendThread, GetThreadContext and
    /// SetThreadContext fail with ERROR_ACCESS_DENIED on a terminating thread before its handle
    /// is signaled, and such a thread runs no user code again, so it counts as ended. The handle
    /// needs SYNCHRONIZE and THREAD_QUERY_LIMITED_INFORMATION.
    auto thread_ended(HANDLE thread) -> bool;
} // namespace shng::detail
