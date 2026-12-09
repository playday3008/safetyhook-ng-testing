#pragma once

#include <expected>
#include <span>

#include <windows.h>

#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

namespace shng::detail {
#ifdef _MSC_VER
#    pragma warning(push)
#    pragma warning(disable : 4324)
#endif
    /// A thread win_suspend_all_visit() holds suspended.
    struct frozen_thread {
        /// What the visit's `context_flags` select of the thread's context, as it stopped.
        CONTEXT ctx;
        HANDLE  handle;
        DWORD   id;
        /// False if the thread was terminated while suspended.
        bool live;
    };
#ifdef _MSC_VER
#    pragma warning(pop)
#endif

    /// The freeze of threads::win_suspend_all, for work other than a patch: holding the freeze
    /// lock, suspends every other thread of the process, enumerating with `e` again until a
    /// pass finds no new thread, records the parts of each one's context that `context_flags`
    /// select, runs `fn` on them and resumes them. Fails as win_suspend_all_run() does, with
    /// `fn` not run. Allocates only before the first thread is suspended and after the last
    /// is resumed.
    auto
        win_suspend_all_visit(DWORD context_flags,
                              function_ref<std::expected<void, error>(std::span<frozen_thread>)> fn,
                              const options                                                     &o,
                              threads::enumerator e) -> std::expected<void, error>;
} // namespace shng::detail
