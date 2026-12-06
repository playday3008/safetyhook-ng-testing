#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>
// Only reached from threads.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/threads.hpp>

/// Windows thread policies.

namespace shng::threads {
    /// How win_suspend_all finds the threads of the process.
    enum class enumerator : std::uint8_t {
        /// NtGetNextThread, which takes no user-mode lock.
        nt_get_next_thread,
        /// CreateToolhelp32Snapshot, which may take the process heap lock while other threads
        /// are already suspended. The freeze therefore holds that lock from before the first
        /// suspend until after the last resume, so installing while holding it deadlocks.
        toolhelp,
    };
} // namespace shng::threads

namespace shng::detail {
    /// Signature-independent part of threads::win_trap. `protect` and `restore` come from the
    /// memory policy; `restore_code` is the address of `restore`, used to keep its module
    /// executable.
    SHNG_API auto win_trap_run(std::span<const threads::ip_map>           maps,
                               function_ref<std::expected<void, error>()> fn,
                               const options                             &o,
                               auto (*protect)(std::uintptr_t, std::size_t, os::access)
                                   ->std::expected<memory::restore_token, error>,
                               void (*restore)(const memory::restore_token &))
        -> std::expected<void, error>;

    /// Signature-independent part of threads::win_suspend_all.
    SHNG_API auto win_suspend_all_run(std::span<const threads::ip_map>           maps,
                                      function_ref<std::expected<void, error>()> fn,
                                      const options                             &o,
                                      threads::enumerator e) -> std::expected<void, error>;
} // namespace shng::detail

namespace shng::threads {
    /// Makes the pages holding the patched bytes and the trampolines non-executable while `fn`
    /// runs. A thread that executes there faults into a vectored handler and waits until `fn`
    /// has returned and the pages are restored, then resumes with its instruction pointer
    /// remapped through `maps` if `fn` succeeded. A fault by the installing thread itself gives
    /// that page its protection back and continues, so the install still succeeds when the
    /// installer runs code on a trapped page.
    ///
    /// Before `fn`, a sweep suspends each other thread just long enough to read its context and
    /// keeps suspended only those standing on a `from` address, which no fault would reveal
    /// because they are not running; they are remapped and resumed after `fn`. No thread is
    /// frozen as a whole set, as win_suspend_all does.
    ///
    /// Best-effort, and opt-in rather than the default: a fault the system dispatches only after
    /// the trap has ended, beyond a grace period sized from the dispatch delays seen so far, is
    /// retried without a remap, so that thread can run patched or freed bytes. Pages of ntdll,
    /// of the module holding this library and of the module holding the memory policy are never
    /// trapped, since the fault path runs their code; a write with a `from` or `to` address on
    /// such a page (hooking or unhooking a function there) runs as win_suspend_all instead.
    ///
    /// Every wait of the installer is bounded: the one for the freeze lock by
    /// options::lock_timeout_ms, the others by options::freeze_timeout_ms. If the freeze lock
    /// is not free in time, or the sweep does not finish, meets a thread it cannot inspect, or
    /// finds more than 64 threads on `from` addresses, everything is released and
    /// errc::thread_freeze_failed is returned with `fn` not run. A thread waiting in the handler
    /// has no timeout of its own, since releasing it early would let it run into the patch; it
    /// waits only as long as the installer's bounded steps. After `fn`, the waits for late
    /// faults get at least the grace period whatever the timeout, and a timeout only cuts them
    /// short: the patch is in place, and a thread still in the handler is left the trap's
    /// memory, which is then never freed.
    ///
    /// The vectored handler is registered by the first trap and stays registered, because a
    /// thread that faulted during a trap can reach it after the trap has ended. The first trap
    /// also registers an atexit function that removes it, which runs at process exit or, when
    /// the library is linked into a DLL, when that DLL is unloaded. Every trap after that runs
    /// as win_suspend_all, so a static hook destroyed later still freezes threads without
    /// registering a handler again. A 32-bit process running without DEP, where a
    /// non-executable page still executes, also gets win_suspend_all.
    ///
    /// On ARM64 this policy is win_suspend_all<>: the trap's fault handling and thread sweep
    /// are written for x86 and x64 contexts and the TEB layout there.
    struct win_trap {
        template<memory::memory_policy M>
        static auto run_frozen(std::span<const ip_map>                            maps,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &o) -> std::expected<void, error> {
            if constexpr (requires { M::prepare(); }) {
                M::prepare();
            }
            return detail::win_trap_run(maps, fn, o, &M::protect, &M::restore);
        }
    };

    /// Suspends every other thread of the process, enumerating again until a pass finds no new
    /// thread, runs `fn`, remaps the instruction pointer of each suspended thread through `maps`
    /// if `fn` succeeded, and resumes them. Fails with errc::thread_freeze_failed, with every
    /// thread resumed and `fn` not run, if the enumeration has not settled within
    /// options::freeze_timeout_ms, and without touching anything if the freeze lock is not free
    /// within options::lock_timeout_ms. Holds the freeze lock throughout.
    ///
    /// Under Wine (measured on 11.22, x64 and WoW64) a freeze can hang for good while another
    /// thread is creating a thread: GetThreadContext on the new thread, whose creator is
    /// suspended part way through creating it, never returns. Native Windows creates the thread
    /// in the kernel and is not affected.
    template<enumerator E = enumerator::nt_get_next_thread>
    struct win_suspend_all {
        template<memory::memory_policy M>
        static auto run_frozen(std::span<const ip_map>                            maps,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &o) -> std::expected<void, error> {
            if constexpr (requires { M::prepare(); }) {
                M::prepare();
            }
            return detail::win_suspend_all_run(maps, fn, o, E);
        }
    };

    /// The thread policy default_policies uses on Windows. win_suspend_all, because it stops
    /// every other thread whatever it is doing; win_trap is faster but best-effort (see there)
    /// and has to be chosen explicitly.
    using platform_default = win_suspend_all<>;

    static_assert(thread_policy<win_trap>);
    static_assert(thread_policy<win_suspend_all<>>);
    static_assert(thread_policy<win_suspend_all<enumerator::toolhelp>>);
} // namespace shng::threads
