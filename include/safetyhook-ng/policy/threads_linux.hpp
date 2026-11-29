#pragma once

/// Linux thread policies.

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

namespace shng::detail {
    /// Non-template part of threads::linux_signal_stop. `offset` is added to SIGRTMIN.
    SHNG_API auto signal_stop_run(int                                                offset,
                                  std::span<const threads::ip_map>                   maps,
                                  detail::function_ref<std::expected<void, error>()> fn,
                                  const options &o) -> std::expected<void, error>;
} // namespace shng::detail

namespace shng::threads {
    /// Parks every other thread of the process in a signal handler while `fn` runs.
    ///
    /// Takes the first real-time signal in [SIGRTMIN + Offset, SIGRTMAX] whose disposition is
    /// SIG_DFL, so a signal the host uses is never touched, and installs a handler on it with
    /// SA_SIGINFO | SA_RESTART. Every thread listed in /proc/self/task is sent the signal and
    /// waits in the handler on a futex; the list is read again after each wave until a pass
    /// finds no new thread. A thread that has exited but is still listed, such as a zombie
    /// thread-group leader, is skipped. Once `fn` succeeds, a parked thread whose instruction
    /// pointer equals some `maps[i].from` resumes at `maps[i].to`; if `fn` fails, no thread is
    /// moved. The old action is restored, with any undelivered instance of the signal discarded,
    /// before returning.
    ///
    /// A thread whose SigBlk mask in /proc/self/task/<tid>/status has the signal cannot be
    /// interrupted, so it is not sent the signal and not waited for; every pass checks it again
    /// and signals it once it has unblocked the signal. Such threads are taken not to be
    /// executing the code being patched. That covers threads that block every signal, such as
    /// some runtimes' helper threads and the RCU thread of qemu-user, but it is a stated risk:
    /// a thread that runs the patched code, or unblocks the signal and reaches that code during
    /// `fn` after the last check, can execute a partly written patch.
    /// Under qemu-user the status file shows the emulator's host mask, in which the guest's
    /// real-time signals have other numbers, so a guest thread that blocks the signal is not
    /// seen as blocked and fails the freeze by timeout as below.
    ///
    /// Fails with errc::thread_freeze_failed, without calling `fn` and after releasing every
    /// parked thread, if no signal in the range is free, if some thread has not reached the
    /// handler within `o.freeze_timeout_ms` (for example because it sleeps uninterruptibly),
    /// or if the process has more than 4096 threads. Holds the freeze lock throughout, and
    /// allocates nothing and takes no other lock while any thread is parked.
    template<int Offset = 0>
    struct linux_signal_stop {
        static_assert(Offset >= 0);

        template<memory::memory_policy M>
        static auto run_frozen(std::span<const ip_map>                            maps,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &o) -> std::expected<void, error> {
            if constexpr (requires { M::prepare(); }) {
                M::prepare();
            }
            static_cast<void>(os::info());
            return detail::signal_stop_run(Offset, maps, fn, o);
        }
    };

    /// The thread policy default_policies uses on Linux.
    using platform_default = linux_signal_stop<>;

    static_assert(thread_policy<linux_signal_stop<>>);
} // namespace shng::threads
