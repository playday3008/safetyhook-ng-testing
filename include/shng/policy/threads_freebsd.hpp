#pragma once

/// FreeBSD thread policies.

#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/memory.hpp>
// Only reached from threads.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <shng/policy/threads.hpp>

namespace shng::detail {
    /// Non-template part of threads::freebsd_signal_stop. `offset` is added to SIGRTMIN.
    SHNG_API auto freebsd_signal_stop_run(int                                                offset,
                                          std::span<const threads::ip_map>                   maps,
                                          detail::function_ref<std::expected<void, error>()> fn,
                                          const options &o) -> std::expected<void, error>;
} // namespace shng::detail

namespace shng::threads {
    /// Parks every other thread of the process in a signal handler while `fn` runs.
    ///
    /// Takes the first real-time signal in [SIGRTMIN + Offset, SIGRTMAX] whose disposition is
    /// SIG_DFL, so a signal the host uses is never touched, and installs a handler on it with
    /// SA_SIGINFO | SA_ONSTACK | SA_RESTART. Every thread in a kern.proc.pid snapshot taken with
    /// KERN_PROC_INC_THREAD is sent the signal with a thread-directed sigqueue and waits in the
    /// handler on a umtx word; the snapshot is taken again after each wave until a pass finds no
    /// new thread. The kernel fills the snapshot under the process lock, so it never misses a
    /// live thread. Once `fn` succeeds, a parked thread whose instruction pointer equals some
    /// `maps[i].from` resumes at `maps[i].to`; if `fn` fails, no thread is moved. The old action
    /// is restored, with any undelivered instance of the signal discarded, before returning.
    ///
    /// Every thread is sent the signal, and one that has it blocked takes it the moment it unblocks
    /// it. A thread whose ki_sigmask in the snapshot already had the signal when it was found, and
    /// still has it, is waited for only briefly: once every thread still awaited is such a thread,
    /// the freeze waits a grace of a few milliseconds (never past `o.freeze_timeout_ms`) and goes
    /// on without them, their signal still queued (if one unblocks it while `fn` runs, it parks
    /// then; otherwise the final SIG_IGN discards it). A thread that blocks the signal only after
    /// it was sent it is not left behind in that pass, as it may have taken the signal in
    /// sigwaitinfo. If such a thread is among them once the grace has passed, the freeze gives the
    /// pass up: it lets every parked thread go, discards the signals it sent, leaves every thread
    /// running for about 2 ms and starts over from a fresh snapshot, all within
    /// `o.freeze_timeout_ms`. If the thread still has the signal blocked when the fresh snapshot
    /// finds it, it reads blocked when found in that pass and the rule above applies to it: once
    /// the grace ends, the freeze goes on without it and `fn` runs while it runs. The grace before
    /// a pass is given up doubles with each retry, so a thread that is only slow to take the
    /// signal is waited for longer each time. This frees a thread that waits, with the signal
    /// blocked, for one the pass parked. libthr's pthread_create does not block signals around the
    /// thr_new call: the new thread starts with its creator's mask and can take the signal from its
    /// first instruction in user mode. The exception is a thread created suspended
    /// (pthread_attr_setcreatesuspend_np): its creator blocks every signal but SIGTRAP from just
    /// before thr_new until it returns, and the new thread keeps them blocked until thread_start
    /// restores its mask, which happens only once the thread is resumed. The grace covers the
    /// creator; the new thread is left behind while it stays suspended, inside libthr, and runs
    /// freely once resumed after the last pass. libthr defers signals inside its own critical
    /// sections (internal locks, the rtld bind lock) itself, which ki_sigmask does not show, so a
    /// thread inside one is waited for in full and parks as it leaves. The remaining risk is a
    /// thread that was blocked when found and stays blocked past the grace: it is not stopped, so
    /// if it runs the code being patched meanwhile, it can execute a partly written patch, and any
    /// thread it creates after the last pass is never sent the signal and runs freely. That
    /// includes a thread running a signal handler whose sa_mask includes the stop signal (it reads
    /// blocked when found and is left behind once the grace ends, though it may run any code from
    /// the handler meanwhile), a creator that stays inside the suspended-creation window past the
    /// grace, and threads that block every signal. A thread that waits for real-time signals with
    /// sigwaitinfo or sigtimedwait while blocking them can receive the stop signal. The wait
    /// unblocks them, so such a thread can take one instance of the stop signal per pass and the
    /// pass is given up; the freeze fails by timeout if every pass finds that thread back in the
    /// wait.
    ///
    /// On ARM32, an arm64 kernel cannot return a 32-bit thread to Thumb state from a signal
    /// handler: freebsd32_sigreturn ends the process with exit status 0 instead. So the handler
    /// resumes a thread stopped in Thumb code through an A32 stub that pops the resume address,
    /// one word below the thread's stack pointer, and branches to it. A thread stopped inside an
    /// IT block cannot be resumed that way, as ITSTATE cannot be restored outside an exception
    /// return, so its context is left as it is: under an arm64 kernel that ends the process. A
    /// native arm kernel returns to either state, and the stub costs one load there.
    ///
    /// The kernel refuses a queued signal while kern.sigqueue.max_pending_per_proc of them (128 by
    /// default) are pending in the process, so a wave larger than that waits for parked threads to
    /// take theirs, up to `o.freeze_timeout_ms`. If that many stay pending, for example because
    /// that many threads keep the signal blocked, the freeze fails by timeout.
    ///
    /// Fails with errc::thread_freeze_failed, without calling `fn` and after releasing every
    /// parked thread, if no signal in the range is free, if the snapshot cannot be read, if some
    /// thread has not reached the handler within `o.freeze_timeout_ms` (for example the parent
    /// side of a vfork, which sleeps uninterruptibly until the child execs or exits), or if the
    /// process has more than 4096 threads. Holds the freeze lock throughout. The snapshot buffer is
    /// mapped before the first signal is sent and unmapped after the thaw; a pass that outgrows it
    /// maps a larger one, with system calls only. Allocates nothing from the heap and takes no
    /// other lock while any thread is parked.
    /// The calling thread cannot be cancelled while it runs.
    template<int Offset = 0>
    struct freebsd_signal_stop {
        static_assert(Offset >= 0);

        /// `Offset`, for what else takes a signal by this policy's rule: a breakpoint hook's
        /// reset() does, for as long as it waits for threads to leave the trap handler.
        static constexpr int signal_offset = Offset;

        template<memory::memory_policy M>
        static auto run_frozen(std::span<const ip_map>                            maps,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &o) -> std::expected<void, error> {
            if constexpr (requires { M::prepare(); }) {
                M::prepare();
            }
            static_cast<void>(os::info());
            return detail::freebsd_signal_stop_run(Offset, maps, fn, o);
        }
    };

    /// The thread policy default_policies uses on FreeBSD.
    using platform_default = freebsd_signal_stop<>;

    static_assert(thread_policy<freebsd_signal_stop<>>);
} // namespace shng::threads
