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
    /// new thread. The kernel fills the snapshot under the process lock, so it never misses a live
    /// thread. Once `fn` succeeds, a parked thread whose instruction pointer equals some
    /// `maps[i].from` resumes at `maps[i].to`; if `fn` fails, no thread is moved by this freeze's
    /// maps. The old action is restored, with any undelivered instance of the signal discarded,
    /// before returning, unless a thread left behind still holds the signal (see below).
    ///
    /// A real-time signal that the host reads with sigwaitinfo, sigtimedwait or a signalfd while
    /// its action stays SIG_DFL looks free, so the freeze can take it, and giving it back discards
    /// every instance still pending, those the host has not read yet. Give such a signal a handler,
    /// or choose `Offset` past it. A signal kept claimed for a thread left behind (see below) stays
    /// claimed, and exposed to this, for as long as it is kept.
    ///
    /// Every thread is sent the signal, and one that has it blocked takes it the moment it unblocks
    /// it. libthr's pthread_create does not block signals around the thr_new call: the new thread
    /// starts with its creator's mask and can take the signal from its first instruction in user
    /// mode. libthr defers signals inside its own critical sections (internal locks, the rtld bind
    /// lock) itself, which ki_sigmask does not show, so a thread inside one is waited for in full
    /// and parks as it leaves. A thread whose ki_sigmask in the snapshot already had the signal
    /// when it was found, and has had it at every poll since, cannot have taken it, and each poll
    /// judges it by that mask:
    /// - A libc-internal block: the mask holds SIGTHR, which libthr keeps out of every mask an
    ///   application sets and blocks only itself, for example while it enters a signal handler it
    ///   wraps. A thread created suspended (pthread_attr_setcreatesuspend_np) is one: its creator
    ///   blocks every signal but SIGTRAP from just before thr_new until it returns, and the new
    ///   thread keeps them blocked until thread_start restores its mask, which happens only once
    ///   the thread is resumed. Such a thread is never left behind: the freeze waits for it to
    ///   unblock the signal and park, so a freeze fails by timeout while a thread created suspended
    ///   has not been resumed.
    /// - Any other block: the thread is left behind once two polls in a row find it asleep (off CPU
    ///   in an interruptible sleep, or stopped) with no CPU time used since the poll before, or
    ///   once it has used 10 ms of CPU time since it was found. Until then it is waited for.
    /// Once every thread still awaited is one these rules leave behind, and a poll finds as many
    /// threads parked or exited as the poll before, the freeze goes on without them, their signal
    /// still queued (if one unblocks it while `fn` runs, it parks then; for one that unblocks it
    /// later, see below). A thread these rules still wait for at `o.freeze_timeout_ms` fails the
    /// freeze.
    ///
    /// A thread that blocks the signal only after it was sent it is not left behind in that pass,
    /// as it may have taken the signal in sigwaitinfo. If such a thread is among the threads still
    /// awaited and none of them unblocks the signal within a few milliseconds, the freeze gives the
    /// pass up: it lets every parked thread go, discards the signals it sent, leaves every thread
    /// running for about 2 ms and starts over from a fresh snapshot, all within
    /// `o.freeze_timeout_ms`. If the thread still has the signal blocked when the fresh snapshot
    /// finds it, it reads blocked when found in that pass and the rules above apply to it. The wait
    /// before a pass is given up doubles with each retry, so a thread that is only slow to take the
    /// signal is waited for longer each time. This frees a thread that waits, with the signal
    /// blocked, for one the pass parked.
    ///
    /// The remaining risk is a thread left behind: it is not stopped. One left asleep can be woken
    /// while `fn` runs, and one left after it used 10 ms of CPU time runs throughout. If such a
    /// thread runs the code being patched meanwhile, it can execute a partly written patch, and any
    /// thread it creates after the last pass is never sent the signal and runs freely. That
    /// includes a thread running a signal handler whose sa_mask includes the stop signal, and
    /// threads that block every signal libthr lets them block. A thread that waits for real-time
    /// signals with sigwaitinfo or sigtimedwait while blocking them can receive the stop signal.
    /// The wait unblocks them, so such a thread can take one instance of the stop signal per pass
    /// and the pass is given up; the freeze fails by timeout if every pass finds that thread back
    /// in the wait.
    ///
    /// A thread left behind that still holds its signal when the freeze ends is moved when it takes
    /// it. If `fn` succeeded with maps, the freeze keeps them, and the handler moves the context
    /// the late signal interrupted through them and through those of every later freeze that kept
    /// its own, oldest first; if a freeze is running then, the thread also parks in it and is moved
    /// through its maps last. The context waited with the signal blocked, so it has not moved since
    /// the freeze went on: the case this serves is a thread whose context sits at some
    /// `maps[i].from` while it runs a signal handler whose sa_mask holds the stop signal, which
    /// takes the signal as that handler returns, before the context runs again. A later freeze
    /// queues no second instance to a thread that still holds one, and keeps its maps for that
    /// thread as well. A thread that takes its instance in sigwaitinfo is not moved. So the signal
    /// can stay claimed, with the handler installed, after `run_frozen` returns, for as long as a
    /// thread left behind by a freeze with maps still holds it; later freezes use the same signal,
    /// except one whose range leaves it out, which gives it back first, keeping nothing. It is
    /// given back, with any undelivered instance discarded, at the end of the first freeze that
    /// finds every such thread served or gone, when the library is unloaded or the process exits,
    /// and in the child of fork(). Each freeze keeps at most 64 maps for at most 8 threads, and at
    /// most 4 freezes are kept at a time. A freeze that needs more, or finds 4 kept, keeps nothing:
    /// it gives the signal back as above, and every thread kept so far resumes without the kept
    /// maps, as one left behind does when nothing is kept, and so does every thread kept once 16384
    /// passes have run since the signal was last given back. A kept thread that parks as a late
    /// thread in the freeze that keeps nothing is moved by that freeze's maps alone. A host that
    /// installs its own handler on the kept signal receives the instances still queued, SI_QUEUE
    /// from this process; the next freeze finds the handler gone, forgets everything kept without
    /// restoring an action, and claims a signal anew. A thread stopped (SIGSTOP or a debugger)
    /// inside the handler holds up freezes: one stopped while a freeze releases its threads keeps
    /// that freeze, and with it `run_frozen` and the freeze lock, waiting until the thread
    /// continues, as a stopped parked thread does; one stopped between freezes, while it applies
    /// kept maps, fails the next freeze at `o.freeze_timeout_ms`.
    ///
    /// Only the context the signal interrupted is moved. A parked thread that was itself inside
    /// another signal handler returns to that handler, and the context the handler interrupted
    /// keeps its instruction pointer, which may be some `maps[i].from`. So a freeze with maps does
    /// not call `fn` while a thread it parked shows it was inside another handler: the stack
    /// pointer the signal interrupted lies on the thread's registered alternate signal stack, or
    /// the interrupted mask holds SIGSEGV, SIGBUS, SIGILL, SIGFPE or SIGTRAP while that signal's
    /// action is a handler, as it does inside that handler unless it runs with SA_NODEFER. The
    /// freeze then gives the pass up as above, and fails at `o.freeze_timeout_ms` if every pass
    /// finds such a thread. A freeze with maps also fails at `o.freeze_timeout_ms` when a parked
    /// thread runs ordinary code on its registered alternate stack, or blocks a handled fault
    /// signal outside any handler. A freeze with no maps goes on. A thread that parks only once the
    /// freeze went on, because it unblocked the signal while `fn` runs, is not checked and cannot
    /// fail it. Not detected, and so a remaining risk: a thread inside another handler that neither
    /// runs on the alternate stack nor handles one of those signals without SA_NODEFER.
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
    /// Fails with errc::thread_freeze_failed, without calling `fn` and after releasing every parked
    /// thread, if no signal in the range is free, if the snapshot cannot be read, if some thread
    /// has not reached the handler within `o.freeze_timeout_ms` (for example the parent side of a
    /// vfork, which sleeps uninterruptibly until the child execs or exits), or if the process has
    /// more than 4096 threads. Holds the freeze lock throughout. The snapshot buffer is mapped
    /// before the first signal is sent and unmapped after the thaw; a pass that outgrows it maps a
    /// larger one, with system calls only. Allocates nothing from the heap and takes no other lock
    /// while any thread is parked. Outside that window it may: the first freeze registers its fork
    /// handlers with pthread_atfork before it takes the freeze lock, and the first freeze that
    /// keeps a signal registers its teardown with std::atexit after it has released every thread;
    /// either may allocate from libc and take libc locks.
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
