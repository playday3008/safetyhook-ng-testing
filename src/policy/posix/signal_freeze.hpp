#pragma once

#include <csignal>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>
#include <sys/types.h>
#include <ucontext.h>

#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

/// The signal freeze behind each OS's signal_stop thread policy. run() holds the OS-neutral
/// state machine; the backend functions below are defined once per OS. The ones the signal
/// handler calls (wait, ip, sp, set_ip) are async-signal-safe, and none of them takes a userspace
/// lock or touches the heap.
namespace shng::detail::freeze {
    /// Most threads one freeze tracks, the freezing thread aside.
    inline constexpr std::size_t k_max_threads = 4096;

    /// What one reading of a thread says about the stop signal and its scheduling.
    struct thread_sample {
        bool          blocked {};  // stop signal in the thread's mask
        bool          internal {}; // mask shows a libc-internal block
        bool          worker {};   // kernel worker of the process; runs no user code
        bool          asleep {};   // in an interruptible sleep or stopped
        bool          pending {};  // stop signal queued to the thread, read with `blocked`
        std::uint64_t cpu_ns {};   // CPU time the thread has consumed
        bool          valid {};    // false if it could not be read
    };

    /// Reads the thread just listed now.
    using sample_fn = function_ref<thread_sample()>;

    /// Called for each thread a listing reports, the calling thread included. An error stops
    /// the listing.
    using thread_fn = function_ref<std::expected<void, error>(pid_t tid, sample_fn sample)>;

    /// Calls `fn` for every thread of the process; `sample` reads that thread as sample() does
    /// for `sig`. Returns whether the listing is complete: false if it may have missed a live
    /// thread, so the freeze lists again. Fails with errc::thread_freeze_failed if the threads
    /// cannot be listed, or with the error `fn` returned.
    auto enumerate(int sig, thread_fn fn) -> std::expected<bool, error>;

    /// The id of the calling thread, as enumerate() reports it.
    auto self() -> pid_t;

    /// Queues the signal `info` describes (si_signo, si_code SI_QUEUE, si_pid, si_uid and
    /// si_value) to thread `tid` of this process. Returns 0 or an errno value; ESRCH means the
    /// thread is gone.
    auto send(pid_t tid, const siginfo_t &info) -> int;

    /// Reads thread `tid` now: whether it has `sig` blocked, so it cannot take the signal before
    /// it unblocks it, whether an instance of `sig` is queued to it, and how it is scheduled.
    /// The mask and the queued signals come from one reading. A sample that cannot be read has
    /// `valid` false and every other field zero.
    auto sample(pid_t tid, int sig) -> thread_sample;

    /// Starts one pass of the arrival wait over the pending slots. Until the next call,
    /// sample() may answer from a single reading of the thread list, so a pass costs at most
    /// one listing.
    void begin_pass();

    /// `gone` once a thread has been reaped, so its tid may be reused; `exited` while it still
    /// holds its tid but has exited, and accepts signals without ever taking them.
    enum class liveness : std::uint8_t { running, exited, gone };

    /// The liveness of thread `tid` of process `pid`.
    auto liveness_of(pid_t pid, pid_t tid) -> liveness;

    /// Sleeps while `*word` equals `value`; may return early.
    void wait(std::uint32_t *word, std::uint32_t value);

    /// Wakes every thread sleeping on `word` in wait().
    void wake_all(std::uint32_t *word);

    /// The instruction pointer saved in a signal context.
    auto ip(const ucontext_t &uc) -> std::uintptr_t;

    /// The stack pointer saved in a signal context.
    auto sp(const ucontext_t &uc) -> std::uintptr_t;

    /// Sets the instruction pointer a signal context resumes at.
    void set_ip(ucontext_t &uc, std::uintptr_t ip);

    /// First step of the stop signal's handler: undoes what prepare_return() did to the context
    /// of a thread that has not yet left the handler's return path, so ip(), set_ip() and
    /// prepare_return() see where the thread really is. Defined per OS; a no-op except on
    /// FreeBSD ARM32.
    void unwind_return(ucontext_t &uc);

    /// Last step of the stop signal's handler, after any remap: adjusts `uc` so the kernel can
    /// return to it. Defined per OS; a no-op except on FreeBSD ARM32.
    void prepare_return(ucontext_t &uc);

    /// Installs `ours` on the first real-time signal in [SIGRTMIN + offset, SIGRTMAX] whose
    /// action is SIG_DFL and returns that signal, with the action it replaced in `old`; 0 if
    /// none is free. The one rule by which the library takes a signal for itself. A signal the
    /// host consumes with sigwaitinfo or a signalfd while its action stays SIG_DFL is taken like
    /// any other.
    auto claim_signal(int offset, const struct sigaction &ours, struct sigaction &old) -> int;

    /// Gives back a signal claim_signal() returned: discards every instance still pending, on
    /// any thread, then restores `old`.
    void release_signal(int sig, const struct sigaction &old);

    /// The signal run() keeps claimed for threads a finished freeze went on without, which the
    /// next freeze with offset 0 uses; 0 if none is kept.
    auto kept_signal() -> int;

    /// Registers, once per process, the fork handlers that hand the freeze lock to the forking
    /// thread in the child, or free it there, and drop in the child what run() kept for threads
    /// of the parent. The freeze calls it, and so does publish() of a breakpoint hook, whose
    /// settling takes the freeze lock. Called before the freeze lock is taken: pthread_atfork
    /// takes libc's atfork lock, which a forking thread holds while its prepare handlers wait for
    /// other locks. Fails with errc::bad_allocation or errc::not_supported, with the error of
    /// pthread_atfork in `os_code`.
    auto ensure_fork_handler() -> std::expected<void, error>;

    /// Parks every other thread of the process in a handler on a free real-time signal in
    /// [SIGRTMIN + offset, SIGRTMAX] while `fn` runs, and remaps their instruction pointers
    /// through `maps` once `fn` succeeded. A thread it goes on without that still holds the
    /// signal is remapped when it takes it. The contract is the one threads::linux_signal_stop
    /// documents. Call ensure_fork_handler() first.
    auto run(int                                        offset,
             std::span<const threads::ip_map>           maps,
             function_ref<std::expected<void, error>()> fn,
             const options                             &o) -> std::expected<void, error>;
} // namespace shng::detail::freeze
