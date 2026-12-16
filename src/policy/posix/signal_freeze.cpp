#include "policy/posix/signal_freeze.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>

#include <array>
#include <atomic>
#include <expected>
#include <limits>
#include <pthread.h>
#include <sched.h>
#include <span>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

#include <shng/detail/freeze_lock.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

#include "os/posix/pid.hpp"

namespace shng::detail::freeze {
    namespace {
        // A slot index must fit the low 16 bits of the signal value.
        static_assert(k_max_threads <= 0xFFFF);

        /// `gone` means reaped, so its tid may be reused; `zombie` still holds its tid (a
        /// thread-group leader that exited while other threads run) but runs no user code;
        /// `worker` is a kernel worker of the process, which runs no user code and is never sent
        /// the signal; `blocked` had the signal blocked from before it was sent it until the
        /// freeze went on without it, so it is no longer waited for.
        enum class slot_state : std::uint8_t { pending, arrived, gone, zombie, worker, blocked };

        /// How a pending slot's thread has blocked the signal since before it was sent it, as
        /// last sampled: not, by a libc-internal block, or otherwise.
        enum class block_class : std::uint8_t { none, internal, other };

        /// The grace retry_grace_ms() starts from.
        constexpr std::uint64_t k_retry_grace_ms = 5;

        /// CPU time a thread may use with the signal blocked throughout, since it was found,
        /// before it is taken for one that keeps the signal blocked and is left behind.
        constexpr std::uint64_t k_block_cpu_ns = 10'000'000;

        /// Consecutive polls that must find a blocked thread asleep, with no CPU time used since
        /// the poll before, for it to be left behind.
        constexpr std::uint8_t k_quiet_polls = 2;

        /// How long a freeze that gave up a pass leaves every thread running before the next
        /// pass, so a thread the last pass parked can do what another thread is waiting for.
        constexpr std::uint64_t k_retry_backoff_ms = 2;

        /// The grace a pass waits before it is given up for a slot that blocked the signal only
        /// after it was sent it: k_retry_grace_ms, doubled for every pass already given up, and
        /// never more than `cap_ms`. A thread waiting for one the pass parked is let go by the
        /// first retry, while one that is only slow to take the signal is waited for longer on
        /// every pass, so slow delivery does not fail every pass until the deadline.
        constexpr auto retry_grace_ms(std::uint32_t retries, std::uint64_t cap_ms)
            -> std::uint64_t {
            std::uint64_t grace = k_retry_grace_ms;
            for (std::uint32_t i = 0; i < retries && grace < cap_ms; ++i) {
                grace *= 2;
            }
            return grace < cap_ms ? grace : cap_ms;
        }
        static_assert(retry_grace_ms(0, 1000) == 5);
        static_assert(retry_grace_ms(1, 1000) == 10);
        static_assert(retry_grace_ms(3, 1000) == 40);
        static_assert(retry_grace_ms(8, 1000) == 1000);
        static_assert(retry_grace_ms(0xFFFFFFFFU, 1000) == 1000);
        static_assert(retry_grace_ms(0, 3) == 3);

        // Everything below is written only by the freeze lock owner, except where a handler is
        // named as a writer.

        /// Thread id of each slot.
        constinit std::array<pid_t, k_max_threads> g_tids {};
        /// slot_state of each slot; the handler of that slot's thread stores `arrived`.
        constinit std::array<std::atomic<slot_state>, k_max_threads> g_states {};
        /// block_class of each slot. Not `none` only while the thread has read blocked when
        /// found, before it was sent the signal, and at every poll since, which is taken to mean
        /// it has not received the signal yet. Only such a slot may become `blocked`.
        constinit std::array<block_class, k_max_threads> g_block_class {};
        /// CPU time of each slot's thread when it was found.
        constinit std::array<std::uint64_t, k_max_threads> g_cpu_first {};
        /// CPU time of each slot's thread at the last poll.
        constinit std::array<std::uint64_t, k_max_threads> g_cpu_last {};
        /// Consecutive polls that found each slot's thread asleep with no CPU time used since
        /// the poll before.
        constinit std::array<std::uint8_t, k_max_threads> g_quiet {};
        /// Generation in the high 16 bits, number of handlers inside the freeze in the low 16.
        /// A handler joins only while the generation matches the one in its signal value, so a
        /// late signal from an earlier freeze, or one arriving after this freeze has closed,
        /// touches nothing.
        constinit std::atomic<std::uint32_t> g_state {0};
        /// Wait word: 0 while handlers must wait, 1 once they may leave.
        alignas(std::atomic_ref<std::uint32_t>::required_alignment) constinit std::uint32_t
            g_release {0};
        /// Whether handlers apply g_maps on leaving, set only after fn succeeded.
        constinit std::atomic<bool>      g_apply {false};
        constinit const threads::ip_map *g_maps      = nullptr;
        constinit std::size_t            g_map_count = 0;
        /// Whether a thread that joined this pass was inside another signal handler; a handler
        /// stores true.
        constinit std::atomic<bool> g_nested {false};
        /// The synchronous fault signals whose action is a handler, read before the first signal
        /// of a freeze is sent.
        constinit sigset_t g_fault_handled {};

        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
        static_assert(std::atomic<slot_state>::is_always_lock_free);
        static_assert(std::atomic<bool>::is_always_lock_free);

        void remap(void *context) {
            auto      &uc = *static_cast<ucontext_t *>(context);
            const auto at = ip(uc);
            for (const threads::ip_map &m : std::span {g_maps, g_map_count}) {
                if (m.from == at) {
                    set_ip(uc, m.to);
                    return;
                }
            }
        }

        /// The signals a fault or a debugger raises synchronously.
        constexpr std::array k_fault_signals {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};

        /// True if the context the stop signal interrupted shows it was itself inside a signal
        /// handler: its stack pointer is on the alternate signal stack, or its mask holds a fault
        /// signal whose action is a handler, which a thread does not block outside that handler.
        auto nested(const ucontext_t &uc) -> bool {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            const auto base = reinterpret_cast<std::uintptr_t>(uc.uc_stack.ss_sp);
            // FreeBSD keeps reporting the last registered range, with SS_DISABLE, once the
            // alternate stack is disabled.
            if ((uc.uc_stack.ss_flags & SS_DISABLE) == 0 && uc.uc_stack.ss_size != 0 &&
                sp(uc) - base < uc.uc_stack.ss_size) {
                return true;
            }
            for (const int sig : k_fault_signals) {
                if (sigismember(&g_fault_handled, sig) == 1 &&
                    sigismember(&uc.uc_sigmask, sig) == 1) {
                    return true;
                }
            }
            return false;
        }

        /// The stop signal's work: parks the thread for the freeze the signal belongs to, if it
        /// is still open, and remaps it once released.
        void park(const siginfo_t *info, void *context) {
            if (info->si_code != SI_QUEUE || info->si_pid != posix::self_pid()) {
                return;
            }
            const auto value = static_cast<std::uint32_t>(info->si_value.sival_int);
            const auto gen   = value >> 16;
            const auto slot  = value & 0xFFFFU;

            std::uint32_t s = g_state.load(std::memory_order_relaxed);
            do {
                if ((s >> 16) != gen || slot >= k_max_threads) {
                    return;
                }
            } while (!g_state.compare_exchange_weak(s,
                                                    s + 1,
                                                    std::memory_order_acquire,
                                                    std::memory_order_relaxed));

            // The release store below publishes it to the freezer.
            if (nested(*static_cast<const ucontext_t *>(context))) {
                g_nested.store(true, std::memory_order_relaxed);
            }
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_states[slot].store(slot_state::arrived, std::memory_order_release);
            const std::atomic_ref<std::uint32_t> release {g_release};
            while (release.load(std::memory_order_acquire) == 0) {
                wait(&g_release, 0);
            }
            if (g_apply.load(std::memory_order_relaxed)) {
                remap(context);
            }
            g_state.fetch_sub(1, std::memory_order_release);
        }

        /// Async-signal-safe: atomics and raw syscalls only.
        // NOLINTNEXTLINE(misc-const-correctness)
        void on_signal(int /*sig*/, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            auto     &uc          = *static_cast<ucontext_t *>(context);
            // A freeze can signal a thread that a previous one released before its handler
            // returned; the signal then arrives as the handler's return completes.
            unwind_return(uc);
            park(info, context);
            prepare_return(uc);
            errno = saved_errno;
        }

        /// Holds the freeze lock if it could be taken within options::lock_timeout_ms.
        class freeze_guard {
          public:
            explicit freeze_guard(std::uint32_t timeout_ms)
                : owned_(freeze_lock_try_acquire(timeout_ms)) {}
            ~freeze_guard() {
                if (owned_) {
                    freeze_lock_release();
                }
            }
            freeze_guard(const freeze_guard &)                     = delete;
            auto operator=(const freeze_guard &) -> freeze_guard & = delete;
            freeze_guard(freeze_guard &&)                          = delete;
            auto operator=(freeze_guard &&) -> freeze_guard &      = delete;

            [[nodiscard]] auto owned() const -> bool { return owned_; }

          private:
            bool owned_;
        };

        /// Disables cancellation of the calling thread for its lifetime: a cancel acting at a
        /// cancellation point while other threads are parked would leave them parked.
        class cancel_guard {
          public:
            cancel_guard() { pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_); }
            ~cancel_guard() { pthread_setcancelstate(old_, nullptr); }
            cancel_guard(const cancel_guard &)                     = delete;
            auto operator=(const cancel_guard &) -> cancel_guard & = delete;
            cancel_guard(cancel_guard &&)                          = delete;
            auto operator=(cancel_guard &&) -> cancel_guard &      = delete;

          private:
            int old_ {};
        };

        auto is_default(const struct sigaction &sa) -> bool {
            return (sa.sa_flags & SA_SIGINFO) == 0 && sa.sa_handler == SIG_DFL;
        }

        auto now_ms() -> std::uint64_t {
            timespec ts {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (static_cast<std::uint64_t>(ts.tv_sec) * 1000U) +
                   (static_cast<std::uint64_t>(ts.tv_nsec) / 1000000U);
        }

        struct session {
            int           sig {};
            std::uint32_t gen {};
            pid_t         pid {};
            pid_t         self {};
            uid_t         uid {};
            std::size_t   count {};
        };

        /// A tid whose slot is gone may have been reused by a new thread, so it counts as unknown.
        auto known(const session &f, pid_t tid) -> bool {
            for (std::size_t i = 0; i < f.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (g_tids[i] == tid &&
                    g_states[i].load(std::memory_order_relaxed) != slot_state::gone) {
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    return true;
                }
            }
            return false;
        }

        /// Sends the signal to the thread of `slot`, which is pending from here on unless the
        /// thread is gone. Returns 0 or an errno value other than ESRCH.
        auto signal_slot(const session &f, std::size_t slot) -> int {
            siginfo_t info;
            std::memset(&info, 0, sizeof(info));
            info.si_signo = f.sig;
            info.si_code  = SI_QUEUE;
            info.si_pid   = f.pid;
            info.si_uid   = f.uid;
            info.si_value.sival_int =
                static_cast<int>((f.gen << 16) | static_cast<std::uint32_t>(slot));
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_states[slot].store(slot_state::pending, std::memory_order_release);
            const int e = send(g_tids[slot], info);
            if (e == ESRCH) {
                g_states[slot].store(slot_state::gone, std::memory_order_relaxed);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                return 0;
            }
            return e;
        }

        /// Records the block state of the thread of `slot` from `s`, read before it is sent the
        /// signal. Returns false if the thread is a kernel worker: the slot is then `worker` and is
        /// not sent the signal.
        auto classify(std::size_t slot, const thread_sample &s) -> bool {
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (s.worker) {
                g_states[slot].store(slot_state::worker, std::memory_order_relaxed);
                return false;
            }
            if (!s.blocked) {
                g_block_class[slot] = block_class::none;
            } else {
                g_block_class[slot] = s.internal ? block_class::internal : block_class::other;
            }
            g_cpu_first[slot] = s.cpu_ns;
            g_cpu_last[slot]  = s.cpu_ns;
            g_quiet[slot]     = 0;
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return true;
        }

        struct scan_result {
            /// Threads given a slot and the signal.
            std::size_t added {};
            /// False if the listing may have missed a live thread.
            bool complete {};
        };

        /// Gives every listed thread that has no live slot a slot and the signal. Fails once
        /// `deadline` has passed and a thread still needs one: the freeze would time out after
        /// this scan anyway, and a slow listing must not stretch it by one send per thread.
        auto signal_new_threads(session &f, std::uint64_t deadline)
            -> std::expected<scan_result, error> {
            std::size_t added = 0;
            const auto  complete =
                enumerate(f.sig,
                          [&](pid_t tid, sample_fn sample_now) -> std::expected<void, error> {
                              if (tid == f.self || known(f, tid)) {
                                  return {};
                              }
                              if (f.count == k_max_threads || now_ms() >= deadline) {
                                  return make_error(errc::thread_freeze_failed);
                              }
                              const std::size_t slot = f.count++;
                              // Index bounded by the loop or capacity guard.
                              // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                              g_tids[slot] = tid;
                              // Sampled before the signal is sent: a thread blocking it then cannot
                              // be taking it.
                              if (!classify(slot, sample_now())) {
                                  return {};
                              }
                              ++added;
                              if (const int e = signal_slot(f, slot); e != 0) {
                                  return make_error(errc::thread_freeze_failed,
                                                    0,
                                                    static_cast<std::uint32_t>(e));
                              }
                              return {};
                          });
            if (!complete) {
                return std::unexpected {complete.error()};
            }
            return scan_result {.added = added, .complete = *complete};
        }

        /// How an arrival wait ended.
        enum class arrival : std::uint8_t {
            /// No slot is pending, or the only ones left were blocked before they were sent the
            /// signal and are now `blocked`.
            settled,
            /// `deadline` passed while a slot was still awaited.
            timed_out,
            /// Some slot blocked the signal only after it was sent it, and every pending slot has
            /// it blocked; the pass has to be given up and started again.
            retry,
        };

        /// What a poll of a slot that has read blocked since it was found concludes.
        enum class blocked_poll : std::uint8_t {
            /// The thread unblocked the signal, so it takes it and is waited for.
            unblocked,
            /// The freeze keeps waiting for the thread.
            holding,
            /// The freeze may go on without the thread.
            leavable,
        };

        /// Samples the thread of slot `i`, which has read blocked since it was found, and updates
        /// the slot's block_class, CPU time and quiet count. A libc-internal block holds the
        /// freeze; any other block makes the slot leavable once k_quiet_polls polls in a row found
        /// the thread asleep with no CPU time used since the poll before, or once the thread has
        /// used k_block_cpu_ns of CPU time since it was found.
        auto poll_blocked(const session &f, std::size_t i) -> blocked_poll {
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const thread_sample s = sample(g_tids[i], f.sig);
            if (!s.blocked) {
                g_block_class[i] = block_class::none;
                return blocked_poll::unblocked;
            }
            const bool quiet = s.asleep && s.cpu_ns == g_cpu_last[i];
            g_cpu_last[i]    = s.cpu_ns;
            if (s.internal) {
                g_block_class[i] = block_class::internal;
                g_quiet[i]       = 0;
                return blocked_poll::holding;
            }
            g_block_class[i] = block_class::other;
            if (!quiet) {
                g_quiet[i] = 0;
            } else if (g_quiet[i] < k_quiet_polls) {
                ++g_quiet[i];
            }
            const bool leavable = g_quiet[i] >= k_quiet_polls ||
                                  s.cpu_ns >= g_cpu_first[i] + k_block_cpu_ns;
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return leavable ? blocked_poll::leavable : blocked_poll::holding;
        }

        /// Waits until no slot is pending, checking `deadline` after every slot once the pass
        /// has found one still waiting. A pending slot whose thread has the signal blocked
        /// cannot take it until it unblocks it.
        /// - A slot that read blocked when found and at every poll since (g_block_class not
        ///   `none`) is polled with poll_blocked() every round. In a round where every pending slot
        ///   is such a slot and leavable, and as many slots had left `pending` as in the round
        ///   before, it moves them to `blocked` and returns `settled`. Their signal stays queued,
        ///   so each parks once it unblocks the signal while the freeze is open; the final SIG_IGN
        ///   discards it otherwise. The count keeps a reading that a thread parking or exiting
        ///   later in the same round made stale from leaving a thread: either can first wake a
        ///   thread sampled asleep on it. A round that still has a holding slot at `deadline`
        ///   returns `timed_out`.
        /// - If no slot is waiting and one blocked the signal only after it was sent it, it waits
        ///   `retry_grace` more, then returns `retry` (`timed_out` at the deadline). Such a thread
        ///   may be taking the signal or have taken it in sigwaitinfo, so this pass does not leave
        ///   it behind; it may also be waiting for a thread this pass parked, which only a fresh
        ///   pass lets go. A fresh pass that finds it still blocking the signal samples it as
        ///   blocked when found, so the first rule applies to it there.
        // One poll loop over the slots with the retry state; splitting it would spread them.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto wait_arrivals(const session &f, std::uint64_t deadline, std::uint64_t retry_grace)
            -> arrival {
            bool          settling = false;
            std::uint64_t settle_start {};
            // Matches no round's count, so the first round cannot leave a slot behind.
            std::size_t last_resolved = std::numeric_limits<std::size_t>::max();
            for (;;) {
                bool        waiting       = false;
                bool        holding       = false;
                bool        leaving       = false;
                bool        blocked_after = false;
                std::size_t resolved      = 0;
                begin_pass();
                for (std::size_t i = 0; i < f.count; ++i) {
                    // A waiting slot fails the pass at the deadline, so the rest need no look.
                    if (waiting && now_ms() >= deadline) {
                        return arrival::timed_out;
                    }
                    // Index bounded by the loop or capacity guard.
                    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    slot_state st = g_states[i].load(std::memory_order_acquire);
                    if (st == slot_state::pending) {
                        slot_state to = slot_state::pending;
                        switch (liveness_of(f.pid, g_tids[i])) {
                            case liveness::gone:
                                to = slot_state::gone;
                                break;
                            case liveness::exited:
                                to = slot_state::zombie;
                                break;
                            case liveness::running:
                                break;
                        }
                        if (to != slot_state::pending) {
                            g_states[i].compare_exchange_strong(st, to, std::memory_order_relaxed);
                            st = g_states[i].load(std::memory_order_acquire);
                        }
                    }
                    if (st == slot_state::arrived || st == slot_state::gone ||
                        st == slot_state::zombie) {
                        ++resolved;
                    } else if (st == slot_state::pending) {
                        if (g_block_class[i] != block_class::none) {
                            switch (poll_blocked(f, i)) {
                                case blocked_poll::unblocked:
                                    waiting = true;
                                    break;
                                case blocked_poll::holding:
                                    holding = true;
                                    break;
                                case blocked_poll::leavable:
                                    leaving = true;
                                    break;
                            }
                        } else if (!waiting) {
                            // Once a slot is waiting the pass cannot settle, so the masks of
                            // the slots after it need no reading.
                            if (sample(g_tids[i], f.sig).blocked) {
                                blocked_after = true;
                            } else {
                                waiting = true;
                            }
                        }
                        // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    }
                }
                const bool steady = resolved == last_resolved;
                last_resolved     = resolved;
                if (!waiting && !holding && !blocked_after && (!leaving || steady)) {
                    // Every slot still pending is leavable.
                    for (std::size_t i = 0; i < f.count; ++i) {
                        slot_state st = slot_state::pending;
                        // Index bounded by the loop.
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                        g_states[i].compare_exchange_strong(st,
                                                            slot_state::blocked,
                                                            std::memory_order_relaxed);
                    }
                    return arrival::settled;
                }
                const std::uint64_t now = now_ms();
                if (waiting) {
                    settling = false;
                } else if (!settling) {
                    settling     = true;
                    settle_start = now;
                } else if (blocked_after) {
                    if (now >= deadline) {
                        return arrival::timed_out;
                    }
                    if (now - settle_start >= retry_grace) {
                        return arrival::retry;
                    }
                }
                if ((waiting || holding) && now >= deadline) {
                    return arrival::timed_out;
                }
                sched_yield();
            }
        }

        /// Starts a pass under a new generation, with no slots. No handler is inside the freeze:
        /// the previous freeze or pass waited for all of them to leave.
        void open_pass(session &f) {
            f.gen   = ((g_state.load(std::memory_order_relaxed) >> 16) + 1) & 0xFFFFU;
            f.count = 0;
            g_apply.store(false, std::memory_order_relaxed);
            g_nested.store(false, std::memory_order_relaxed);
            std::atomic_ref<std::uint32_t> {g_release}.store(0, std::memory_order_relaxed);
            g_state.store(f.gen << 16, std::memory_order_seq_cst);
        }

        /// Lets every parked thread go, closes the generation so no late signal joins it, and
        /// waits for every handler that joined it to leave.
        void release_pass() {
            std::atomic_ref<std::uint32_t> {g_release}.store(1, std::memory_order_release);
            wake_all(&g_release);

            std::uint32_t s = g_state.load(std::memory_order_relaxed);
            while (
                !g_state.compare_exchange_weak(s,
                                               ((((s >> 16) + 1) & 0xFFFFU) << 16) | (s & 0xFFFFU),
                                               std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
            }
            while ((g_state.load(std::memory_order_acquire) & 0xFFFFU) != 0) {
                sched_yield();
            }
        }

        /// Sets SIG_IGN on `sig`, which discards every instance still pending, such as one
        /// sent to a thread that blocks the signal, then installs `next` again. Returns false
        /// if something other than the SIG_IGN was installed in between; that action is then
        /// put back.
        auto discard_pending(int sig, const struct sigaction &next) -> bool {
            struct sigaction ignore {};
            ignore.sa_handler = SIG_IGN;
            sigemptyset(&ignore.sa_mask);
            sigaction(sig, &ignore, nullptr);
            struct sigaction was {};
            sigaction(sig, &next, &was);
            if ((was.sa_flags & SA_SIGINFO) == 0 && was.sa_handler == SIG_IGN) {
                return true;
            }
            sigaction(sig, &was, nullptr);
            return false;
        }

        /// Signals other than the ones a fault or a debugger raises synchronously, which must
        /// stay deliverable.
        auto async_signals() -> sigset_t {
            sigset_t set;
            sigfillset(&set);
            for (const int sig : k_fault_signals) {
                sigdelset(&set, sig);
            }
            return set;
        }

        /// The fault signals whose action is a handler.
        auto fault_handled() -> sigset_t {
            sigset_t set;
            sigemptyset(&set);
            for (const int sig : k_fault_signals) {
                struct sigaction cur {};
                if (sigaction(sig, nullptr, &cur) != 0) {
                    continue;
                }
                // sa_handler and sa_sigaction share storage, and the kernel compares sa_handler
                // with SIG_DFL and SIG_IGN whatever the flags.
                if (cur.sa_handler != SIG_DFL && cur.sa_handler != SIG_IGN) {
                    sigaddset(&set, sig);
                }
            }
            return set;
        }
    } // namespace

    auto claim_signal(int offset, const struct sigaction &ours, struct sigaction &old) -> int {
        if (offset < 0 || offset > SIGRTMAX - SIGRTMIN) {
            return 0;
        }
        for (int s = SIGRTMIN + offset; s <= SIGRTMAX; ++s) {
            struct sigaction cur {};
            if (sigaction(s, nullptr, &cur) != 0 || !is_default(cur)) {
                continue;
            }
            if (sigaction(s, &ours, &old) != 0) {
                continue;
            }
            if (is_default(old)) {
                return s;
            }
            // Taken between the two calls.
            sigaction(s, &old, nullptr);
        }
        return 0;
    }

    void release_signal(int sig, const struct sigaction &old) {
        // SIG_IGN discards every instance still pending, such as one sent to a thread that
        // blocks the signal, which would otherwise hit the restored default action later.
        struct sigaction ignore {};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        sigaction(sig, &ignore, nullptr);
        sigaction(sig, &old, nullptr);
    }

    // The bounded lock take, signal claim, freeze passes, write and thaw share one freeze state,
    // so the steps stay in one body.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto run(int                                        offset,
             std::span<const threads::ip_map>           maps,
             function_ref<std::expected<void, error>()> fn,
             const options                             &o) -> std::expected<void, error> {
        const cancel_guard no_cancel;
        const freeze_guard guard {o.lock_timeout_ms};
        if (!guard.owned()) {
            return make_error(errc::thread_freeze_failed);
        }
        // The timeout runs from here, so claiming the signal counts toward it as well.
        const std::uint64_t deadline = now_ms() + o.freeze_timeout_ms;

        // While frozen, the installer takes no signal: a host handler could run the target, and
        // another freezer's signal would park the installer itself.
        const sigset_t block = async_signals();
        sigset_t       old_mask;
        pthread_sigmask(SIG_BLOCK, &block, &old_mask);

        struct sigaction ours {};
        ours.sa_sigaction = &on_signal;
        ours.sa_flags     = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
        // A parked thread runs no host handler, which could execute the code being patched.
        sigfillset(&ours.sa_mask);

        struct sigaction old {};
        const int        sig = claim_signal(offset, ours, old);
        if (sig == 0) {
            pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
            return make_error(errc::thread_freeze_failed);
        }

        session f {.sig = sig, .pid = posix::self_pid(), .self = self(), .uid = getuid()};
        g_maps          = maps.data();
        g_map_count     = maps.size();
        g_fault_handled = fault_handled();
        open_pass(f);

        // Parked threads cannot start new ones, so a complete pass that finds none ends the
        // freeze. A thread the freeze went on without can, and its new thread starts with
        // nothing pending; that is part of the risk the policy documents for it.
        std::expected<void, error> result {};
        bool                       frozen  = false;
        bool                       owned   = true;
        std::uint32_t              retries = 0;
        for (;;) {
            const auto scan = signal_new_threads(f, deadline);
            if (!scan) {
                result = std::unexpected {scan.error()};
                break;
            }
            const arrival a =
                wait_arrivals(f, deadline, retry_grace_ms(retries, o.freeze_timeout_ms));
            if (a == arrival::timed_out) {
                result = make_error(errc::thread_freeze_failed);
                break;
            }
            bool retry = a == arrival::retry;
            if (!retry && scan->added == 0 && scan->complete) {
                // Only the context the stop signal interrupted is moved, so a thread parked
                // inside another handler is waited out: it would return into a context the
                // maps never reach.
                if (maps.empty() || !g_nested.load(std::memory_order_relaxed)) {
                    frozen = true;
                    break;
                }
                if (now_ms() >= deadline) {
                    result = make_error(errc::thread_freeze_failed);
                    break;
                }
                retry = true;
            } else if (retry) {
                ++retries;
            }
            if (retry) {
                // Nothing is frozen from here to the next pass. The discard keeps a signal of
                // this pass from reaching a thread later; the generation check in on_signal
                // covers one already being delivered.
                release_pass();
                if (!discard_pending(sig, ours)) {
                    owned  = false;
                    result = make_error(errc::thread_freeze_failed);
                    break;
                }
                for (const std::uint64_t until = now_ms() + k_retry_backoff_ms; now_ms() < until;) {
                    sched_yield();
                }
                open_pass(f);
                continue;
            }
            if (now_ms() >= deadline) {
                result = make_error(errc::thread_freeze_failed);
                break;
            }
        }

        if (frozen) {
            result = fn();
            g_apply.store(result.has_value(), std::memory_order_relaxed);
        }

        release_pass();

        if (owned) {
            release_signal(sig, old);
        }

        g_maps      = nullptr;
        g_map_count = 0;
        pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
        return result;
    }
} // namespace shng::detail::freeze
