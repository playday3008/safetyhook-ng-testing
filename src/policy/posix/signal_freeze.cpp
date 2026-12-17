#include "policy/posix/signal_freeze.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <algorithm>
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
        /// freeze went on without it, so it is no longer waited for; `joined` parked on an
        /// instance of the signal an earlier pass sent it, and still holds any this pass did.
        enum class slot_state : std::uint8_t {
            pending,
            arrived,
            gone,
            zombie,
            worker,
            blocked,
            joined,
        };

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

        /// Finished freezes whose maps are kept for threads they went on without, and the most
        /// maps and such threads one set keeps. A freeze that needs more, or finds every set
        /// taken, keeps none and gives the signal back, as if nothing had been kept.
        constexpr std::size_t k_linger_sets  = 4;
        constexpr std::size_t k_linger_maps  = 64;
        constexpr std::size_t k_linger_slots = 8;

        /// The bit of linger_set::gen_live that marks a set valid.
        constexpr std::uint32_t k_linger_valid = 0x10000;

        /// Matches no generation.
        constexpr std::uint32_t k_no_gen = 0x10000;

        /// Passes after which a freeze discards every queued instance of the signal, and every
        /// kept set with them. Pass generations are the odd values below 0x10000, so an instance
        /// outliving 32768 passes would carry the generation of a new one.
        constexpr std::uint32_t k_flush_passes = 0x4000;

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
        /// Value of the instance of the signal each slot's thread holds queued: the one this pass
        /// sent it, or one an earlier pass did; 0 if none is known.
        constinit std::array<std::uint32_t, k_max_threads> g_values {};
        /// Generation in the high 16 bits, odd while a pass is open and even between passes;
        /// number of handlers inside the freeze in the low 16. A handler whose signal carries the
        /// open generation joins that pass on its own slot. Any other handler of ours counts
        /// itself in whatever generation it finds and joins an open pass as a late thread, so no
        /// pass opens while it reads the kept sets.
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
        /// Threads that joined the open pass as late threads, in the order they did; a handler
        /// appends. An entry still 0 below g_joined_count is one whose store has not landed.
        constinit std::array<std::atomic<pid_t>, k_max_threads> g_joined {};
        constinit std::atomic<std::uint32_t>                    g_joined_count {0};

        /// A thread that may hold an instance of the signal queued, and that instance's value.
        struct carried {
            pid_t         tid;
            std::uint32_t value;
        };
        /// The threads finished passes left holding an instance of the signal, so that a later
        /// pass knows the value each holds and does not queue it another.
        constinit std::array<carried, k_max_threads> g_carry {};
        constinit std::size_t                        g_carry_count = 0;

        /// The maps of a finished freeze, kept for the threads it went on without that still
        /// hold its signal: each remaps itself when it takes the signal (park()). A handler reads
        /// a set only while it is counted in g_state, and only once no pass is open or the pass
        /// it joined has released it; the freezer writes a set's maps and entries only between
        /// opening a pass and releasing it, so they never change under a reader. Freeing a set
        /// only clears gen_live.
        struct linger_set {
            /// The generation of the freeze's last pass | k_linger_valid while valid, 0 when free.
            std::atomic<std::uint32_t> gen_live;
            /// Larger for a set kept later.
            std::uint32_t                              seq;
            std::uint32_t                              map_count;
            std::array<threads::ip_map, k_linger_maps> maps;
            /// The threads left behind; 0 once served or gone.
            std::array<std::atomic<pid_t>, k_linger_slots> tids;
            /// The value of the instance of the signal each of them holds.
            std::array<std::uint32_t, k_linger_slots> values;
        };
        constinit std::array<linger_set, k_linger_sets> g_linger {};
        /// The signal run() keeps claimed while some set is valid, else 0.
        constinit std::atomic<int> g_linger_sig {0};
        /// The action g_linger_sig replaced.
        // POSIX names the type like the function, so the elaborated specifier is needed.
        constinit struct sigaction g_linger_old {};
        /// The action the signal of the running or last freeze replaced: claim_signal() writes it
        /// in the same sigaction call that installs the handler, and take_signal() copies
        /// g_linger_old here for the kept signal.
        constinit struct sigaction g_claim_old {};
        constinit std::uint32_t    g_linger_seq = 0;
        /// Passes opened since every queued instance of the signal was last discarded.
        constinit std::uint32_t g_unflushed_passes = 0;

        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
        static_assert(std::atomic<slot_state>::is_always_lock_free);
        static_assert(std::atomic<bool>::is_always_lock_free);
        static_assert(std::atomic<pid_t>::is_always_lock_free);
        static_assert(std::atomic<int>::is_always_lock_free);

        void remap(ucontext_t &uc, std::span<const threads::ip_map> maps) {
            const auto at = ip(uc);
            for (const threads::ip_map &m : maps) {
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

        /// Remaps `uc` through the kept sets the instance `value` of thread `me` is owed: the
        /// oldest valid set that names the thread with that value, then every newer valid set in
        /// the order they were kept, leaving out the set of generation `skip`. The thread held
        /// the instance with the signal blocked since the first of them went on without it, so
        /// the context the instance interrupts has not moved since, and each later freeze's maps
        /// apply to it in turn. Clears the entries that name the thread with the value.
        void apply_kept(pid_t me, std::uint32_t value, std::uint32_t skip, ucontext_t &uc) {
            std::array<const linger_set *, k_linger_sets> order {};
            std::size_t                                   count = 0;
            bool                                          named = false;
            std::uint32_t                                 first = 0;
            for (linger_set &k : g_linger) {
                const std::uint32_t live = k.gen_live.load(std::memory_order_acquire);
                if ((live & k_linger_valid) == 0 || (live & 0xFFFFU) == skip) {
                    continue;
                }
                for (std::size_t n = 0; n < k_linger_slots; ++n) {
                    // Index bounded by the loop.
                    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    if (k.values[n] != value || k.tids[n].load(std::memory_order_relaxed) != me) {
                        continue;
                    }
                    k.tids[n].store(0, std::memory_order_relaxed);
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    first = !named || k.seq < first ? k.seq : first;
                    named = true;
                }
                // Insertion into `order` by seq; at most k_linger_sets entries.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                std::size_t at = count++;
                for (; at > 0 && order[at - 1]->seq > k.seq; --at) {
                    order[at] = order[at - 1];
                }
                order[at] = &k;
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            if (!named) {
                return;
            }
            for (const linger_set *k : std::span {order}.first(count)) {
                if (k->seq >= first) {
                    remap(uc, std::span {k->maps}.first(k->map_count));
                }
            }
        }

        /// Clears every entry naming `me` in the kept set of generation `gen`, or in every kept
        /// set if `gen` is k_no_gen: the thread parked in that freeze's last pass, so its maps
        /// have reached the thread.
        void forget(pid_t me, std::uint32_t gen) {
            for (linger_set &k : g_linger) {
                const std::uint32_t live = k.gen_live.load(std::memory_order_acquire);
                if ((live & k_linger_valid) == 0 || (gen != k_no_gen && (live & 0xFFFFU) != gen)) {
                    continue;
                }
                for (std::atomic<pid_t> &t : k.tids) {
                    if (t.load(std::memory_order_relaxed) == me) {
                        t.store(0, std::memory_order_relaxed);
                    }
                }
            }
        }

        /// The stop signal's work. The thread first counts itself in g_state. An instance of the
        /// open pass parks it on its slot. Any other instance, one a freeze queued while the
        /// thread had the signal blocked and that it takes only now, parks it as a late thread if
        /// a pass is open, and remaps it through the kept sets it is owed. Once released, a
        /// parked thread is remapped through the pass's maps if `fn` succeeded.
        void park(const siginfo_t *info, void *context) {
            if (info->si_code != SI_QUEUE || info->si_pid != posix::self_pid()) {
                return;
            }
            auto      &uc    = *static_cast<ucontext_t *>(context);
            const auto value = static_cast<std::uint32_t>(info->si_value.sival_int);
            const auto slot  = value & 0xFFFFU;

            std::uint32_t s = g_state.load(std::memory_order_relaxed);
            while (!g_state.compare_exchange_weak(s,
                                                  s + 1,
                                                  std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
            }
            const std::uint32_t gen  = s >> 16;
            const bool          open = (gen & 1U) != 0;
            const bool          own  = gen == (value >> 16) && slot < k_max_threads;
            const pid_t         me   = self();
            if (open) {
                // The release store below publishes it to the freezer.
                if (nested(uc)) {
                    g_nested.store(true, std::memory_order_relaxed);
                }
                if (own) {
                    // Index bounded by the guard above.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    g_states[slot].store(slot_state::arrived, std::memory_order_release);
                } else if (const auto at = g_joined_count.fetch_add(1, std::memory_order_relaxed);
                           at < k_max_threads) {
                    // Index bounded by the condition.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    g_joined[at].store(me, std::memory_order_release);
                }
                const std::atomic_ref<std::uint32_t> release {g_release};
                while (release.load(std::memory_order_acquire) == 0) {
                    wait(&g_release, 0);
                }
            }
            if (!own) {
                apply_kept(me, value, open ? gen : k_no_gen, uc);
            }
            if (open) {
                if (g_apply.load(std::memory_order_relaxed)) {
                    remap(uc, {g_maps, g_map_count});
                }
                // A thread parked on its own slot was sent this pass's instance, so it held no
                // other: any entry still naming it is stale, and would keep its set from being
                // freed.
                forget(me, own ? k_no_gen : gen);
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
            /// Whether a pass is open.
            bool open {};
            /// Entries of g_joined already moved to their slots.
            std::uint32_t joined_seen {};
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
            info.si_signo             = f.sig;
            info.si_code              = SI_QUEUE;
            info.si_pid               = f.pid;
            info.si_uid               = f.uid;
            const std::uint32_t value = (f.gen << 16) | static_cast<std::uint32_t>(slot);
            info.si_value.sival_int   = static_cast<int>(value);
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_states[slot].store(slot_state::pending, std::memory_order_release);
            g_values[slot] = value;
            const int e    = send(g_tids[slot], info);
            if (e == ESRCH) {
                g_states[slot].store(slot_state::gone, std::memory_order_relaxed);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                return 0;
            }
            return e;
        }

        /// The value of the instance the carry has thread `tid` hold, or 0.
        auto carried_value(pid_t tid) -> std::uint32_t {
            for (const carried &c : std::span {g_carry}.first(g_carry_count)) {
                if (c.tid == tid) {
                    return c.value;
                }
            }
            return 0;
        }

        /// True if thread `tid` joined the open pass as a late thread.
        auto joined(pid_t tid) -> bool {
            const std::uint32_t n =
                std::min<std::uint32_t>(g_joined_count.load(std::memory_order_acquire),
                                        k_max_threads);
            return std::ranges::any_of(std::span {g_joined}.first(n),
                                       [tid](const std::atomic<pid_t> &j) -> bool {
                                           return j.load(std::memory_order_acquire) == tid;
                                       });
        }

        /// Moves the slot of each thread that joined the open pass as a late thread since the
        /// last call from `pending` to `joined`. One not listed yet is found by joined() when it
        /// is.
        void absorb_joined(session &f) {
            const std::uint32_t n =
                std::min<std::uint32_t>(g_joined_count.load(std::memory_order_acquire),
                                        k_max_threads);
            for (; f.joined_seen < n; ++f.joined_seen) {
                // Index bounded by the loop.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const pid_t tid = g_joined[f.joined_seen].load(std::memory_order_acquire);
                if (tid == 0) {
                    break;
                }
                for (std::size_t i = 0; i < f.count; ++i) {
                    // Index bounded by the loop.
                    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    slot_state st = slot_state::pending;
                    if (g_tids[i] == tid) {
                        g_states[i].compare_exchange_strong(st,
                                                            slot_state::joined,
                                                            std::memory_order_relaxed);
                    }
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                }
            }
        }

        /// What classify() found a listed thread to be.
        enum class found : std::uint8_t {
            /// A kernel worker: its slot is `worker`, not sent the signal and not counted as added.
            worker,
            /// A thread that joined the open pass as a late thread, or one that still holds an
            /// instance of the signal, which parks it as a late thread: not sent another.
            holding,
            /// Any other thread: to be sent the signal.
            fresh,
        };

        /// Records the block state of the thread of `slot` from `s`, read before it is sent the
        /// signal, and the instance the carry has it hold. A thread that still holds one is not
        /// queued another, which the kernel would refuse once threads hold enough.
        auto classify(std::size_t slot, const thread_sample &s) -> found {
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_values[slot] = carried_value(g_tids[slot]);
            if (s.worker) {
                g_states[slot].store(slot_state::worker, std::memory_order_relaxed);
                return found::worker;
            }
            if (!s.blocked) {
                g_block_class[slot] = block_class::none;
            } else {
                g_block_class[slot] = s.internal ? block_class::internal : block_class::other;
            }
            g_cpu_first[slot] = s.cpu_ns;
            g_cpu_last[slot]  = s.cpu_ns;
            g_quiet[slot]     = 0;
            if (joined(g_tids[slot])) {
                g_states[slot].store(slot_state::joined, std::memory_order_relaxed);
                return found::holding;
            }
            if (g_values[slot] != 0 && s.pending) {
                g_states[slot].store(slot_state::pending, std::memory_order_release);
                return found::holding;
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return found::fresh;
        }

        struct scan_result {
            /// Threads given a slot, kernel workers aside.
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
                              const found what = classify(slot, sample_now());
                              added += static_cast<std::size_t>(what != found::worker);
                              if (what != found::fresh) {
                                  return {};
                              }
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
        auto wait_arrivals(session &f, std::uint64_t deadline, std::uint64_t retry_grace)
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
                absorb_joined(f);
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
                        st == slot_state::zombie || st == slot_state::joined) {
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

        /// Starts a pass under the next generation, odd, with no slots, once no handler is
        /// inside: a handler counted between passes may be reading the kept sets. Every handler of
        /// the previous pass has left, so the per-pass state can be reset first. False if a
        /// handler is still inside at `deadline`.
        auto open_pass(session &f, std::uint64_t deadline) -> bool {
            f.count       = 0;
            f.joined_seen = 0;
            g_apply.store(false, std::memory_order_relaxed);
            g_nested.store(false, std::memory_order_relaxed);
            std::atomic_ref<std::uint32_t> {g_release}.store(0, std::memory_order_relaxed);
            const std::uint32_t joined =
                std::min<std::uint32_t>(g_joined_count.load(std::memory_order_relaxed),
                                        k_max_threads);
            for (std::atomic<pid_t> &j : std::span {g_joined}.first(joined)) {
                j.store(0, std::memory_order_relaxed);
            }
            g_joined_count.store(0, std::memory_order_relaxed);
            for (;;) {
                std::uint32_t s = g_state.load(std::memory_order_relaxed);
                if ((s & 0xFFFFU) == 0) {
                    const std::uint32_t gen = ((s >> 16) + 1) & 0xFFFFU;
                    if (g_state.compare_exchange_weak(s,
                                                      gen << 16,
                                                      std::memory_order_seq_cst,
                                                      std::memory_order_relaxed)) {
                        f.gen  = gen;
                        f.open = true;
                        ++g_unflushed_passes;
                        return true;
                    }
                    continue;
                }
                if (now_ms() >= deadline) {
                    return false;
                }
                sched_yield();
            }
        }

        /// Lets every parked thread go, closes the generation so no late signal joins it, and
        /// waits for every handler that joined it to leave. Does nothing if no pass is open.
        void release_pass(session &f) {
            if (!f.open) {
                return;
            }
            f.open = false;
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

        /// True if slot `i` of the pass just released may still hold an instance of the signal.
        auto holds(std::size_t i) -> bool {
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const slot_state st = g_states[i].load(std::memory_order_relaxed);
            return g_values[i] != 0 && (st == slot_state::pending || st == slot_state::blocked ||
                                        st == slot_state::joined);
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }

        auto listed(const session &f, pid_t tid) -> bool {
            return std::ranges::find(std::span {g_tids}.first(f.count), tid) !=
                   std::span {g_tids}.first(f.count).end();
        }

        /// Rebuilds the carry once a pass is released: every slot that may still hold an instance,
        /// then, as far as room is left, the earlier entries of threads the pass did not list.
        void carry_pass(const session &f) {
            std::size_t held = 0;
            for (std::size_t i = 0; i < f.count; ++i) {
                held += static_cast<std::size_t>(holds(i));
            }
            std::size_t n = 0;
            for (std::size_t i = 0; i < g_carry_count && n < k_max_threads - held; ++i) {
                // Index bounded by the loop; n <= i.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (!listed(f, g_carry[i].tid)) {
                    g_carry[n++] = g_carry[i];
                }
            }
            for (std::size_t i = 0; i < f.count; ++i) {
                if (holds(i)) {
                    g_carry[n++] = {.tid = g_tids[i], .value = g_values[i]};
                }
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            g_carry_count = n;
        }

        auto any_kept() -> bool {
            return std::ranges::any_of(g_linger, [](const linger_set &k) -> bool {
                return (k.gen_live.load(std::memory_order_relaxed) & k_linger_valid) != 0;
            });
        }

        /// Keeps the maps of the freeze whose last pass is `f` for the threads it went on without,
        /// while the pass is still open. True if it kept them or had no thread to keep them for;
        /// false if they do not fit or every set is taken.
        auto keep_set(const session &f, std::span<const threads::ip_map> maps) -> bool {
            std::size_t left = 0;
            for (std::size_t i = 0; i < f.count; ++i) {
                // Index bounded by the loop.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                left += static_cast<std::size_t>(g_states[i].load(std::memory_order_relaxed) ==
                                                 slot_state::blocked);
            }
            if (left == 0) {
                return true;
            }
            linger_set *free = nullptr;
            for (linger_set &k : g_linger) {
                if (k.gen_live.load(std::memory_order_relaxed) == 0) {
                    free = &k;
                    break;
                }
            }
            if (left > k_linger_slots || maps.size() > k_linger_maps || free == nullptr) {
                return false;
            }
            linger_set &k = *free;
            k.seq         = ++g_linger_seq;
            k.map_count   = static_cast<std::uint32_t>(maps.size());
            std::ranges::copy(maps, k.maps.begin());
            std::size_t n = 0;
            for (std::size_t i = 0; i < f.count; ++i) {
                // Index bounded by the loops; n < left <= k_linger_slots.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (g_states[i].load(std::memory_order_relaxed) == slot_state::blocked) {
                    k.tids[n].store(g_tids[i], std::memory_order_relaxed);
                    k.values[n] = g_values[i];
                    ++n;
                }
            }
            for (; n < k_linger_slots; ++n) {
                k.tids[n].store(0, std::memory_order_relaxed);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            k.gen_live.store(f.gen | k_linger_valid, std::memory_order_release);
            return true;
        }

        void drop_kept() {
            for (linger_set &k : g_linger) {
                k.gen_live.store(0, std::memory_order_release);
            }
        }

        /// Ends what run() keeps between freezes: every set, the carry and the kept signal. The
        /// caller has discarded the queued instances or no longer owns the signal.
        void forget_all() {
            drop_kept();
            g_carry_count      = 0;
            g_unflushed_passes = 0;
            g_linger_sig.store(0, std::memory_order_relaxed);
        }

        auto handler_is_ours(int sig) -> bool {
            struct sigaction cur {};
            return sigaction(sig, nullptr, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) != 0 &&
                   cur.sa_sigaction == &on_signal;
        }

        /// True if thread `tid` no longer holds an instance of `sig` and cannot be about to take
        /// one in the handler: none is queued, it has `sig` blocked, so it did not dequeue one for
        /// the handler, which needs the signal unblocked, and it has SIGSEGV unblocked, so it is
        /// not inside the handler, which blocks every signal. Such a thread took its instance in
        /// sigwaitinfo, or in the handler and was served.
        auto taken_elsewhere(pid_t tid, int sig) -> bool {
            const thread_sample s = sample(tid, sig);
            if (!s.valid || s.pending || !s.blocked) {
                return false;
            }
            const thread_sample fault = sample(tid, SIGSEGV);
            return fault.valid && !fault.blocked;
        }

        /// At the start of a freeze, with its first pass open: clears the kept-set entries of
        /// threads that are gone or took their instance elsewhere, frees each set left without
        /// entries, and drops threads that are gone from the carry.
        void reap(const session &f) {
            begin_pass();
            for (linger_set &k : g_linger) {
                if ((k.gen_live.load(std::memory_order_relaxed) & k_linger_valid) == 0) {
                    continue;
                }
                bool live = false;
                for (std::atomic<pid_t> &t : k.tids) {
                    const pid_t tid = t.load(std::memory_order_relaxed);
                    if (tid == 0) {
                        continue;
                    }
                    if (liveness_of(f.pid, tid) != liveness::running ||
                        taken_elsewhere(tid, f.sig)) {
                        t.store(0, std::memory_order_relaxed);
                    } else {
                        live = true;
                    }
                }
                if (!live) {
                    k.gen_live.store(0, std::memory_order_relaxed);
                }
            }
            std::size_t n = 0;
            for (const carried &c : std::span {g_carry}.first(g_carry_count)) {
                if (liveness_of(f.pid, c.tid) == liveness::running) {
                    // n never passes the entry being read.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    g_carry[n++] = c;
                }
            }
            g_carry_count = n;
        }

        /// The signal a freeze uses: the kept one, if some set is valid and it is still ours and
        /// in [SIGRTMIN + offset, SIGRTMAX], else a newly claimed one, with the action it replaced
        /// in `old`. A kept signal that cannot be used is given back if still ours, and everything
        /// kept with it is forgotten.
        auto take_signal(int offset, const struct sigaction &ours, struct sigaction &old) -> int {
            if (const int kept = g_linger_sig.load(std::memory_order_relaxed); kept != 0) {
                const bool still = handler_is_ours(kept);
                if (still && offset >= 0 && kept - SIGRTMIN >= offset) {
                    old = g_linger_old;
                    return kept;
                }
                if (still) {
                    release_signal(kept, g_linger_old);
                }
                forget_all();
            }
            return claim_signal(offset, ours, old);
        }

        constexpr pid_t k_fork_handler_none = 0;
        constexpr pid_t k_fork_handler_done = -1;
        /// Whether the fork handler is registered: k_fork_handler_none, then the pid of the
        /// process one of whose threads is registering it, then k_fork_handler_done for good. A
        /// child that inherits its parent's pid here takes it as none: the registering thread is
        /// not in the child.
        constinit std::atomic<pid_t> g_fork_handler {k_fork_handler_none};

        /// In the child of fork(), whose one thread is the forking one: hands the freeze lock to
        /// that thread or frees it (freeze_lock_after_fork_child()), forgets the kept sets and the
        /// carry, which name threads of the parent, gives back every real-time signal whose
        /// action is still ours (nothing is queued in a new process), and closes any pass with no
        /// handler inside. Besides the kept signal, which gets g_linger_old back, a signal can be
        /// ours that is not kept: claimed by a freeze whose thread is not in the child, or caught
        /// inside claim_signal(), even while it puts back an action that was not SIG_DFL. Either
        /// gets g_claim_old back, which claim_signal() filled in the call that installed the
        /// handler. Async-signal-safe: the child of a multithreaded process may call nothing else.
        void after_fork_child() {
            g_fork_handler.store(k_fork_handler_done, std::memory_order_release);
            freeze_lock_after_fork_child();
            const int kept = g_linger_sig.load(std::memory_order_relaxed);
            for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
                if (handler_is_ours(s)) {
                    sigaction(s, s == kept ? &g_linger_old : &g_claim_old, nullptr);
                }
            }
            forget_all();
            const std::uint32_t gen = g_state.load(std::memory_order_relaxed) >> 16;
            g_state.store(((gen + (gen & 1U)) & 0xFFFFU) << 16, std::memory_order_relaxed);
        }

        /// How long teardown() waits for handlers already inside to leave.
        constexpr std::uint64_t k_teardown_wait_ms = 100;

        /// Whether teardown() is registered with atexit. Written under the freeze lock.
        constinit bool g_teardown_registered = false;

        /// Runs from atexit: at process exit, and when a shared build is unloaded. glibc's atexit
        /// registers with the module's __dso_handle, FreeBSD's __cxa_finalize runs every atexit
        /// function whose address lies in the module, and musl never unloads one. Gives the kept
        /// signal back, so an instance still queued never reaches a handler that is gone, then
        /// waits, bounded, for handlers already inside to leave. Not while another thread is in a
        /// freeze: that freeze settles the signal itself, and none runs while the library is
        /// unloaded.
        void teardown() {
            if (g_linger_sig.load(std::memory_order_acquire) == 0 || !freeze_lock_try_acquire(0)) {
                return;
            }
            if (const int sig = g_linger_sig.load(std::memory_order_relaxed);
                sig != 0 && handler_is_ours(sig)) {
                release_signal(sig, g_linger_old);
            }
            forget_all();
            for (const std::uint64_t until = now_ms() + k_teardown_wait_ms;
                 (g_state.load(std::memory_order_acquire) & 0xFFFFU) != 0 && now_ms() < until;) {
                sched_yield();
            }
            freeze_lock_release();
        }

        /// Registers teardown() once; false if atexit refuses.
        auto ensure_teardown() -> bool {
            if (!g_teardown_registered) {
                g_teardown_registered = std::atexit(&teardown) == 0;
            }
            return g_teardown_registered;
        }
    } // namespace

    auto kept_signal() -> int {
        return g_linger_sig.load(std::memory_order_acquire);
    }

    auto ensure_fork_handler() -> std::expected<void, error> {
        for (;;) {
            pid_t state = g_fork_handler.load(std::memory_order_acquire);
            if (state == k_fork_handler_done) {
                return {};
            }
            const pid_t me = posix::self_pid();
            if (state == me) {
                sched_yield();
                continue;
            }
            if (g_fork_handler.compare_exchange_weak(state,
                                                     me,
                                                     std::memory_order_acquire,
                                                     std::memory_order_relaxed)) {
                break;
            }
        }
        if (const int e = pthread_atfork(&freeze_lock_before_fork,
                                         &freeze_lock_after_fork_parent,
                                         &after_fork_child);
            e != 0) {
            g_fork_handler.store(k_fork_handler_none, std::memory_order_release);
            return make_error(e == ENOMEM ? errc::bad_allocation : errc::not_supported,
                              0,
                              static_cast<std::uint32_t>(e));
        }
        g_fork_handler.store(k_fork_handler_done, std::memory_order_release);
        return {};
    }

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

        // Global, so that a fork child gives the signal back with the action it replaced.
        struct sigaction &old = g_claim_old;
        const int         sig = take_signal(offset, ours, old);
        if (sig == 0) {
            pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
            return make_error(errc::thread_freeze_failed);
        }

        session f {.sig = sig, .pid = posix::self_pid(), .self = self(), .uid = getuid()};
        g_maps          = maps.data();
        g_map_count     = maps.size();
        g_fault_handled = fault_handled();

        // Parked threads cannot start new ones, so a complete pass that finds none ends the
        // freeze. A thread the freeze went on without can, and its new thread starts with
        // nothing pending; that is part of the risk the policy documents for it.
        std::expected<void, error> result {};
        bool                       frozen  = false;
        bool                       owned   = true;
        std::uint32_t              retries = 0;
        if (!open_pass(f, deadline)) {
            result = make_error(errc::thread_freeze_failed);
        } else if (any_kept() && g_unflushed_passes >= k_flush_passes) {
            // Before a new pass could carry the generation of an instance still queued.
            forget_all();
            owned = discard_pending(sig, ours);
            if (!owned) {
                result = make_error(errc::thread_freeze_failed);
            }
        } else if (any_kept()) {
            reap(f);
        }
        while (result.has_value()) {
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
                // Nothing is frozen from here to the next pass. With no set kept, the discard
                // keeps a signal of this pass from reaching a thread later, and a thread taking
                // one already being delivered parks as a late thread. A kept set needs the
                // instances its threads hold, so then every instance stays, and the carry tells
                // the next pass which threads hold one.
                release_pass(f);
                carry_pass(f);
                const bool kept = any_kept();
                if (kept ? !handler_is_ours(sig) : !discard_pending(sig, ours)) {
                    owned  = false;
                    result = make_error(errc::thread_freeze_failed);
                    break;
                }
                if (!kept) {
                    g_carry_count      = 0;
                    g_unflushed_passes = 0;
                }
                for (const std::uint64_t until = now_ms() + k_retry_backoff_ms; now_ms() < until;) {
                    sched_yield();
                }
                if (!open_pass(f, deadline)) {
                    result = make_error(errc::thread_freeze_failed);
                    break;
                }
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

        // Kept while the pass is open, so that a thread taking its signal late finds the set
        // once the pass has closed. If it cannot be kept, a thread already kept would resume
        // without this freeze's maps: every set goes, and the signal is given back.
        const bool kept = !frozen || !result || maps.empty() || keep_set(f, maps);
        if (!kept) {
            // While the pass is open, so that no thread takes its signal late between the release
            // and the give-back and applies the kept maps without this freeze's.
            drop_kept();
        }
        release_pass(f);
        carry_pass(f);

        if (owned && kept && any_kept() && ensure_teardown()) {
            g_linger_old = old;
            g_linger_sig.store(sig, std::memory_order_release);
        } else {
            if (owned) {
                release_signal(sig, old);
            }
            forget_all();
        }

        g_maps      = nullptr;
        g_map_count = 0;
        pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
        return result;
    }
} // namespace shng::detail::freeze
