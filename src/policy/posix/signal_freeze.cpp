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
#include <pthread.h>
#include <sched.h>
#include <span>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::detail::freeze {
    namespace {
        /// Most threads one freeze tracks. A slot index must fit the low 16 bits of the signal
        /// value.
        constexpr std::size_t k_max_threads = 4096;
        static_assert(k_max_threads <= 0xFFFF);

        /// `gone` means reaped, so its tid may be reused; `zombie` still holds its tid (a
        /// thread-group leader that exited while other threads run) but runs no user code;
        /// `blocked` had the signal blocked from before it was sent it until the settle grace
        /// ended, so it is no longer waited for.
        enum class slot_state : std::uint8_t { pending, arrived, gone, zombie, blocked };

        /// How long a freeze keeps waiting once every slot it still waits for has the signal
        /// blocked. A thread being created starts with every signal blocked and restores its
        /// mask as soon as it is scheduled; the grace gives it time to do so.
        constexpr std::uint64_t k_block_grace_ms = 5;

        // Everything below is written only by the freeze lock owner, except where a handler is
        // named as a writer.

        /// Thread id of each slot.
        constinit std::array<pid_t, k_max_threads> g_tids {};
        /// slot_state of each slot; the handler of that slot's thread stores `arrived`.
        constinit std::array<std::atomic<slot_state>, k_max_threads> g_states {};
        /// Whether each slot's thread read blocked when found, before it was sent the signal, and
        /// at every poll since, which is taken to mean it has not received the signal yet. Only
        /// such a slot may become `blocked`; cleared once the thread is seen unblocked.
        constinit std::array<bool, k_max_threads> g_blocked_before {};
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

        /// Async-signal-safe: atomics and raw syscalls only.
        void on_signal(int /*sig*/, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            if (info->si_code != SI_QUEUE || info->si_pid != getpid()) {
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
            errno = saved_errno;
            g_state.fetch_sub(1, std::memory_order_release);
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
                          [&](pid_t tid, blocked_fn is_blocked) -> std::expected<void, error> {
                              if (tid == f.self || known(f, tid)) {
                                  return {};
                              }
                              if (f.count == k_max_threads || now_ms() >= deadline) {
                                  return make_error(errc::thread_freeze_failed);
                              }
                              const std::size_t slot = f.count++;
                              ++added;
                              // Index bounded by the loop or capacity guard.
                              // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                              g_tids[slot] = tid;
                              // Sampled before the signal is sent: a thread blocking it then cannot
                              // be taking it, natively or under qemu-user, where a thread that is
                              // taking it can show every signal blocked.
                              // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                              g_blocked_before[slot] = is_blocked();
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

        /// Waits until no slot is pending; false if `deadline` passes first, checked after every
        /// slot once the pass has found one still waiting. Once every pending
        /// slot read blocked when found and at every poll (g_blocked_before), it waits
        /// k_block_grace_ms more (no longer than `deadline`), then moves those slots to
        /// `blocked` and returns true. Their signal stays queued, so each parks once it
        /// unblocks the signal while the freeze is open; the final SIG_IGN discards it
        /// otherwise. A slot that blocks the signal only after it was sent it stays pending: a
        /// thread under qemu-user that is taking the signal shows it blocked, and the signal
        /// could reach it after the default action is back.
        // One poll loop over the slots with the grace state; splitting it would spread them.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto wait_arrivals(const session &f, std::uint64_t deadline) -> bool {
            bool          settling = false;
            std::uint64_t settle_end {};
            for (;;) {
                bool waiting  = false;
                bool blocking = false;
                begin_pass();
                for (std::size_t i = 0; i < f.count; ++i) {
                    // A waiting slot fails the pass at the deadline, so the rest need no look.
                    if (waiting && now_ms() >= deadline) {
                        return false;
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
                    if (st == slot_state::pending) {
                        if (g_blocked_before[i] && blocked(g_tids[i], f.sig)) {
                            blocking = true;
                        } else {
                            g_blocked_before[i] = false;
                            waiting             = true;
                        }
                        // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    }
                }
                if (!waiting && !blocking) {
                    return true;
                }
                const std::uint64_t now = now_ms();
                if (waiting) {
                    settling = false;
                } else if (!settling) {
                    settling   = true;
                    settle_end = now + k_block_grace_ms;
                } else if (now >= settle_end || now >= deadline) {
                    // No slot is waiting, so every pending one has g_blocked_before set.
                    for (std::size_t i = 0; i < f.count; ++i) {
                        slot_state st = slot_state::pending;
                        // Index bounded by the loop.
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                        g_states[i].compare_exchange_strong(st,
                                                            slot_state::blocked,
                                                            std::memory_order_relaxed);
                    }
                    return true;
                }
                if (waiting && now >= deadline) {
                    return false;
                }
                sched_yield();
            }
        }

        /// Signals other than the ones a fault or a debugger raises synchronously, which must
        /// stay deliverable.
        auto async_signals() -> sigset_t {
            sigset_t set;
            sigfillset(&set);
            for (const int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP}) {
                sigdelset(&set, sig);
            }
            return set;
        }
    } // namespace

    // The bounded lock take, signal claim, freeze passes, write and thaw share one freeze state,
    // so the steps stay in one body.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto run(int                                        offset,
             std::span<const threads::ip_map>           maps,
             function_ref<std::expected<void, error>()> fn,
             const options                             &o) -> std::expected<void, error> {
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
        ours.sa_flags     = SA_SIGINFO | SA_RESTART;
        // A parked thread runs no host handler, which could execute the code being patched.
        sigfillset(&ours.sa_mask);

        struct sigaction old {};
        int              sig = 0;
        if (offset >= 0 && offset <= SIGRTMAX - SIGRTMIN) {
            for (int s = SIGRTMIN + offset; s <= SIGRTMAX; ++s) {
                struct sigaction cur {};
                if (sigaction(s, nullptr, &cur) != 0 || !is_default(cur)) {
                    continue;
                }
                if (sigaction(s, &ours, &old) != 0) {
                    continue;
                }
                if (is_default(old)) {
                    sig = s;
                    break;
                }
                // Taken between the two calls.
                sigaction(s, &old, nullptr);
            }
        }
        if (sig == 0) {
            pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
            return make_error(errc::thread_freeze_failed);
        }

        session f {.sig   = sig,
                   .gen   = ((g_state.load(std::memory_order_relaxed) >> 16) + 1) & 0xFFFFU,
                   .pid   = getpid(),
                   .self  = self(),
                   .uid   = getuid(),
                   .count = 0};
        g_maps      = maps.data();
        g_map_count = maps.size();
        g_apply.store(false, std::memory_order_relaxed);
        std::atomic_ref<std::uint32_t> {g_release}.store(0, std::memory_order_relaxed);
        // No handler is inside: the previous freeze waited for all of them.
        g_state.store(f.gen << 16, std::memory_order_seq_cst);

        // Parked threads cannot start new ones, so a complete pass that finds none ends the
        // freeze. A thread left blocked after the grace can, and its new thread starts with
        // nothing pending; that is part of the risk the policy documents for it.
        std::expected<void, error> result {};
        bool                       frozen = false;
        for (;;) {
            const auto scan = signal_new_threads(f, deadline);
            if (!scan) {
                result = std::unexpected {scan.error()};
                break;
            }
            if (!wait_arrivals(f, deadline)) {
                result = make_error(errc::thread_freeze_failed);
                break;
            }
            if (scan->added == 0 && scan->complete) {
                frozen = true;
                break;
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

        std::atomic_ref<std::uint32_t> {g_release}.store(1, std::memory_order_release);
        wake_all(&g_release);

        // Close the generation, then wait for every handler that joined it to leave.
        std::uint32_t s = g_state.load(std::memory_order_relaxed);
        while (!g_state.compare_exchange_weak(s,
                                              ((((s >> 16) + 1) & 0xFFFFU) << 16) | (s & 0xFFFFU),
                                              std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
        }
        while ((g_state.load(std::memory_order_acquire) & 0xFFFFU) != 0) {
            sched_yield();
        }

        // SIG_IGN discards every instance still pending, such as one sent to a thread that
        // blocks the signal, which would otherwise hit the restored default action later.
        struct sigaction ignore {};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        sigaction(sig, &ignore, nullptr);
        sigaction(sig, &old, nullptr);

        g_maps      = nullptr;
        g_map_count = 0;
        pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
        return result;
    }
} // namespace shng::detail::freeze
