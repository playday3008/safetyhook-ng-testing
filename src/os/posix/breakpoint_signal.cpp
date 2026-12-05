#include "os/posix/breakpoint_signal.hpp"

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <expected>
#include <pthread.h>
#include <sched.h>
#include <ucontext.h>
#include <unistd.h>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/breakpoint.hpp>
#include <safetyhook-ng/error.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/posix/pid.hpp"
#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::bp {
    namespace {
        /// The signals a breakpoint trap arrives as.
        constexpr std::array k_signals {SIGTRAP};

        enum class install_state : std::uint8_t { none, installing, installed };

        constinit std::atomic<install_state> g_state {install_state::none};
        /// The action each of k_signals had before ours, written while g_state is `installing`.
        // POSIX names the type like the function, so the elaborated specifier is needed.
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
        constinit std::array<struct sigaction, k_signals.size()> g_previous {};
        /// Whether a previous action with SA_RESETHAND has run, and so is SIG_DFL now.
        constinit std::array<std::atomic<bool>, k_signals.size()> g_previous_spent {};

        /// The signal settle() probes threads with while it has one claimed, else 0. Not one
        /// of the trap signals: a pending instance of those absorbs a trap raised meanwhile,
        /// siginfo and all, so a probe sent as SIGTRAP could swallow a breakpoint hit. A
        /// real-time signal is queued on its own.
        constinit std::atomic<int> g_probe_signal {0};
        /// The action the probe signal had before open_probe(). Touched only under the freeze
        /// lock.
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
        constinit struct sigaction g_probe_previous {};

        /// What marks a queued signal as the probe; any address private to this library.
        auto probe_token() -> void * {
            return &g_probe_signal;
        }

        static_assert(std::atomic<install_state>::is_always_lock_free);
        static_assert(std::atomic<bool>::is_always_lock_free);

        /// Whether the kernel raised the signal for something the thread did, as opposed to a
        /// process sending it.
        auto from_kernel(const siginfo_t &info) -> bool {
#ifdef SHNG_OS_LINUX
            // SI_USER, SI_TKILL, SI_QUEUE and the other sender codes are all <= 0.
            return info.si_code > 0;
#else
#    error "safetyhook-ng: no sender test for this OS"
#endif
        }

        auto index_of(int sig) -> std::size_t {
            for (std::size_t i = 0; i < k_signals.size(); ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (k_signals[i] == sig) {
                    return i;
                }
            }
            return 0;
        }

        /// What SIG_DFL would have done: restores the default action, then lets it happen. A
        /// trap is re-executed, so the kernel applies the default action with the trap's own
        /// siginfo; anything else is raised again.
        void take_default(int sig, ucontext_t &uc, std::uintptr_t trap) {
            struct sigaction dfl {};
            dfl.sa_handler = SIG_DFL;
            sigemptyset(&dfl.sa_mask);
            sigaction(sig, &dfl, nullptr);
            if (trap != 0 && is_trap(trap)) {
                freeze::set_ip(uc, trap);
                return;
            }
            // Not blocked, as the handler runs with SA_NODEFER, so this does not return when
            // the default action terminates.
            raise(sig);
        }

        /// Passes a signal that is not a breakpoint hook's to the action ours replaced, the
        /// way the kernel would have run it. `trap` is trap_address() of the signal.
        void chain(int sig, siginfo_t *info, ucontext_t &uc, std::uintptr_t trap) {
            // Index bounded by index_of.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::size_t       i   = index_of(sig);
            const struct sigaction &old = g_previous[i];
            // sa_handler and sa_sigaction share storage; the kernel compares sa_handler
            // whatever the flags, and so does this.
            const bool spent = (old.sa_flags & SA_RESETHAND) != 0 &&
                               g_previous_spent[i].exchange(true);
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (spent || old.sa_handler == SIG_DFL) {
                take_default(sig, uc, trap);
                return;
            }
            if (old.sa_handler == SIG_IGN) {
                // The kernel does not let a trap be ignored: it forces the default action.
                if (from_kernel(*info)) {
                    take_default(sig, uc, trap);
                }
                return;
            }
            // The kernel applied our mask, not the old action's. The trap signals stay
            // unblocked: a trap taken while its signal is blocked kills the process, and the
            // old handler may run code that holds a breakpoint.
            sigset_t mask = old.sa_mask;
            for (const int s : k_signals) {
                sigdelset(&mask, s);
            }
            sigset_t   saved;
            const bool masked = pthread_sigmask(SIG_BLOCK, &mask, &saved) == 0;
            if ((old.sa_flags & SA_SIGINFO) != 0) {
                old.sa_sigaction(sig, info, &uc);
            } else {
                old.sa_handler(sig);
            }
            if (masked) {
                pthread_sigmask(SIG_SETMASK, &saved, nullptr);
            }
        }

        /// Leaves the handler toward the slot of the record acquire() handed out, after its
        /// callback. From here until the kernel has restored the context, the thread is on
        /// its way into the slot but, once released, no longer counted. It blocks every
        /// signal, marks itself as leaving and only then drops the count. sigreturn restores
        /// the mask together with the context, so the thread can take settle()'s probe, which
        /// moves it out of the slot and clears the mark, only once it has returned; and no
        /// freeze can park it in this handler, where its saved ip could not be remapped.
        void run(record &r, ucontext_t &uc) {
            dispatch(r, uc);
            sigset_t all;
            sigfillset(&all);
            pthread_sigmask(SIG_BLOCK, &all, nullptr);
            begin_exit(r);
            release(r);
        }

        /// Whether a trap byte seen between the lookups `first` and `second`, neither of
        /// which found an armed hook, was certainly not written by a breakpoint hook;
        /// `before` and `after` are publications() around the two lookups. Anything short of
        /// certain is retried: the thread takes the trap again.
        auto foreign_trap(const found  &first,
                          const found  &second,
                          std::uint32_t before,
                          std::uint32_t after) -> bool {
            if (before != after || (before & 1U) != 0) {
                // A hook entered the registry meanwhile and may have written the trap.
                return false;
            }
            if (second.state == lookup::unarmed) {
                // The same hook both times, as none was published in between. Its trap was
                // not in memory at either lookup, and was not written and removed in between.
                return first.state == lookup::unarmed && first.trap_writes == second.trap_writes &&
                       (second.trap_writes & 1U) == 0;
            }
            // No hook at the address now. If there was none before the byte was read either,
            // none wrote it; one that was there then may have, before it was removed.
            return first.state != lookup::unarmed;
        }

        /// The process-wide trap handler. Async-signal-safe: it takes no lock and touches no
        /// heap (what the callback does is the callback's business).
        void on_trap(int sig, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            auto     &uc          = *static_cast<ucontext_t *>(context);
            // A trap on another thread can arrive while the installer is still saving the
            // previous action.
            while (g_state.load(std::memory_order_acquire) == install_state::installing) {
                sched_yield();
            }

            const std::uintptr_t trap = trap_address(*info, uc);
            if (trap == 0) {
                chain(sig, info, uc, trap);
                errno = saved_errno;
                return;
            }
            const std::uint32_t before = publications();
            const found         first  = acquire(trap);
            if (first.state == lookup::dispatch) {
                run(*first.rec, uc);
                errno = saved_errno;
                return;
            }
            if (!is_trap(trap)) {
                if (first.state == lookup::unknown) {
                    // Not a trap instruction and never a hook's address: some other trap (x86:
                    // the two-byte `INT 3`) that only looks like one from its siginfo.
                    chain(sig, info, uc, trap);
                } else {
                    // Stale: the hook was disabled or removed after this thread trapped. The
                    // instruction is back, so run it.
                    freeze::set_ip(uc, trap);
                }
                errno = saved_errno;
                return;
            }
            // A trap byte no armed hook owned at the first lookup. It may belong to a hook
            // armed since, which the second lookup finds, because a hook is armed before its
            // trap is written.
            const found second = acquire(trap);
            if (second.state == lookup::dispatch) {
                run(*second.rec, uc);
            } else if (foreign_trap(first, second, before, publications())) {
                // A trap nobody here wrote, which includes the program's own trap instruction
                // under a hook that is not armed, and one written over such a hook's address.
                chain(sig, info, uc, trap);
            } else {
                // The trap of a hook that is being enabled, disabled or created as this runs,
                // or may be. Take it again: by then it is dispatched, gone, or told apart.
                freeze::set_ip(uc, trap);
            }
            errno = saved_errno;
        }

        /// The probe signal's handler; see answer_probe(). The signal can also be one somebody
        /// else sent, which is none of its business.
        void on_probe(int /*sig*/, siginfo_t *info, void *context) {
            if (info->si_code != SI_QUEUE || info->si_pid != posix::self_pid() ||
                info->si_value.sival_ptr != probe_token()) {
                return;
            }
            const int saved_errno = errno;
            auto     &uc          = *static_cast<ucontext_t *>(context);
            answer_probe(freeze::ip(uc),
                         [&uc](std::uintptr_t to) -> void { freeze::set_ip(uc, to); });
            errno = saved_errno;
        }
    } // namespace

    auto open_probe(int signal_offset) -> bool {
        struct sigaction ours {};
        ours.sa_sigaction = &on_probe;
        ours.sa_flags     = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
        // The thread stays where the handler found it until the handler's own return.
        sigfillset(&ours.sa_mask);
        const int sig = freeze::claim_signal(signal_offset, ours, g_probe_previous);
        g_probe_signal.store(sig, std::memory_order_release);
        return sig != 0;
    }

    void close_probe() {
        const int sig = g_probe_signal.exchange(0, std::memory_order_acq_rel);
        if (sig != 0) {
            freeze::release_signal(sig, g_probe_previous);
        }
    }

    auto send_exit_probe(std::uint32_t tid) -> probe_result {
        const int sig = g_probe_signal.load(std::memory_order_acquire);
        if (sig == 0) {
            return probe_result::failed;
        }
        siginfo_t info {};
        info.si_signo           = sig;
        info.si_code            = SI_QUEUE;
        info.si_pid             = posix::self_pid();
        info.si_uid             = getuid();
        info.si_value.sival_ptr = probe_token();
        switch (freeze::send(static_cast<pid_t>(tid), info)) {
            case 0:
                return probe_result::sent;
            case ESRCH:
                return probe_result::gone;
            default:
                return probe_result::failed;
        }
    }

    auto thread_gone(std::uint32_t tid) -> bool {
        return freeze::liveness_of(posix::self_pid(), static_cast<pid_t>(tid)) ==
               freeze::liveness::gone;
    }

    auto ensure_handler() -> std::expected<void, error> {
        for (;;) {
            install_state s = g_state.load(std::memory_order_acquire);
            if (s == install_state::installed) {
                return {};
            }
            if (s == install_state::installing) {
                sched_yield();
                continue;
            }
            if (g_state.compare_exchange_weak(s,
                                              install_state::installing,
                                              std::memory_order_acquire,
                                              std::memory_order_relaxed)) {
                break;
            }
        }

        struct sigaction ours {};
        ours.sa_sigaction = &on_trap;
        // SA_NODEFER: a callback may itself hit a breakpoint, and a trap taken while its signal
        // is blocked kills the process.
        ours.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
        sigemptyset(&ours.sa_mask);

        for (std::size_t i = 0; i < k_signals.size(); ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (sigaction(k_signals[i], &ours, &g_previous[i]) != 0) {
                const auto code = static_cast<std::uint32_t>(errno);
                for (std::size_t j = 0; j < i; ++j) {
                    sigaction(k_signals[j], &g_previous[j], nullptr);
                }
                g_state.store(install_state::none, std::memory_order_release);
                return make_error(errc::not_supported, 0, code);
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        g_state.store(install_state::installed, std::memory_order_release);
        return {};
    }
} // namespace shng::detail::bp
