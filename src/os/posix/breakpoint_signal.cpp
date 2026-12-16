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

#include <shng/config.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/error.hpp>

#include "engine/breakpoint_registry.hpp"
#ifdef SHNG_ARCH_ARM32
#    include "engine/mid_engine.hpp"
#endif
#ifdef SHNG_OS_LINUX
#    include "os/linux/raw_syscall.hpp"
#endif
#include "os/posix/pid.hpp"
#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::bp {
    namespace {
        /// The signals a breakpoint trap arrives as: SIGTRAP, and on ARM32, whose trap is an
        /// undefined instruction, SIGILL.
#ifdef SHNG_ARCH_ARM32
        constexpr std::array k_signals {SIGTRAP, SIGILL};
#else
        constexpr std::array k_signals {SIGTRAP};
#endif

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
#elifdef SHNG_OS_FREEBSD
            // The sender codes are SI_USER (0x10001) and up, SI_KERNEL among them; the codes of
            // a fault or trap start at 1 (sys/sys/signal.h).
            return info.si_code > 0 && info.si_code < SI_USER;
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
                freeze::set_ip(uc, trap_code(trap));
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
#if defined(SHNG_OS_LINUX) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)
            if (r.kind == breakpoint_kind::hardware && freeze::ip(uc) == r.trap_address) {
                // The callback left the thread on the target, where the breakpoint could fire
                // again before the instruction runs: it runs from its copy in the slot instead.
                resume_at_slot(uc, r.slot_entry);
            }
#endif
#ifdef SHNG_OS_LINUX
            linux_sys::block_all_signals();
#else
            sigset_t all;
            sigfillset(&all);
            pthread_sigmask(SIG_BLOCK, &all, nullptr);
#endif
            begin_exit(r);
            release(r);
        }

#if defined(SHNG_OS_LINUX) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)
        /// What the trap handler does with a hardware breakpoint hook's trap: runs the hook if
        /// it is armed and the thread stands on the breakpoint, and otherwise leaves the thread
        /// where it is. A hook is unarmed only once its events are closed (disable() closes
        /// them first; a fork child's copies are closed as it starts), so a thread left on the
        /// unchanged target runs the hooked instruction without that event firing again. The
        /// other case is a hit whose signal waited while the thread blocked SIGTRAP: the thread
        /// is elsewhere by then, and the hit is missed. On ARM, what the kernel's own step past a
        /// hit breakpoint does with either is not verified.
        void handle_perf(const perf_hit &hit, ucontext_t &uc) {
            if (hit.late || freeze::ip(uc) != hit.address) {
                return;
            }
            if (const found f = acquire(hit.address, breakpoint_kind::hardware);
                f.state == lookup::dispatch) {
                run(*f.rec, uc);
            }
        }
#endif

        /// What the trap handler does with a trap, given the context where it was taken.
        void handle_trap(int sig, siginfo_t *info, ucontext_t &uc) {
#if defined(SHNG_OS_LINUX) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)
            if (const auto hit = perf_hit_of(*info); hit) {
                handle_perf(*hit, uc);
                return;
            }
#endif
            const std::uintptr_t trap = trap_address(*info, uc);
            if (trap == 0) {
                chain(sig, info, uc, trap);
                return;
            }
            const resolution what = resolve(trap, get_sp(uc));
            switch (what.what) {
                case verdict::run:
                    run(*what.rec, uc);
                    break;
                case verdict::resume:
                    freeze::set_ip(uc, trap_code(trap));
                    break;
                case verdict::pass:
                    chain(sig, info, uc, trap);
                    break;
                case verdict::leave:
                    freeze::set_ip(uc, what.to);
                    break;
            }
        }

        /// The process-wide trap handler. Async-signal-safe: it takes no lock and touches no
        /// heap (what the callback does is the callback's business). Like the stop signal's
        /// handler, it sees the context through freeze::unwind_return() and hands it back
        /// through freeze::prepare_return(), so that on FreeBSD ARM32 a thread resumes in
        /// Thumb code at all; on FreeBSD ARM32 and RV64 it then ends with
        /// sync_live_registers(), after which it runs nothing but its epilogue.
        void on_trap(int sig, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            auto     &uc          = *static_cast<ucontext_t *>(context);
            // A trap on another thread can arrive while the installer is still saving the
            // previous action.
            while (g_state.load(std::memory_order_acquire) == install_state::installing) {
                sched_yield();
            }
            freeze::unwind_return(uc);
            handle_trap(sig, info, uc);
            freeze::prepare_return(uc);
            errno = saved_errno;
#if defined(SHNG_OS_FREEBSD) && (defined(SHNG_ARCH_ARM32) || defined(SHNG_ARCH_RV64))
            sync_live_registers(uc);
#endif
        }

        /// The probe signal's handler; see answer_probe(). The signal can also be one somebody
        /// else sent, which is none of its business. As on_trap(), it sees and hands back the
        /// context through freeze::unwind_return() and freeze::prepare_return(): the probe
        /// interrupts a thread wherever it runs, in Thumb code or on the stub that resumes it.
        // NOLINTNEXTLINE(misc-const-correctness)
        void on_probe(int /*sig*/, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            auto     &uc          = *static_cast<ucontext_t *>(context);
            freeze::unwind_return(uc);
            if (info->si_code == SI_QUEUE && info->si_pid == posix::self_pid() &&
                info->si_value.sival_ptr == probe_token()) {
                answer_probe(freeze::ip(uc),
                             [&uc](std::uintptr_t to) -> void { freeze::set_ip(uc, to); });
            }
            freeze::prepare_return(uc);
            errno = saved_errno;
#if defined(SHNG_OS_FREEBSD) && (defined(SHNG_ARCH_ARM32) || defined(SHNG_ARCH_RV64))
            sync_live_registers(uc);
#endif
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

    void handler_after_fork_child() {
        // The probe signal is given back here whoever settles: a settling thread of the parent
        // is not in the child, and a forking thread that was settling finds nothing left to give
        // back when it closes the probe. Every real-time signal whose action is on_probe() gets
        // g_probe_previous back, which claim_signal() filled in the call that installed it, so a
        // fork before the store of g_probe_signal leaves none behind either. Nothing is queued in
        // a new process.
        g_probe_signal.store(0, std::memory_order_release);
        for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
            struct sigaction cur {};
            if (sigaction(s, nullptr, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) != 0 &&
                cur.sa_sigaction == &on_probe) {
                sigaction(s, &g_probe_previous, nullptr);
            }
        }
        if (g_state.load(std::memory_order_acquire) != install_state::installing) {
            return;
        }
        // The installer is not in the child. Installing again over our own action would save
        // it as the previous one, which chain() would then call. A fork that lands after the
        // kernel switched a signal to ours but before g_previous got the old action leaves it
        // unset, and the child restores SIG_DFL there.
        for (std::size_t i = 0; i < k_signals.size(); ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            struct sigaction cur {};
            if (sigaction(k_signals[i], nullptr, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) != 0 &&
                cur.sa_sigaction == &on_trap) {
                sigaction(k_signals[i], &g_previous[i], nullptr);
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        g_state.store(install_state::none, std::memory_order_release);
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

#ifdef SHNG_ARCH_ARM32
        // Read once here, so the handler's conversion never reads the auxiliary vector.
        static_cast<void>(arm32::vfp_d32());
#    ifdef SHNG_OS_FREEBSD
        // Likewise for the kernel the conversion writes back to.
        static_cast<void>(under_freebsd32());
#    endif
#endif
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
