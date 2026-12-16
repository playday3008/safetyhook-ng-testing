#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <ctime>

#include <algorithm>
#include <array>
#include <expected>
#include <sched.h>
#include <span>
#include <sys/types.h>
// sys/types.h first: the headers below need its types.
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/ucontext.h>
#include <sys/umtx.h>
#include <sys/user.h>
#include <unistd.h>

#include <shng/detail/freeze_lock.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/threads.hpp>

#include "os/posix/pid.hpp"
#include "policy/freebsd/signal_stop.hpp"
#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::freeze {
    namespace {
        /// One record of the thread listing: KERN_PROC_INC_THREAD gives a kinfo_proc per thread.
        constexpr std::size_t k_record = sizeof(kinfo_proc);

        /// Most records the listing buffer is grown to hold. A process with more threads fails
        /// the freeze anyway.
        constexpr std::size_t k_max_records = k_max_threads + 1;

        /// Records of room past the probed listing, for threads created before it is read.
        constexpr std::size_t k_headroom_records = 64;

        // Everything below is touched only by the freeze lock owner.

        /// The listing buffer, mapped for one freeze by open_listing().
        constinit std::byte  *g_buf      = nullptr;
        constinit std::size_t g_buf_size = 0;
        /// Bytes of g_buf the last snapshot() filled.
        constinit std::size_t g_len = 0;
        constinit pid_t       g_pid = 0;
        /// When send() stops waiting for room in the kernel's signal queue.
        constinit std::uint64_t g_send_deadline = 0;
        /// Whether sample() has read the listing for the current pass, and whether that read
        /// succeeded. begin_pass() clears the first.
        constinit bool g_pass_listed = false;
        constinit bool g_pass_ok     = false;
        /// Record after the one sample() found last. Slots are polled in the order the listing
        /// gave them, so the next lookup usually starts at its own record.
        constinit std::size_t g_pass_next = 0;

        auto now_ms() -> std::uint64_t {
            timespec ts {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (static_cast<std::uint64_t>(ts.tv_sec) * 1000U) +
                   (static_cast<std::uint64_t>(ts.tv_nsec) / 1000000U);
        }

        auto page_round(std::size_t size) -> std::size_t {
            const std::size_t page = os::info().page_size;
            return (size + page - 1) & ~(page - 1);
        }

        auto listing_mib() -> std::array<int, 4> {
            return {CTL_KERN, KERN_PROC, KERN_PROC_PID | KERN_PROC_INC_THREAD, g_pid};
        }

        /// Maps a `size`-byte listing buffer. Returns 0 or an errno value.
        auto map_buffer(std::size_t size) -> int {
            void *p = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                return errno;
            }
            g_buf      = static_cast<std::byte *>(p);
            g_buf_size = size;
            return 0;
        }

        void unmap_buffer() {
            if (g_buf != nullptr) {
                ::munmap(g_buf, g_buf_size);
            }
            g_buf      = nullptr;
            g_buf_size = 0;
            g_len      = 0;
        }

        /// Reads the thread listing into g_buf, mapping a larger buffer while it does not fit.
        /// Returns 0 or an errno value: ENOMEM once the listing outgrows k_max_records, or once
        /// mapping a larger buffer has failed.
        auto snapshot() -> int {
            const auto        mib = listing_mib();
            const std::size_t cap = page_round(k_max_records * k_record);
            for (;;) {
                // With no buffer, sysctl would only probe the size and report success.
                if (g_buf == nullptr) {
                    return ENOMEM;
                }
                std::size_t len = g_buf_size;
                if (::sysctl(mib.data(), mib.size(), g_buf, &len, nullptr, 0) == 0) {
                    g_len = len - (len % k_record);
                    return 0;
                }
                const int e = errno;
                if (e != ENOMEM || g_buf_size >= cap) {
                    return e;
                }
                const std::size_t next = std::min(g_buf_size * 2, cap);
                unmap_buffer();
                if (const int m = map_buffer(next); m != 0) {
                    return m;
                }
            }
        }

        auto record_count() -> std::size_t {
            return g_len / k_record;
        }

        auto record(std::size_t i) -> const kinfo_proc & {
            // The buffer is page-aligned and holds whole records.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return *reinterpret_cast<const kinfo_proc *>(g_buf + (i * k_record));
        }

        auto has_signal(const kinfo_proc &kp, int sig) -> bool {
            return sigismember(&kp.ki_sigmask, sig) == 1;
        }

        /// Reads one record of the listing for `sig`.
        auto sample_of(const kinfo_proc &kp, int sig) -> thread_sample {
            // ki_oncpu is NOCPU unless the thread is on a CPU; an uninterruptible SSLEEP is
            // busy, as SRUN, SLOCK and SWAIT are.
            const bool off_cpu       = kp.ki_oncpu == NOCPU;
            const bool interruptible = kp.ki_stat == SSLEEP && (kp.ki_tdflags & TDF_SINTR) != 0;
            return {
                .blocked  = has_signal(kp, sig),
                .internal = sigismember(&kp.ki_sigmask, SIGTHR) == 1,
                .worker   = false,
                .asleep   = off_cpu && (kp.ki_stat == SSTOP || interruptible),
                .pending  = sigismember(&kp.ki_siglist, sig) == 1,
                .cpu_ns   = static_cast<std::uint64_t>(kp.ki_runtime) * 1000U,
                .valid    = true,
            };
        }
    } // namespace

    auto open_listing(std::uint32_t freeze_timeout_ms) -> int {
        g_pid           = posix::self_pid();
        const auto  mib = listing_mib();
        std::size_t len = 0;
        if (::sysctl(mib.data(), mib.size(), nullptr, &len, nullptr, 0) != 0) {
            return errno;
        }
        const std::size_t size =
            page_round(std::min(len + (k_headroom_records * k_record), k_max_records * k_record));
        g_send_deadline = now_ms() + freeze_timeout_ms;
        return map_buffer(size);
    }

    void close_listing() {
        unmap_buffer();
    }

    /// Reads one kern.proc.pid snapshot with KERN_PROC_INC_THREAD. The kernel fills it under
    /// the process lock (kern_proc.c kern_proc_out), so it lists every live thread and is
    /// always complete. `fn` sends signals only, so the snapshot stays in g_buf while it runs.
    auto enumerate(int sig, thread_fn fn) -> std::expected<bool, error> {
        if (const int e = snapshot(); e != 0) {
            return make_error(errc::thread_freeze_failed, 0, static_cast<std::uint32_t>(e));
        }
        for (std::size_t i = 0, n = record_count(); i < n; ++i) {
            const kinfo_proc &kp = record(i);
            if (auto r = fn(static_cast<pid_t>(kp.ki_tid),
                            [&kp, sig] -> thread_sample { return sample_of(kp, sig); });
                !r) {
                return std::unexpected {r.error()};
            }
        }
        return true;
    }

    auto self() -> pid_t {
        long id = 0; // NOLINT(google-runtime-int): thr_self takes a long.
        ::thr_self(&id);
        return static_cast<pid_t>(id);
    }

    /// A sigqueue with __SIGQUEUE_TID queues an SI_QUEUE signal to one thread of this process
    /// (kern_sig.c kern_sigqueue). The kernel refuses it with EAGAIN while
    /// kern.sigqueue.max_pending_per_proc queued signals of the process are pending; parked
    /// threads take theirs, so it is retried until the freeze deadline.
    auto send(pid_t tid, const siginfo_t &info) -> int {
        const auto signo = static_cast<int>(static_cast<unsigned>(info.si_signo) | __SIGQUEUE_TID);
        for (;;) {
            if (::sigqueue(tid, signo, info.si_value) == 0) {
                return 0;
            }
            const int e = errno;
            if (e != EAGAIN || now_ms() >= g_send_deadline) {
                return e;
            }
            sched_yield();
        }
    }

    /// Reads the thread's record: ki_sigmask (its td_sigmask), ki_siglist (its td_siglist, the
    /// signals queued to the thread, which the freeze queues the stop signal as), ki_stat,
    /// ki_tdflags, ki_oncpu and ki_runtime. fill_kinfo_thread (kern_proc.c) copies the two sets
    /// under the process lock and the thread lock, so they are one reading. Answers from one
    /// snapshot per pass of the arrival wait. A thread that changes after that snapshot is seen so
    /// on the next pass.
    auto sample(pid_t tid, int sig) -> thread_sample {
        if (!g_pass_listed) {
            g_pass_ok     = snapshot() == 0;
            g_pass_listed = true;
            g_pass_next   = 0;
        }
        if (!g_pass_ok) {
            return {};
        }
        const std::size_t n = record_count();
        for (std::size_t k = 0; k < n; ++k) {
            const std::size_t i  = (g_pass_next + k) % n;
            const kinfo_proc &kp = record(i);
            if (kp.ki_tid == tid) {
                g_pass_next = i + 1;
                return sample_of(kp, sig);
            }
        }
        return {};
    }

    void begin_pass() {
        g_pass_listed = false;
    }

    /// An exiting thread leaves the tid lookup and drops its pending signals under one hold of
    /// the process lock (kern_thr.c kern_thr_exit), and no thread lingers after its exit the way
    /// a Linux thread-group leader does, so a thread runs until thr_kill no longer finds it.
    auto liveness_of(pid_t /*pid*/, pid_t tid) -> liveness {
        if (::thr_kill(tid, 0) != 0 && errno == ESRCH) {
            return liveness::gone;
        }
        return liveness::running;
    }

    void wait(std::uint32_t *word, std::uint32_t value) {
        ::_umtx_op(word, UMTX_OP_WAIT_UINT_PRIVATE, value, nullptr, nullptr);
    }

    void wake_all(std::uint32_t *word) {
        ::_umtx_op(word, UMTX_OP_WAKE_PRIVATE, INT_MAX, nullptr, nullptr);
    }

#ifdef SHNG_ARCH_X64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_rip);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_rsp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.mc_rip = static_cast<__register_t>(ip);
    }
#elifdef SHNG_ARCH_X86
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_eip);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_esp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.mc_eip = static_cast<__register_t>(ip);
    }
#elifdef SHNG_ARCH_ARM64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_elr);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_sp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.mc_gpregs.gp_elr = static_cast<__register_t>(ip);
    }
#elifdef SHNG_ARCH_RV64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_sepc);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_sp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.mc_gpregs.gp_sepc = static_cast<__register_t>(ip);
    }
#elifdef SHNG_ARCH_ARM32
    // An arm kernel fills and restores it from tf_pc (get_mcontext and set_mcontext in
    // sys/arm/arm/exec_machdep.c), the freebsd32 layer of an arm64 kernel from tf_elr as
    // mc_gregset[15] (get_mcontext32 and set_mcontext32 in sys/arm64/arm64/freebsd32_machdep.c).
    // The T bit in _REG_CPSR is left alone: the trampoline copy runs in the original's state.
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[_REG_PC]);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[_REG_SP]);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.__gregs[_REG_PC] = static_cast<__greg_t>(ip);
    }
#else
#    error "safetyhook-ng: no instruction pointer in ucontext_t for this architecture"
#endif

#ifdef SHNG_ARCH_ARM32
    namespace {
        constexpr std::uint32_t k_cpsr_t = 1U << 5;
        /// ITSTATE: IT[1:0] in bits 26:25, IT[7:2] in bits 15:10.
        constexpr std::uint32_t k_cpsr_it = (0x3U << 25) | (0x3FU << 10);

        // Without an alternate stack the sigframe the kernel builds below the interrupted sp ends
        // with the VFP context, so the word just below sp is either that struct's tail padding
        // or alignment slack, and sigreturn reads nothing from it: sendsig
        // (sys/arm/arm/exec_machdep.c) and freebsd32_sendsig
        // (sys/arm64/arm64/freebsd32_machdep.c) place the frame at (sp - sizeof frame) & ~7, and
        // the frame ends with sf_vfp. A thread with an alternate stack gets the frame there and
        // its own stack below sp stays untouched.
        static_assert(sizeof(mcontext_vfp_t) - offsetof(mcontext_vfp_t, mcv_fpscr) -
                          sizeof(mcontext_vfp_t {}.mcv_fpscr) >=
                      4);
    } // namespace
} // namespace shng::detail::freeze

// Resumes a Thumb thread from A32 state: pops the resume address prepare_return() stored below
// the thread's sp, which restores that sp, and branches to it, switching to Thumb by its bit 0.
// Nothing else changes, flags included.
extern "C" void shng_freebsd_thumb_resume();
__asm__(".pushsection .text.shng_freebsd_thumb_resume,\"ax\",%progbits\n"
        ".p2align 2\n"
        ".arm\n"
        ".globl shng_freebsd_thumb_resume\n"
        ".hidden shng_freebsd_thumb_resume\n"
        ".type shng_freebsd_thumb_resume, %function\n"
        "shng_freebsd_thumb_resume:\n"
        "ldr pc, [sp], #4\n"
        ".size shng_freebsd_thumb_resume, . - shng_freebsd_thumb_resume\n"
#    ifdef __thumb__
        // Back to the state the compiler emits this file's code in.
        ".thumb\n"
#    endif
        ".popsection");

namespace shng::detail::freeze {
    // An arm64 kernel cannot return a 32-bit process to Thumb code from a signal handler:
    // set_mcontext32 (sys/arm64/arm64/freebsd32_machdep.c) refuses a saved CPSR whose bits
    // outside PSR_SETTABLE_32, which is only NZCV (sys/arm64/include/armreg.h), differ from those
    // at the sigreturn, made by aarch32_sigcode in A32 (sys/arm64/arm64/locore.S), and
    // freebsd32_sigreturn turns that refusal into a return of 0, after which the trampoline calls
    // exit(0). So a context in Thumb state resumes through shng_freebsd_thumb_resume in A32
    // instead, with its resume address one word below its sp. A native arm kernel restores T
    // itself (set_mcontext in sys/arm/arm/exec_machdep.c), and the detour is harmless there. A
    // thread inside an IT block cannot be resumed this way, as only an exception return
    // restores ITSTATE, so its context is left alone: under an arm64 kernel the process then
    // exits.
    void prepare_return(ucontext_t &uc) {
        auto &gr = uc.uc_mcontext.__gregs;
        if ((gr[_REG_CPSR] & k_cpsr_t) == 0 || (gr[_REG_CPSR] & k_cpsr_it) != 0) {
            return;
        }
        const __greg_t slot = gr[_REG_SP] - 4;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
        *reinterpret_cast<std::uint32_t *>(slot) = gr[_REG_PC] | 1U;
        gr[_REG_SP]                              = slot;
        gr[_REG_PC] = reinterpret_cast<__greg_t>(&shng_freebsd_thumb_resume);
        gr[_REG_CPSR] &= ~k_cpsr_t;
    }

    // A thread released by one freeze may take the next freeze's stop signal before it has run
    // the stub, the signal then being delivered as sigreturn completes: its context is A32 at
    // the stub, with the Thumb resume address in the word at sp. That context is put back the
    // way prepare_return() found it, so the remap sees the real pc.
    void unwind_return(ucontext_t &uc) {
        auto &gr = uc.uc_mcontext.__gregs;
        if (gr[_REG_PC] != reinterpret_cast<__greg_t>(&shng_freebsd_thumb_resume) ||
            (gr[_REG_CPSR] & k_cpsr_t) != 0) {
            return;
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
        const std::uint32_t resume = *reinterpret_cast<const std::uint32_t *>(gr[_REG_SP]);
        gr[_REG_PC]                = resume & ~1U;
        gr[_REG_SP] += 4;
        gr[_REG_CPSR] |= k_cpsr_t;
    }
#else
    void unwind_return(ucontext_t & /*uc*/) {}

    void prepare_return(ucontext_t & /*uc*/) {}
#endif
} // namespace shng::detail::freeze

namespace shng::detail {
    /// Holds the freeze lock around the whole freeze, so the listing buffer is mapped before
    /// the first signal is sent and unmapped after the thaw by the one thread that uses it.
    auto freebsd_signal_stop_run(int                                                offset,
                                 std::span<const threads::ip_map>                   maps,
                                 detail::function_ref<std::expected<void, error>()> fn,
                                 const options &o) -> std::expected<void, error> {
        if (auto registered = freeze::ensure_fork_handler(); !registered) {
            return std::unexpected {registered.error()};
        }
        if (!freeze_lock_try_acquire(o.lock_timeout_ms)) {
            return make_error(errc::thread_freeze_failed);
        }
        std::expected<void, error> result {};
        if (const int e = freeze::open_listing(o.freeze_timeout_ms); e != 0) {
            result = make_error(errc::thread_freeze_failed, 0, static_cast<std::uint32_t>(e));
        } else {
            result = freeze::run(offset, maps, fn, o);
        }
        freeze::close_listing();
        freeze_lock_release();
        return result;
    }
} // namespace shng::detail
