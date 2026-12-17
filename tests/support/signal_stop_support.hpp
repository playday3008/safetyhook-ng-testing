#pragma once

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <span>
#include <spawn.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/patch.hpp>

#include "support/code_buffer.hpp"
#include "support/time_scale.hpp"

#ifdef SHNG_TEST_INTERNALS
#    include "policy/posix/signal_freeze.hpp"
#endif

extern char **environ;

/// Targets and helpers shared by the signal_stop thread policy tests of each POSIX OS.
namespace shng::test {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_X86)
    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret.
    inline constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};

    /// mov eax, 43; ret, then padding: rel32 fits, the 14-byte absolute form does not.
    inline constexpr std::array<std::uint8_t, 16> k_short43 {0xB8,
                                                             0x2B,
                                                             0x00,
                                                             0x00,
                                                             0x00,
                                                             0xC3,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC,
                                                             0xCC};

    /// xor eax, eax; cmp al, [rdx]; jz -4; mov eax, 42; ret. The loop at offset 2 spins while
    /// the byte rdx (edx on x86) points at is 0, and lies entirely inside the 6 bytes a rel32
    /// patch steals, so its relocated copy in the trampoline reads the same flag.
    inline constexpr std::array<std::uint8_t, 12> k_spin {
        0x31, 0xC0, 0x3A, 0x02, 0x74, 0xFC, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};

    /// The patch that steals exactly the loop of k_spin.
    using spin_patch                           = patch::rel32_only;
    inline constexpr std::size_t k_spin_stolen = 6;
#elifdef SHNG_ARCH_ARM64
    /// mov w0, #42; mov w1, #1; add w0, w0, w1; nop; ret.
    inline constexpr std::array<std::uint8_t, 20> k_ret43 {0x40, 0x05, 0x80, 0x52, 0x21, 0x00, 0x80,
                                                           0x52, 0x00, 0x00, 0x01, 0x0B, 0x1F, 0x20,
                                                           0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};

    /// mov w0, #43; ret, then brk #0 padding: B fits, the 16-byte absolute form does not,
    /// because stealing stops at the ret (src/arch/arm64/inline_plan.cpp).
    inline constexpr std::array<std::uint8_t, 16> k_short43 {0x60,
                                                             0x05,
                                                             0x80,
                                                             0x52,
                                                             0xC0,
                                                             0x03,
                                                             0x5F,
                                                             0xD6,
                                                             0x00,
                                                             0x00,
                                                             0x20,
                                                             0xD4,
                                                             0x00,
                                                             0x00,
                                                             0x20,
                                                             0xD4};

    /// mov w0, #0; ldrb w9, [x2]; cbz w9, -4; mov w0, #42; ret. The loop at offset 4 spins
    /// while the byte x2 points at is 0, and lies entirely inside the 16 bytes the absolute
    /// patch steals, so its relocated copy in the trampoline reads the same flag. x16 is dead
    /// at the target and at the ret the trampoline jumps back to.
    inline constexpr std::array<std::uint8_t, 20> k_spin {0x00, 0x00, 0x80, 0x52, 0x49, 0x00, 0x40,
                                                          0x39, 0xE9, 0xFF, 0xFF, 0x34, 0x40, 0x05,
                                                          0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6};

    /// The patch that steals exactly the loop of k_spin; B would steal only the first word.
    using spin_patch                           = patch::abs_only;
    inline constexpr std::size_t k_spin_stolen = 16;
#elifdef SHNG_ARCH_RV64
    /// li a0, 42; li a1, 1; add a0, a0, a1; nop x4; ret.
    inline constexpr std::array<std::uint8_t, 32> k_ret43 {0x13, 0x05, 0xA0, 0x02, 0x93, 0x05, 0x10,
                                                           0x00, 0x33, 0x05, 0xB5, 0x00, 0x13, 0x00,
                                                           0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x13,
                                                           0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
                                                           0x67, 0x80, 0x00, 0x00};

    /// li a0, 43; ret, then ebreak padding: the 8-byte rel32 fits, the absolute form does not,
    /// because stealing stops at the ret (src/arch/rv64/inline_plan.cpp).
    inline constexpr std::array<std::uint8_t, 16> k_short43 {0x13,
                                                             0x05,
                                                             0xB0,
                                                             0x02,
                                                             0x67,
                                                             0x80,
                                                             0x00,
                                                             0x00,
                                                             0x73,
                                                             0x00,
                                                             0x10,
                                                             0x00,
                                                             0x73,
                                                             0x00,
                                                             0x10,
                                                             0x00};

    /// lbu t0, 0(a2); beqz t0, -4; li a0, 42; ret. The loop at offset 0 spins while the byte a2
    /// points at is 0, and is exactly the 8 bytes the rel32 patch steals, so its relocated copy
    /// in the trampoline reads the same flag. It references neither t1 nor anything t1 holds.
    inline constexpr std::array<std::uint8_t, 16> k_spin {0x83,
                                                          0x42,
                                                          0x06,
                                                          0x00,
                                                          0xE3,
                                                          0x8E,
                                                          0x02,
                                                          0xFE,
                                                          0x13,
                                                          0x05,
                                                          0xA0,
                                                          0x02,
                                                          0x67,
                                                          0x80,
                                                          0x00,
                                                          0x00};

    /// The patch that steals exactly the loop of k_spin.
    using spin_patch                           = patch::rel32_only;
    inline constexpr std::size_t k_spin_stolen = 8;
#elifdef SHNG_ARCH_ARM32
    /// A32 mov r0, #42; mov r1, #1; add r0, r0, r1; nop; bx lr.
    inline constexpr std::array<std::uint8_t, 20> k_ret43 {0x2A, 0x00, 0xA0, 0xE3, 0x01, 0x10, 0xA0,
                                                           0xE3, 0x01, 0x00, 0x80, 0xE0, 0x00, 0xF0,
                                                           0x20, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1};

    /// T32 movs r0, #43; bx lr, then udf #0 padding: B.W fits, the 8-byte absolute form does
    /// not, because stealing stops at the bx (src/arch/arm32/inline_plan.cpp).
    inline constexpr std::array<std::uint8_t, 16> k_short43 {0x2B,
                                                             0x20,
                                                             0x70,
                                                             0x47,
                                                             0x00,
                                                             0xDE,
                                                             0x00,
                                                             0xDE,
                                                             0x00,
                                                             0xDE,
                                                             0x00,
                                                             0xDE,
                                                             0x00,
                                                             0xDE,
                                                             0x00,
                                                             0xDE};

    /// T32 ldrb r3, [r2]; cmp r3, #0; beq.n -8; movs r0, #42; bx lr. The loop at offset 0
    /// spins while the byte r2 points at is 0, and lies entirely inside the 8 bytes the
    /// absolute patch steals at a 4-aligned address, so its relocated copy in the trampoline
    /// reads the same flag. An A32 loop needs three instructions, more than any patch steals.
    inline constexpr std::array<std::uint8_t, 10> k_spin {
        0x13, 0x78, 0x00, 0x2B, 0xFC, 0xD0, 0x2A, 0x20, 0x70, 0x47};

    /// The patch that steals exactly the loop of k_spin; B.W would steal only half of it.
    using spin_patch                           = patch::abs_only;
    inline constexpr std::size_t k_spin_stolen = 8;
#endif

#ifdef SHNG_ARCH_ARM32
    /// Bit 0 of the entry of k_short43 and k_spin, which are T32 code on ARM32.
    inline constexpr std::uintptr_t k_short_code_thumb = 1;
#else
    inline constexpr std::uintptr_t k_short_code_thumb = 0;
#endif

    /// k_short43 or k_spin placed at `address`, as a function pointer in its instruction set.
    template<class Fn>
    auto short_code_entry(std::uintptr_t address) -> Fn * {
        return reinterpret_cast<Fn *>(address | k_short_code_thumb);
    }

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
    /// The third integer argument travels in rdx (x2 on ARM64, a2 on RV64, r2 on ARM32).
    using spin_fn = int(int, int, const volatile std::uint8_t *);

    inline auto spin_seven(int /*a*/, int /*b*/, const volatile std::uint8_t * /*flag*/) -> int {
        return 7;
    }

    inline auto call_spin(spin_fn *fn, const volatile std::uint8_t *flag) -> int {
        return fn(0, 0, flag);
    }
#elif defined(SHNG_ARCH_X86)
    /// The second fastcall argument travels in edx, and nothing is left on the stack.
    using spin_fn = int __attribute__((fastcall)) (int, const volatile std::uint8_t *);

    inline auto __attribute__((fastcall))
    spin_seven(int /*a*/, const volatile std::uint8_t * /*flag*/) -> int {
        return 7;
    }

    inline auto call_spin(spin_fn *fn, const volatile std::uint8_t *flag) -> int {
        return fn(0, flag);
    }
#endif

    inline auto seven() -> int {
        return 7;
    }

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
    /// prefer_rel32 has a single form on ARM64 and RV64; with the absolute form after it, a retry
    /// after a failed freeze would show.
    struct rel32_then_abs {
        static constexpr std::array forms {jump_form::rel32, jump_form::abs_indirect};
    };

    /// `P` with a patch policy that has more than one form, so a retry after a failed freeze
    /// would show.
    template<class P>
    using retry_policies = with_patch<P, rel32_then_abs>;
#else
    template<class P>
    using retry_policies = P;
#endif

    inline auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(size);
        std::memcpy(out.data(), reinterpret_cast<const void *>(address), size);
        return out;
    }

    /// Threads that run `body(stop)` until stop() or destruction, so a failed REQUIRE still
    /// joins them.
    class spin_workers {
      public:
        spin_workers()                                         = default;
        spin_workers(const spin_workers &)                     = delete;
        auto operator=(const spin_workers &) -> spin_workers & = delete;
        ~spin_workers() { stop(); }

        template<class Fn>
        void spawn(std::size_t count, Fn body) {
            for (std::size_t i = 0; i < count; ++i) {
                threads_.emplace_back([this, body] { body(stop_); });
            }
        }

        void stop() {
            stop_.store(true, std::memory_order_relaxed);
            stop_.notify_all();
            for (auto &t : threads_) {
                if (t.joinable()) {
                    t.join();
                }
            }
        }

      private:
        std::atomic<bool>        stop_ {false};
        std::vector<std::thread> threads_;
    };

    template<class Pred>
    void wait_for(Pred pred) {
        while (!pred()) {
            std::this_thread::yield();
        }
    }

    /// The signal an earlier signal_stop freeze keeps claimed for a thread it went on without, or
    /// 0. Without the internals, as against the shared library, always 0, which is right in a
    /// process where no earlier freeze kept one.
    inline auto kept_stop_signal() -> int {
#ifdef SHNG_TEST_INTERNALS
        return detail::freeze::kept_signal();
#else
        return 0;
#endif
    }

    /// The real-time signal the next signal_stop freeze with offset 0 uses: kept_stop_signal(),
    /// else the first from SIGRTMIN whose action is SIG_DFL, or 0 if there is none.
    inline auto stop_signal() -> int {
        if (const int kept = kept_stop_signal(); kept != 0) {
            return kept;
        }
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            struct sigaction sa {};
            if (sigaction(sig, nullptr, &sa) == 0 && (sa.sa_flags & SA_SIGINFO) == 0 &&
                sa.sa_handler == SIG_DFL) {
                return sig;
            }
        }
        return 0;
    }

    /// A thread that blocks `sig` and waits for it in sigwaitinfo. The kernel unblocks the
    /// waited signal for the length of the wait, so a freeze lists the thread as not blocking it,
    /// and then the wait, not the freeze's handler, takes the stop signal. From then on the thread
    /// keeps the signal blocked until stopped.
    class sigwait_thread {
      public:
        /// `self_tid` returns the calling thread's id as the freeze lists it.
        sigwait_thread(int sig, pid_t (*self_tid)())
            : sig_(sig),
              thread_([this, self_tid]() -> void { run(self_tid); }) {
            wait_for([&]() -> bool { return tid_.load() != 0; });
        }
        sigwait_thread(const sigwait_thread &)                     = delete;
        auto operator=(const sigwait_thread &) -> sigwait_thread & = delete;
        sigwait_thread(sigwait_thread &&)                          = delete;
        auto operator=(sigwait_thread &&) -> sigwait_thread &      = delete;
        ~sigwait_thread() { stop(); }

        [[nodiscard]] auto tid() const -> pid_t { return tid_.load(); }

        /// Instances of the signal the wait took that a freeze sent (SI_QUEUE).
        [[nodiscard]] auto taken() const -> int { return taken_.load(); }

        void stop() {
            if (!thread_.joinable()) {
                return;
            }
            stop_.store(true);
            // Ends a wait that no freeze ended. Only a freeze sends the signal otherwise, and
            // none runs while the test stops the thread.
            if (taken_.load() == 0) {
                pthread_kill(thread_.native_handle(), sig_);
            }
            thread_.join();
        }

      private:
        void run(pid_t (*self_tid)()) {
            sigset_t set;
            sigemptyset(&set);
            sigaddset(&set, sig_);
            pthread_sigmask(SIG_BLOCK, &set, nullptr);
            tid_.store(self_tid());
            siginfo_t info {};
            if (sigwaitinfo(&set, &info) == sig_ && info.si_code == SI_QUEUE) {
                taken_.fetch_add(1);
            }
            while (!stop_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
            }
        }

        int                sig_;
        std::atomic<pid_t> tid_ {0};
        std::atomic<int>   taken_ {0};
        std::atomic<bool>  stop_ {false};
        std::thread        thread_;
    };

    /// How a handler_thread enters its signal handler.
    enum class handler_entry : std::uint8_t {
        /// SIGUSR1, raised by the thread itself and taken on its alternate stack.
        altstack,
        /// SIGSEGV, from a read of a PROT_NONE page, taken on the thread's own stack.
        fault,
    };

    inline constinit std::atomic<bool>           g_handler_entered {false};
    inline constinit std::atomic<bool>           g_handler_leave {false};
    inline constinit std::atomic<std::uintptr_t> g_fault_page {0};
    inline constinit std::atomic<std::size_t>    g_fault_page_size {0};

    inline void stay_in_handler() {
        g_handler_entered.store(true);
        while (!g_handler_leave.load()) {
            sched_yield();
        }
    }

    inline void altstack_handler(int /*sig*/, siginfo_t * /*info*/, void * /*ctx*/) {
        stay_in_handler();
    }

    inline void fault_handler(int sig, siginfo_t *info, void * /*ctx*/) {
        const std::uintptr_t page = g_fault_page.load();
        const std::size_t    size = g_fault_page_size.load();
        if (reinterpret_cast<std::uintptr_t>(info->si_addr) - page >= size) {
            // Not the test's fault: the default action ends the process as the read retries.
            signal(sig, SIG_DFL);
            return;
        }
        stay_in_handler();
        // The read retries on return.
        mprotect(reinterpret_cast<void *>(page), size, PROT_READ);
    }

    /// A thread that stays inside a signal handler, entered as `entry` says, from construction
    /// until release(). The handler is installed for the object's lifetime.
    class handler_thread {
      public:
        explicit handler_thread(handler_entry entry)
            : entry_(entry),
              sig_(entry == handler_entry::altstack ? SIGUSR1 : SIGSEGV) {
            g_handler_entered.store(false);
            g_handler_leave.store(false);
            if (entry == handler_entry::fault) {
                page_size_ = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
                void *const page =
                    mmap(nullptr, page_size_, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (page == MAP_FAILED) {
                    return;
                }
                page_ = page;
                g_fault_page.store(reinterpret_cast<std::uintptr_t>(page));
                g_fault_page_size.store(page_size_);
            }
            struct sigaction sa {};
            sa.sa_sigaction = entry == handler_entry::altstack ? &altstack_handler : &fault_handler;
            sa.sa_flags     = SA_SIGINFO | (entry == handler_entry::altstack ? SA_ONSTACK : 0);
            sigemptyset(&sa.sa_mask);
            if (sigaction(sig_, &sa, &saved_) != 0) {
                return;
            }
            installed_ = true;
            thread_    = std::thread([this]() -> void { run(); });
            wait_for([&]() -> bool { return g_handler_entered.load() || left_.load(); });
        }
        handler_thread(const handler_thread &)                     = delete;
        auto operator=(const handler_thread &) -> handler_thread & = delete;
        handler_thread(handler_thread &&)                          = delete;
        auto operator=(handler_thread &&) -> handler_thread &      = delete;
        ~handler_thread() {
            if (thread_.joinable()) {
                release();
                stop_.store(true);
                stop_.notify_all();
                thread_.join();
            }
            if (installed_) {
                sigaction(sig_, &saved_, nullptr);
            }
            if (page_ != nullptr) {
                munmap(page_, page_size_);
            }
        }

        /// True if the thread is inside the handler.
        [[nodiscard]] auto inside() const -> bool {
            return g_handler_entered.load() && !left_.load();
        }

        /// Lets the handler return and waits until it has.
        void release() {
            g_handler_leave.store(true);
            wait_for([&]() -> bool { return left_.load(); });
        }

      private:
        static constexpr std::size_t k_altstack_size = std::size_t {64} * 1024;

        void run() {
            std::vector<std::byte> altstack;
            if (entry_ == handler_entry::altstack) {
                altstack.resize(k_altstack_size);
                stack_t ss {};
                ss.ss_sp    = altstack.data();
                ss.ss_size  = altstack.size();
                ss.ss_flags = 0;
                if (sigaltstack(&ss, nullptr) == 0) {
                    pthread_kill(pthread_self(), SIGUSR1);
                }
            } else {
                static_cast<void>(*static_cast<const volatile char *>(page_));
            }
            left_.store(true);
            stop_.wait(false);
            if (entry_ == handler_entry::altstack) {
                stack_t off {};
                off.ss_flags = SS_DISABLE;
                sigaltstack(&off, nullptr);
            }
        }

        handler_entry     entry_;
        int               sig_;
        struct sigaction  saved_ {};
        bool              installed_ {false};
        void             *page_ {nullptr};
        std::size_t       page_size_ {0};
        std::atomic<bool> left_ {false};
        std::atomic<bool> stop_ {false};
        std::thread       thread_;
    };

    inline constinit std::atomic<bool> g_late_in_handler {false};
    inline constinit std::atomic<bool> g_late_left {false};
    inline constinit std::atomic<int>  g_late_pipe {-1};
    inline constinit std::atomic<int>  g_late_wake {-1};

    /// SIGUSR1's handler for late_worker: sleeps on a pipe until the worker is woken.
    inline void late_sleep_handler(int /*sig*/, siginfo_t * /*info*/, void * /*ctx*/) {
        g_late_in_handler.store(true);
        char c = 0;
        while (::read(g_late_pipe.load(), &c, 1) < 0 && errno == EINTR) {
        }
        g_late_left.store(true);
    }

    /// Wakes the worker of the late_worker in this process; it then leaves SIGUSR1's handler.
    inline void wake_late_worker() {
        const char go = 1;

        [[maybe_unused]] const auto sent = ::write(g_late_wake.load(), &go, 1);
    }

    /// For a forked child: a worker spins in k_spin's stolen loop until SIGUSR1 interrupts it
    /// there; the handler, installed for good, blocks every signal and sleeps until
    /// wake_late_worker(). A freeze then goes on without the worker, its stop signal queued, and
    /// the worker takes that signal as the handler returns. Exits the process with status 3 if
    /// the setup fails. `self_tid` returns the calling thread's id as the freeze lists it.
    class late_worker {
      public:
        explicit late_worker(pid_t (*self_tid)()) : code_(make_code(k_spin)) {
            std::array<int, 2> fds {-1, -1};
            if (code_.address() == 0 || ::pipe(fds.data()) != 0) {
                _exit(3);
            }
            g_late_pipe.store(fds.at(0));
            g_late_wake.store(fds.at(1));
            struct sigaction sa {};
            sa.sa_sigaction = &late_sleep_handler;
            sa.sa_flags     = SA_SIGINFO;
            sigfillset(&sa.sa_mask);
            if (sigaction(SIGUSR1, &sa, nullptr) != 0) {
                _exit(3);
            }
            thread_ = std::thread([this, self_tid]() -> void {
                tid_.store(self_tid());
                result_.store(call_spin(entry(), &flag_));
            });
            wait_for([&]() -> bool { return tid_.load() != 0; });
            // Long enough that the worker sits in the loop when the signal arrives.
            std::this_thread::sleep_for(std::chrono::milliseconds {50});
            pthread_kill(thread_.native_handle(), SIGUSR1);
            wait_for([]() -> bool { return g_late_in_handler.load(); });
        }
        late_worker(const late_worker &)                     = delete;
        auto operator=(const late_worker &) -> late_worker & = delete;
        late_worker(late_worker &&)                          = delete;
        auto operator=(late_worker &&) -> late_worker &      = delete;
        ~late_worker() { finish(); }

        [[nodiscard]] auto entry() const -> spin_fn * {
            return short_code_entry<spin_fn>(code_.address());
        }

        [[nodiscard]] auto code_address() const -> std::uintptr_t { return code_.address(); }

        [[nodiscard]] auto tid() const -> pid_t { return tid_.load(); }

        /// Wakes the worker if nothing has, lets it leave the loop and joins it; returns what
        /// k_spin returned, 42 when the worker left the loop through either copy of it.
        auto finish() -> int {
            if (thread_.joinable()) {
                wake_late_worker();
                flag_ = 1;
                thread_.join();
            }
            return result_.load();
        }

      private:
        code_buffer           code_;
        volatile std::uint8_t flag_ {0};
        std::atomic<pid_t>    tid_ {0};
        std::atomic<int>      result_ {0};
        std::thread           thread_;
    };

    /// Makes the page holding `address` inaccessible, unless it also holds `keep`, so that a
    /// thread left inside a freed trampoline faults instead of running stale bytes.
    inline void seal_page(std::uintptr_t address, std::uintptr_t keep) {
        const auto page = static_cast<std::uintptr_t>(sysconf(_SC_PAGESIZE));
        const auto at   = address & ~(page - 1);
        if (at != (keep & ~(page - 1))) {
            mprotect(reinterpret_cast<void *>(at), page, PROT_NONE);
        }
    }

    /// The body of a forked child for "moves a thread that took the signal after the freeze":
    /// `Hook::create` with `o` goes on without the late_worker, which then takes its signal.
    /// Exits 0 only if the worker left the loop through the trampoline copy; 4 if the create
    /// failed.
    template<class Hook>
    [[noreturn]] void late_signal_child(const options &o, pid_t (*self_tid)()) {
        late_worker w {self_tid};
        const auto  h = Hook::create(w.entry(), &spin_seven, o);
        const int   r = w.finish();
        if (!h) {
            _exit(4);
        }
        _exit(r == 42 ? 0 : 1);
    }

    /// The body of a forked child: create (kept set A), disable (kept set B) and reset while the
    /// late_worker sleeps in its handler, with the freed trampoline's page sealed; then the worker
    /// takes its signal. A then B return it to the original loop. Exits 0 only if it left that
    /// loop; 4 or 5 if the create or the disable failed. A alone, or B before A, would leave it in
    /// the sealed trampoline.
    template<class Hook>
    [[noreturn]] void late_composition_child(const options &o, pid_t (*self_tid)()) {
        late_worker w {self_tid};
        auto        h = Hook::create(w.entry(), &spin_seven, o);
        if (!h) {
            _exit(4);
        }
        if (!h->disable()) {
            _exit(5);
        }
        const auto trampoline = reinterpret_cast<std::uintptr_t>(h->original());
        h->reset();
        seal_page(trampoline, w.code_address());
        _exit(w.finish() == 42 ? 0 : 1);
    }

#ifdef SHNG_TEST_INTERNALS
    inline constinit std::atomic<bool>  g_join_armed {false};
    inline constinit std::atomic<bool>  g_join_parked {false};
    inline constinit std::atomic<pid_t> g_join_tid {0};

    /// True if thread `tid` is asleep with SIGSEGV blocked, which, once the late_worker has left
    /// SIGUSR1's handler, only the stop signal's handler does.
    inline auto parked_in_stop_handler(pid_t tid) -> bool {
        detail::freeze::begin_pass();
        const detail::freeze::thread_sample s = detail::freeze::sample(tid, SIGSEGV);
        return s.valid && s.blocked && s.asleep;
    }

    /// posix_mprotect, except that the first write once g_join_armed is set wakes the late_worker
    /// and waits, bounded, until it has left SIGUSR1's handler and parked in the stop signal's
    /// handler, which it can only do inside the freeze running the write, as a late thread.
    /// g_join_parked records that it did.
    struct join_memory {
        static void prepare() { memory::posix_mprotect::prepare(); }
        static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<memory::restore_token, error> {
            return memory::posix_mprotect::protect(address, size, prot);
        }
        static void restore(const memory::restore_token &token) {
            memory::posix_mprotect::restore(token);
        }
        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            if (g_join_armed.exchange(false)) {
                wake_late_worker();
                for (int i = 0; i < 10000 && !g_join_parked.load(); ++i) {
                    if (g_late_left.load() && parked_in_stop_handler(g_join_tid.load())) {
                        g_join_parked.store(true);
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds {1});
                    }
                }
            }
            return memory::posix_mprotect::write(address, bytes);
        }
    };

    /// The body of a forked child: create (kept set A) while the late_worker sleeps in its
    /// handler, then disable with join_memory, so the worker takes its signal during the disable's
    /// freeze and parks in it; then reset, with the freed trampoline's page sealed. The worker
    /// is moved through A, then through the disable's maps, back to the original loop. Exits 0
    /// only if it parked in the disable's freeze and left the original loop; 4 or 5 if the create
    /// or the disable failed, 6 if it did not park.
    template<class Hook>
    [[noreturn]] void late_join_child(const options &o, pid_t (*self_tid)()) {
        late_worker w {self_tid};
        auto        h = Hook::create(w.entry(), &spin_seven, o);
        if (!h) {
            _exit(4);
        }
        g_join_tid.store(w.tid());
        g_join_armed.store(true);
        if (!h->disable()) {
            _exit(5);
        }
        if (!g_join_parked.load()) {
            _exit(6);
        }
        const auto trampoline = reinterpret_cast<std::uintptr_t>(h->original());
        h->reset();
        seal_page(trampoline, w.code_address());
        _exit(w.finish() == 42 ? 0 : 1);
    }
#endif

    /// A thread inside posix_spawn whose child blocks opening a FIFO for reading, before it
    /// execs, until a helper process opens the FIFO for writing. The helper is forked before any
    /// thread exists, so no fork runs concurrently with the posix_spawn.
    class fifo_spawn {
      public:
        /// `self_tid` returns the calling thread's id as the freeze lists it. After release(),
        /// the helper waits `delay_ms` before it opens the FIFO.
        fifo_spawn(pid_t (*self_tid)(), int delay_ms) {
            char tmpl[] = "/tmp/shng-spawn-XXXXXX";
            if (mkdtemp(tmpl) == nullptr) {
                return;
            }
            dir_  = tmpl;
            fifo_ = dir_ + "/fifo";
            if (mkfifo(fifo_.c_str(), 0600) != 0 || pipe2(go_.data(), O_CLOEXEC) != 0) {
                return;
            }
            helper_ = fork();
            if (helper_ == 0) {
                close(go_[1]);
                char go = 0;
                if (read(go_[0], &go, 1) == 1) {
                    usleep(static_cast<useconds_t>(go != 0 ? delay_ms : 0) * 1000);
                    const int fd = open(fifo_.c_str(), O_WRONLY);
                    if (fd >= 0) {
                        close(fd);
                    }
                }
                _exit(0);
            }
            close(go_[0]);
            go_[0] = -1;
            if (helper_ < 0) {
                return;
            }
            thread_ = std::thread([this, self_tid]() -> void { run(self_tid); });
            wait_for([&]() -> bool { return tid_.load() != 0; });
        }
        fifo_spawn(const fifo_spawn &)                     = delete;
        auto operator=(const fifo_spawn &) -> fifo_spawn & = delete;
        fifo_spawn(fifo_spawn &&)                          = delete;
        auto operator=(fifo_spawn &&) -> fifo_spawn &      = delete;
        ~fifo_spawn() {
            signal_helper(false);
            if (thread_.joinable()) {
                thread_.join();
            }
            if (helper_ > 0) {
                // A failed spawn leaves the helper blocked opening a FIFO nobody reads.
                if (!ok_.load()) {
                    kill(helper_, SIGKILL);
                }
                int status = 0;
                waitpid(helper_, &status, 0);
            }
            if (go_[1] >= 0) {
                close(go_[1]);
            }
            if (!fifo_.empty()) {
                unlink(fifo_.c_str());
            }
            if (!dir_.empty()) {
                rmdir(dir_.c_str());
            }
        }

        [[nodiscard]] auto ready() const -> bool { return tid_.load() != 0; }
        [[nodiscard]] auto tid() const -> pid_t { return tid_.load(); }

        /// True once the thread is about to call posix_spawn.
        [[nodiscard]] auto started() const -> bool { return started_.load(); }

        /// Starts the helper's delay.
        void release() { signal_helper(true); }

        /// Joins the thread; true if posix_spawn succeeded and the child exited with 0.
        auto finish() -> bool {
            thread_.join();
            return ok_.load();
        }

      private:
        void signal_helper(bool delayed) {
            if (go_[1] >= 0) {
                const char                  go = delayed ? 1 : 0;
                [[maybe_unused]] const auto n  = write(go_[1], &go, 1);
                close(go_[1]);
                go_[1] = -1;
            }
        }

        void run(pid_t (*self_tid)()) {
            tid_.store(self_tid());
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_addopen(&fa, 3, fifo_.c_str(), O_RDONLY, 0);
            char        arg0[] = "true";
            char *const argv[] = {arg0, nullptr};
            started_.store(true);
            pid_t     child = 0;
            const int rc    = posix_spawnp(&child, "true", &fa, nullptr, argv, environ);
            posix_spawn_file_actions_destroy(&fa);
            int status = 0;
            ok_.store(rc == 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                      WEXITSTATUS(status) == 0);
        }

        std::string        dir_;
        std::string        fifo_;
        std::array<int, 2> go_ {-1, -1};
        pid_t              helper_ {0};
        std::atomic<pid_t> tid_ {0};
        std::atomic<bool>  started_ {false};
        std::atomic<bool>  ok_ {false};
        std::thread        thread_;
    };

    /// Raised by marking_memory while a write is in progress.
    inline constinit std::atomic<bool> g_writing {false};

    /// posix_mprotect whose write() raises g_writing and holds it for 2 ms before writing, so
    /// a thread the freeze missed has time to see it.
    struct marking_memory {
        static void prepare() { memory::posix_mprotect::prepare(); }
        static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<memory::restore_token, error> {
            return memory::posix_mprotect::protect(address, size, prot);
        }
        static void restore(const memory::restore_token &token) {
            memory::posix_mprotect::restore(token);
        }
        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            using namespace std::chrono_literals;
            g_writing.store(true);
            const auto until = std::chrono::steady_clock::now() + 2ms;
            while (std::chrono::steady_clock::now() < until) {
            }
            auto r = memory::posix_mprotect::write(address, bytes);
            g_writing.store(false);
            return r;
        }
    };

    /// What hook_while_creating counted. `ran_during_write` and `wrong` are correctness;
    /// timeouts (thread_freeze_failed) and other errors of create and disable are liveness.
    struct creation_result {
        int           ran_during_write {0};
        int           wrong {0};
        int           create_timeouts {0};
        int           disable_timeouts {0};
        int           create_errors {0};
        int           disable_errors {0};
        std::uint64_t created {0};
        error         first_error {};
    };

    /// Hooks and disables `target`, an `int()` function that returns 43, `iterations` times
    /// while four threads keep creating threads that run it. A new thread starts with its
    /// signals blocked and unblocks them only once it runs, so a freeze can find it blocked.
    /// Stops after a failed disable, since the target is still patched then.
    template<class Hook>
    auto hook_while_creating(void *target, int iterations, const shng::options &o)
        -> creation_result {
        auto *const fn = reinterpret_cast<int (*)()>(target);

        std::atomic<int>           ran_during_write {0};
        std::atomic<int>           wrong {0};
        std::atomic<std::uint64_t> created {0};
        spin_workers               creators;
        creators.spawn(4, [&](const std::atomic<bool> &stop) {
            while (!stop.load(std::memory_order_relaxed)) {
                std::thread t([&] {
                    for (int i = 0; i < 4; ++i) {
                        if (g_writing.load()) {
                            ran_during_write.fetch_add(1);
                        }
                        const int r = fn();
                        if (r != 43 && r != 7) {
                            wrong.fetch_add(1);
                        }
                    }
                });
                t.join();
                created.fetch_add(1, std::memory_order_relaxed);
            }
        });
        wait_for([&] { return created.load() >= 100; });

        creation_result r;
        bool            have_first = false;
        auto            note       = [&](const error &e, int &timeouts, int &errors) {
            ++(e.code == errc::thread_freeze_failed ? timeouts : errors);
            if (!have_first) {
                r.first_error = e;
                have_first    = true;
            }
        };
        for (int i = 0; i < iterations; ++i) {
            auto h = Hook::create(fn, &seven, o);
            if (!h) {
                note(h.error(), r.create_timeouts, r.create_errors);
                continue;
            }
            auto d = h->disable();
            if (!d) {
                note(d.error(), r.disable_timeouts, r.disable_errors);
            }
            h->reset();
            if (!d) {
                break;
            }
        }
        creators.stop();
        r.ran_during_write = ran_during_write.load();
        r.wrong            = wrong.load();
        r.created          = created.load();
        return r;
    }

#ifdef __linux__
    /// SA_RESTORER, which glibc's and musl's sigaction add to every action they install, SIG_DFL
    /// included, on the architectures that have it, so a restored default reads back with it set.
    inline constexpr int k_sa_restorer = 0x04000000;
#else
    inline constexpr int k_sa_restorer = 0;
#endif

    struct disposition {
        void (*handler)(int, siginfo_t *, void *);
        int flags;
    };

    /// The handler and flags of every real-time signal.
    inline auto rt_dispositions() -> std::vector<disposition> {
        std::vector<disposition> out;
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            struct sigaction sa {};
            sigaction(sig, nullptr, &sa);
            out.push_back({sa.sa_sigaction, sa.sa_flags & ~k_sa_restorer});
        }
        return out;
    }

    inline constinit std::atomic<int> g_host_calls {0};

    inline void host_handler(int /*sig*/, siginfo_t * /*info*/, void * /*ctx*/) {
        g_host_calls.fetch_add(1, std::memory_order_relaxed);
    }

    /// Waits for `child` for up to 10 s times `scale`, killing it after that. Returns its wait
    /// status, or -1 if it had to be killed. time_scale() allocates, so a forked child of a
    /// multithreaded process passes a `scale` read before it forked.
    inline auto wait_child(pid_t child, int scale = time_scale()) -> int {
        int status = 0;
        for (int i = 0; i < 10000 * scale; ++i) {
            if (waitpid(child, &status, WNOHANG) == child) {
                return status;
            }
            usleep(1000);
        }
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        return -1;
    }

    inline constinit std::atomic<bool> g_fork_armed {false};
    inline constinit std::atomic<int>  g_fork_wake {-1};
    inline constinit std::atomic<int>  g_fork_verdict {-1};
    inline constinit std::atomic<int>  g_fork_scale {1};
    /// The stop signal's action before fork_mid_freeze_child's create claimed it.
    inline constinit struct sigaction g_fork_before {};

    /// posix_mprotect, except that the first write once g_fork_armed is set wakes the worker of
    /// fork_mid_freeze_child, which the freeze went on without, and waits, bounded, until that
    /// worker has stored the verdict of the child it forks.
    struct fork_memory {
        static void prepare() { memory::posix_mprotect::prepare(); }
        static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<memory::restore_token, error> {
            return memory::posix_mprotect::protect(address, size, prot);
        }
        static void restore(const memory::restore_token &token) {
            memory::posix_mprotect::restore(token);
        }
        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            if (g_fork_armed.exchange(false)) {
                const char                  go   = 1;
                [[maybe_unused]] const auto sent = ::write(g_fork_wake.load(), &go, 1);
                for (int i = 0; i < 10000 * g_fork_scale.load() && g_fork_verdict.load() == -1;
                     ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds {1});
                }
            }
            return memory::posix_mprotect::write(address, bytes);
        }
    };

    /// True if real-time signal `sig` has its default action. Async-signal-safe.
    inline auto at_default(int sig) -> bool {
        struct sigaction sa {};
        return sigaction(sig, nullptr, &sa) == 0 && (sa.sa_flags & SA_SIGINFO) == 0 &&
               sa.sa_handler == SIG_DFL;
    }

    /// A body for fork_mid_freeze_child's grandchild: 0 if the stop signal `sig` has the handler
    /// and flags there that it had before the freeze claimed it. Async-signal-safe.
    inline auto stop_signal_given_back(int sig, int /*scale*/) -> int {
        struct sigaction now {};
        if (sigaction(sig, nullptr, &now) != 0) {
            return 1;
        }
        const bool same = now.sa_handler == g_fork_before.sa_handler &&
                          (now.sa_flags & ~k_sa_restorer) ==
                              (g_fork_before.sa_flags & ~k_sa_restorer);
        return same ? 0 : 1;
    }

    /// A body for fork_mid_freeze_child's grandchild: 0 if its first freeze, a `Hook::create`
    /// whose freeze lock wait is bounded, succeeds.
    template<class Hook>
    auto first_freeze_succeeds(int /*sig*/, int scale) -> int {
        auto code = make_code(k_ret43);
        if (code.address() == 0) {
            return 3;
        }
        options o;
        o.freeze_timeout_ms = 1000 * scale;
        o.lock_timeout_ms   = 1000 * scale;
        const auto h        = Hook::create(code.as<int()>(), &seven, o);
        return h.has_value() && code.as<int()>()() == 7 ? 0 : 1;
    }

    /// The body of a forked child: a worker blocks every real-time signal and sleeps on a pipe,
    /// so `Hook::create` with `o` goes on without it; fork_memory's write() wakes it, and it forks
    /// while the freeze still holds its signal claimed and the freeze lock taken. The grandchild
    /// exits with what `grandchild` returns for the stop signal. Exits with that status; 2 if the
    /// signal was not claimed when the worker forked, 3 if the setup failed, 4 if the create
    /// failed, 5 if no verdict arrived, 6 if the grandchild did not exit by itself.
    template<class Hook>
    [[noreturn]] void
        fork_mid_freeze_child(const options &o, int (*grandchild)(int sig, int scale)) {
        const int          scale = time_scale();
        const int          sig   = stop_signal();
        auto               code  = make_code(k_ret43);
        std::array<int, 2> fds {-1, -1};
        if (sig == 0 || code.address() == 0 || ::pipe(fds.data()) != 0 ||
            sigaction(sig, nullptr, &g_fork_before) != 0) {
            _exit(3);
        }
        g_fork_scale.store(scale);
        g_fork_wake.store(fds.at(1));
        std::atomic<bool> blocked {false};
        std::thread       worker {[&]() -> void {
            sigset_t rt;
            sigemptyset(&rt);
            for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
                sigaddset(&rt, s);
            }
            pthread_sigmask(SIG_BLOCK, &rt, nullptr);
            blocked.store(true);
            char c = 0;
            while (::read(fds.at(0), &c, 1) < 0 && errno == EINTR) {
            }
            if (c != 1) {
                return;
            }
            if (at_default(sig)) {
                g_fork_verdict.store(2);
                return;
            }
            const pid_t pid = fork();
            if (pid == 0) {
                _exit(grandchild(sig, scale));
            }
            const int status = pid < 0 ? -1 : wait_child(pid, scale);
            g_fork_verdict.store(status != -1 && WIFEXITED(status) ? WEXITSTATUS(status) : 6);
        }};
        wait_for([&]() -> bool { return blocked.load(); });
        g_fork_armed.store(true);
        const auto h       = Hook::create(code.as<int()>(), &seven, o);
        const int  verdict = g_fork_verdict.load();
        ::close(fds.at(1));
        worker.join();
        if (!h) {
            _exit(4);
        }
        _exit(verdict == -1 ? 5 : verdict);
    }
} // namespace shng::test
