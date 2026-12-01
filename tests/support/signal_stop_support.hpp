#pragma once

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <pthread.h>
#include <span>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/patch.hpp>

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

    /// The real-time signal signal_stop with offset 0 claims: the first from SIGRTMIN whose
    /// action is SIG_DFL, or 0 if there is none.
    inline auto first_default_rt_signal() -> int {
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

    /// Waits for `child` for up to 10 s, killing it after that. Returns its wait status, or -1
    /// if it had to be killed.
    inline auto wait_child(pid_t child) -> int {
        int status = 0;
        for (int i = 0; i < 10000; ++i) {
            if (waitpid(child, &status, WNOHANG) == child) {
                return status;
            }
            usleep(1000);
        }
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        return -1;
    }
} // namespace shng::test
