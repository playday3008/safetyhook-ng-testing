#include <cassert>
#include <cstdint>

#include <atomic>

#include <shng/config.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include <immintrin.h>
#elif defined(SHNG_ARCH_ARM64) && defined(_MSC_VER)
#    include <intrin.h>
#endif

#ifdef _WIN32
#    include <windows.h>
#else
#    include <ctime>

#    include <sched.h>
#    include <sys/syscall.h>
#    include <unistd.h>
#endif
#ifdef SHNG_OS_FREEBSD
#    include <sys/thr.h>
#endif

#include <shng/detail/freeze_lock.hpp>

namespace shng::detail {
    namespace {
        /// Thread id of the owner, 0 while the lock is free. Neither OS gives id 0 to a thread
        /// that can run this code.
        constinit std::atomic<std::uint32_t> g_owner {0};
        /// Recursion depth of the owner. Only the owner touches it.
        constinit std::atomic<std::uint32_t> g_depth {0};

#ifndef _WIN32
        /// Thread id of the thread between freeze_lock_before_fork() and the parent or child
        /// handler of its fork, 0 while none is.
        constinit std::atomic<std::uint32_t> g_forking {0};
#endif

        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

        /// Spins between yields while waiting for the owner.
        constexpr unsigned k_spins_per_yield = 64;

        /// Tells the core this thread is spinning.
        void cpu_relax() {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
            _mm_pause();
#elifdef SHNG_ARCH_ARM64
#    ifdef _MSC_VER
            __yield();
#    else
            __asm__ __volatile__("yield");
#    endif
#elifdef SHNG_ARCH_RV64
            __asm__ __volatile__("nop"); // Zihintpause's pause is not assumed present.
#elifdef SHNG_ARCH_ARM32
            __asm__ __volatile__("yield"); // A hint NOP on ARMv6K and later.
#else
#    error "safetyhook-ng: no spin-wait hint for this architecture"
#endif
        }

        auto current_thread() -> std::uint32_t {
#ifdef _WIN32
            return GetCurrentThreadId();
#elifdef SHNG_OS_FREEBSD
            // Thread ids start above PID_MAX and stay below INT_MAX. thr_self takes a long.
            long id = 0; // NOLINT(google-runtime-int)
            thr_self(&id);
            return static_cast<std::uint32_t>(id);
#else
            return static_cast<std::uint32_t>(syscall(SYS_gettid));
#endif
        }

        void yield_thread() {
#ifdef _WIN32
            SwitchToThread();
#else
            sched_yield();
#endif
        }

        /// Monotonic milliseconds.
        auto now_ms() -> std::uint64_t {
#ifdef _WIN32
            return GetTickCount64();
#else
            timespec ts {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (static_cast<std::uint64_t>(ts.tv_sec) * 1000U) +
                   (static_cast<std::uint64_t>(ts.tv_nsec) / 1'000'000U);
#endif
        }

        /// Takes the lock, or with `bounded` gives up once now_ms() passes `deadline`.
        auto acquire(bool bounded, std::uint64_t deadline) -> bool {
            const std::uint32_t self = current_thread();
            // Only this thread ever stores its own id, so seeing it means this thread owns the
            // lock.
            if (g_owner.load(std::memory_order_relaxed) == self) {
                g_depth.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            for (unsigned spins = 1;; ++spins) {
                std::uint32_t expected = 0;
                if (g_owner.load(std::memory_order_relaxed) == 0 &&
                    g_owner.compare_exchange_weak(expected,
                                                  self,
                                                  std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
                    break;
                }
                if (spins % k_spins_per_yield == 0) {
                    if (bounded && now_ms() >= deadline) {
                        return false;
                    }
                    yield_thread();
                } else {
                    cpu_relax();
                }
            }
            g_depth.store(1, std::memory_order_relaxed);
            return true;
        }
    } // namespace

    void freeze_lock_acquire() {
        acquire(false, 0);
    }

    auto freeze_lock_try_acquire(std::uint32_t timeout_ms) -> bool {
        return acquire(true, now_ms() + timeout_ms);
    }

    void freeze_lock_release() {
        // NOLINTNEXTLINE(misc-static-assert)
        assert(g_owner.load(std::memory_order_relaxed) == current_thread());
        if (g_depth.fetch_sub(1, std::memory_order_relaxed) == 1) {
            g_owner.store(0, std::memory_order_release);
        }
    }

#ifndef _WIN32
    void freeze_lock_before_fork() {
        const std::uint32_t self = current_thread();
        for (std::uint32_t expected = 0;
             !g_forking.compare_exchange_weak(expected,
                                              self,
                                              std::memory_order_acquire,
                                              std::memory_order_relaxed);
             expected = 0) {
            yield_thread();
        }
    }

    void freeze_lock_after_fork_parent() {
        g_forking.store(0, std::memory_order_release);
    }

    void freeze_lock_after_fork_child() {
        const std::uint32_t forking = g_forking.load(std::memory_order_relaxed);
        g_forking.store(0, std::memory_order_relaxed);
        const std::uint32_t owner = g_owner.load(std::memory_order_relaxed);
        if (owner == 0) {
            return;
        }
        if (owner == forking) {
            g_owner.store(current_thread(), std::memory_order_relaxed);
            return;
        }
        g_depth.store(0, std::memory_order_relaxed);
        g_owner.store(0, std::memory_order_release);
    }
#endif
} // namespace shng::detail
