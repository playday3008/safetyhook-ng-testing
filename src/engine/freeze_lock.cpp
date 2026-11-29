#include <cassert>
#include <cstdint>

#include <atomic>
#include <immintrin.h>

#if defined(_WIN32)
#    include <windows.h>
#else
#    include <sched.h>
#    include <sys/syscall.h>
#    include <unistd.h>
#endif

#include <safetyhook-ng/detail/freeze_lock.hpp>

namespace shng::detail {
    namespace {
        /// Thread id of the owner, 0 while the lock is free. Neither OS gives id 0 to a thread
        /// that can run this code.
        constinit std::atomic<std::uint32_t> g_owner {0};
        /// Recursion depth of the owner. Only the owner touches it.
        constinit std::atomic<std::uint32_t> g_depth {0};

        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

        /// Spins between yields while waiting for the owner.
        constexpr unsigned k_spins_per_yield = 64;

        auto current_thread() -> std::uint32_t {
#if defined(_WIN32)
            return GetCurrentThreadId();
#else
            return static_cast<std::uint32_t>(syscall(SYS_gettid));
#endif
        }

        void yield_thread() {
#if defined(_WIN32)
            SwitchToThread();
#else
            sched_yield();
#endif
        }
    } // namespace

    void freeze_lock_acquire() {
        const std::uint32_t self = current_thread();
        // Only this thread ever stores its own id, so seeing it means this thread owns the lock.
        if (g_owner.load(std::memory_order_relaxed) == self) {
            g_depth.fetch_add(1, std::memory_order_relaxed);
            return;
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
                yield_thread();
            } else {
                _mm_pause();
            }
        }
        g_depth.store(1, std::memory_order_relaxed);
    }

    void freeze_lock_release() {
        assert(g_owner.load(std::memory_order_relaxed) == current_thread());
        if (g_depth.fetch_sub(1, std::memory_order_relaxed) == 1) {
            g_owner.store(0, std::memory_order_release);
        }
    }
} // namespace shng::detail
