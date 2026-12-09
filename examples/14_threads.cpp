// Hooks and unhooks a function while other threads are running it.
//
// Writing a patch is not atomic: a thread can execute the first bytes of a half-written jump,
// or stand on an instruction the patch replaces when it lands. So every enable and disable runs
// under the hook's thread policy, which stops the other threads of the process, moves any thread
// standing inside the replaced bytes to the matching place in the trampoline (or back, on
// disable), writes, and lets them go. This example keeps worker threads calling a function in a
// tight loop, installs and removes a hook on it many times, and checks that no call ever
// returned anything but the original or the hooked result.
//
// The thread policy is one of the five a policy pack names; with_threads<> swaps it:
//   Linux    linux_signal_stop<Offset> (default)  parks threads in a real-time signal handler.
//   FreeBSD  freebsd_signal_stop<Offset> (default) the same with FreeBSD's thread APIs.
//   Windows  win_suspend_all<> (default)          suspends every other thread.
//            win_suspend_all<enumerator::toolhelp> the same, enumerating with Toolhelp32.
//            win_trap                             makes the patched pages non-executable so
//                                                 threads fault and wait there, instead of
//                                                 freezing every thread for the whole write;
//                                                 faster, best-effort, opt-in. It never traps the
//                                                 module holding the library, so a target there
//                                                 is patched as win_suspend_all.
//   any OS   threads::none                        no freezing at all. Only for code no other
//                                                 thread can run while it is patched, such as
//                                                 hooks installed before any thread starts.
// The signal policies take the first free real-time signal from SIGRTMIN + Offset, so a host
// that hands out the first few real-time signals itself can keep them out of reach.

#include <cstddef>

#include <atomic>
#include <chrono>
#include <print>
#include <thread>
#include <type_traits>
#include <vector>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/threads.hpp>

#ifdef _MSC_VER
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// GCC's noinline still lets it propagate constants into and out of the function; noipa stops
// every interprocedural assumption, so the compiled body stays a real, separate function.
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    using namespace std::chrono_literals;

    // The hook target. It touches no global and calls nothing, so its first instructions are
    // plain register and stack work on every architecture, and a thread inside it never has a
    // return address pointing into the bytes the patch replaces. The volatile stores make the
    // body long enough for the patch everywhere.
    EXAMPLE_NOINLINE auto compute(volatile int *scratch, int x) -> int {
        *scratch = x;
        *scratch = x + 1;
        return (x * 2) + 1;
    }

    // The destination does not call original(): a thread can still be running a destination
    // after the hook is reset and its trampoline freed, so one that calls original() needs the
    // hook to outlive every such call. Keeping it self-contained sidesteps that here.
    auto compute_hooked(volatile int *scratch, int x) -> int {
        *scratch = 0;
        return x + 1000;
    }

    // Calling through a volatile pointer keeps the compiler from inlining or precomputing the
    // call in the workers' loop.
    int (*volatile g_compute)(volatile int *, int) = &compute;

    constexpr int k_input    = 20;
    constexpr int k_original = (k_input * 2) + 1;
    constexpr int k_hooked   = k_input + 1000;

    // Freezing waits for every thread to stop, and fails with errc::thread_freeze_failed
    // after freeze_timeout_ms (1 s by default). Emulators and loaded machines are much slower
    // than native ones, so allow more.
    constexpr shng::options k_options {.freeze_timeout_ms = 10000};

    /// Threads that call g_compute until stopped, counting what it returned.
    class workers {
      public:
        explicit workers(std::size_t count) {
            for (std::size_t i = 0; i < count; ++i) {
                threads_.emplace_back([this] -> void { run(); });
            }
            // Every worker is running its loop before the first freeze. Under Wine a freeze
            // can hang on a thread that is still being created.
            while (started_.load() != count) {
                std::this_thread::yield();
            }
        }
        workers(const workers &)                     = delete;
        auto operator=(const workers &) -> workers & = delete;
        workers(workers &&)                          = delete;
        auto operator=(workers &&) -> workers &      = delete;
        ~workers() { stop(); }

        void stop() {
            stop_.store(true);
            for (std::thread &t : threads_) {
                if (t.joinable()) {
                    t.join();
                }
            }
        }

        [[nodiscard]] auto calls() const -> std::size_t { return calls_.load(); }
        [[nodiscard]] auto hooked() const -> std::size_t { return hooked_.load(); }
        [[nodiscard]] auto wrong() const -> std::size_t { return wrong_.load(); }

        /// Waits until a worker has entered the hooked function after the hook was installed,
        /// given hooked() as `seen` before installing it. Each worker can have at most one call
        /// left over from the previous round (stopped inside the destination while the old hook
        /// was removed), so more than threads_.size() new hooked results prove a fresh one.
        [[nodiscard]] auto wait_for_hooked_call(std::size_t seen) const -> bool {
            const auto deadline = std::chrono::steady_clock::now() + 30s;
            while (hooked_.load() <= seen + threads_.size()) {
                if (std::chrono::steady_clock::now() > deadline) {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

      private:
        void run() {
            volatile int scratch = 0;
            started_.fetch_add(1);
            while (!stop_.load(std::memory_order_relaxed)) {
                const int r = g_compute(&scratch, k_input);
                if (r == k_hooked) {
                    hooked_.fetch_add(1, std::memory_order_relaxed);
                } else if (r != k_original) {
                    wrong_.fetch_add(1, std::memory_order_relaxed);
                }
                calls_.fetch_add(1, std::memory_order_relaxed);
            }
        }

        std::vector<std::thread> threads_;
        std::atomic<std::size_t> started_ {0};
        std::atomic<std::size_t> calls_ {0};
        std::atomic<std::size_t> hooked_ {0};
        std::atomic<std::size_t> wrong_ {0};
        std::atomic<bool>        stop_ {false};
    };

    template<class Threads>
    using compute_hook = shng::inline_hook<int(volatile int *, int),
                                           shng::with_threads<shng::default_policies, Threads>>;

    // Modest counts: the example also runs under qemu-user and Wine, where each freeze is far
    // slower than natively.
    constexpr std::size_t k_workers = 4;
    constexpr int         k_rounds  = 50;

    /// Installs and removes the hook k_rounds times under thread policy `Threads` while `w`
    /// runs. Each round waits until a worker has called through the newly installed hook, so
    /// every install and every removal happens with workers in and around the target.
    template<class Threads>
    auto hook_while_running(const char *name, const workers &w) -> bool {
        const std::size_t calls_before  = w.calls();
        const std::size_t hooked_before = w.hooked();
        for (int i = 0; i < k_rounds; ++i) {
            const std::size_t seen = w.hooked();
            auto h = compute_hook<Threads>::create(&compute, &compute_hooked, k_options);
            // Under load a freeze can fail with errc::thread_freeze_failed (a thread did not stop
            // within freeze_timeout_ms). Nothing was written then, so a program can retry; here
            // any failure is reported.
            if (!h) {
                std::println("FAILED: {}: create: {}", name, shng::to_string(h.error().code));
                return false;
            }
            if (!w.wait_for_hooked_call(seen)) {
                std::println("FAILED: {}: no worker ran the hooked function", name);
                return false;
            }
            // reset() disables under the same thread policy, then frees the trampoline.
            h->reset();
        }
        std::println("{:31} {} installs and removals, {} calls meanwhile ({} hooked)",
                     name,
                     k_rounds,
                     w.calls() - calls_before,
                     w.hooked() - hooked_before);
        return true;
    }
} // namespace

// std::println throws only on a format string error, which is caught at compile time, or when
// writing to stdout fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    namespace threads = shng::threads;
#ifdef SHNG_OS_LINUX
    static_assert(std::is_same_v<shng::default_policies::threads, threads::linux_signal_stop<>>);
#elifdef SHNG_OS_FREEBSD
    static_assert(std::is_same_v<shng::default_policies::threads, threads::freebsd_signal_stop<>>);
#elifdef SHNG_OS_WINDOWS
    static_assert(std::is_same_v<shng::default_policies::threads, threads::win_suspend_all<>>);
#endif

    {
        workers w {k_workers};
        bool    ok = true;
#ifdef SHNG_OS_LINUX
        ok = hook_while_running<threads::linux_signal_stop<>>("linux_signal_stop<> (default)", w);
#elifdef SHNG_OS_FREEBSD
        ok = hook_while_running<threads::freebsd_signal_stop<>>("freebsd_signal_stop<> (default)",
                                                                w);
#elifdef SHNG_OS_WINDOWS
        using toolhelp = threads::win_suspend_all<threads::enumerator::toolhelp>;
        // win_trap never traps pages of the module holding the library, since its fault handler
        // runs there. With a static library that module is this .exe, which also holds
        // compute(), so the hook is written as win_suspend_all. win_trap really traps targets in
        // other modules, such as a game's or a DLL's code, or here when the library is a DLL.
#    ifdef SHNG_SHARED
        constexpr const char *trap_name = "win_trap";
#    else
        constexpr const char *trap_name = "win_trap (as win_suspend_all)";
#    endif
        ok = hook_while_running<threads::win_suspend_all<>>("win_suspend_all<> (default)", w) &&
             hook_while_running<toolhelp>("win_suspend_all<toolhelp>", w) &&
             hook_while_running<threads::win_trap>(trap_name, w);
#endif
        w.stop();
        if (w.wrong() != 0) {
            std::println("FAILED: {} calls returned neither the original nor the hooked result",
                         w.wrong());
            return 1;
        }
        if (!ok) {
            return 1;
        }
    }

    // threads::none freezes nothing, so it is only correct when no other thread can run the
    // target meanwhile. The workers are gone now, so this is such a case.
    volatile int scratch = 0;
    auto         h       = compute_hook<threads::none>::create(&compute, &compute_hooked);
    if (!h || g_compute(&scratch, k_input) != k_hooked) {
        std::println("FAILED: threads::none hook");
        return 1;
    }
    h->reset();
    std::println("threads::none: hooked with no other thread running");

    if (g_compute(&scratch, k_input) != k_original) {
        std::println("FAILED: the target was not restored");
        return 1;
    }
    std::println("OK");
    return 0;
}
