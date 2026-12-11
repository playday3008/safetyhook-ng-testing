#include <cstddef>
#include <cstdint>
#include <cstdio>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <windows.h>

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>

#include <shng/call_site_hook.hpp>
#include <shng/config.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/patch.hpp>
#include <shng/policy/threads.hpp>

#include "support/code_buffer.hpp"
#include "support/describe.hpp"
#include "support/sample_code.hpp"

#ifdef SHNG_ARCH_X86
#    define SHNG_TEST_FASTCALL __fastcall
#else
#    define SHNG_TEST_FASTCALL
#endif

namespace {
    using namespace shng;
    using namespace std::chrono_literals;

    template<class T>
    using with = with_threads<default_policies, T>;

    using test::k_ret43;

#ifdef SHNG_ARCH_ARM64
    /// mov w0, #0; yield; yield; add w0, w0, #43; ret. The absolute patch covers the first four
    /// instructions, so a worker caught at offsets 4 to 12 crashes unless it is moved to the
    /// trampoline. x16 is dead at the target.
    constexpr auto k_split43 =
        test::a64<5>({0x5280'0000, 0xD503'203F, 0xD503'203F, 0x1100'AC00, 0xD65F'03C0});

    /// The patch that covers the whole body of k_split43 and of k_spin_until_flag's loop: B
    /// would steal only the first instruction.
    template<class T>
    using stolen_policies = with_patch<with<T>, patch::abs_only>;
    inline constexpr options k_stolen_options {.allow_scratch_clobber = true};
#else
    /// xor eax, eax; pause; add eax, 43; ret. The patch covers all three instructions and the
    /// slow pause keeps the workers at offsets 2 and 4, so a worker caught there crashes unless
    /// it is moved to the trampoline.
    constexpr std::array<std::uint8_t, 8> k_split43 {
        0x31, 0xC0, 0xF3, 0x90, 0x83, 0xC0, 0x2B, 0xC3};

    template<class T>
    using stolen_policies = with<T>;
    inline constexpr options k_stolen_options {};
#endif

    auto seven() -> int {
        return 7;
    }

    /// Workers that call `fn` in a tight loop until stopped, counting calls whose result is
    /// neither `a` nor `b`.
    class spin_workers {
      public:
        spin_workers(std::size_t count, int (*fn)(), int a, int b) {
            for (std::size_t i = 0; i < count; ++i) {
                threads_.emplace_back([this, fn, a, b] -> void {
                    int (*volatile call)() = fn;
                    started_.fetch_add(1);
                    while (!stop_.load(std::memory_order_relaxed)) {
                        const int r = call();
                        if (r != a && r != b) {
                            bad_.fetch_add(1);
                        }
                        calls_.fetch_add(1, std::memory_order_relaxed);
                    }
                });
            }
            while (started_.load() != count) {
                std::this_thread::yield();
            }
        }
        spin_workers(const spin_workers &)                     = delete;
        auto operator=(const spin_workers &) -> spin_workers & = delete;
        spin_workers(spin_workers &&)                          = delete;
        auto operator=(spin_workers &&) -> spin_workers &      = delete;
        ~spin_workers() { stop(); }

        void stop() {
            stop_.store(true);
            for (auto &t : threads_) {
                if (t.joinable()) {
                    t.join();
                }
            }
        }

        [[nodiscard]] auto bad() const -> std::size_t { return bad_.load(); }
        [[nodiscard]] auto calls() const -> std::size_t { return calls_.load(); }

      private:
        std::vector<std::thread> threads_;
        std::atomic<std::size_t> started_ {0};
        std::atomic<std::size_t> bad_ {0};
        std::atomic<std::size_t> calls_ {0};
        std::atomic<bool>        stop_ {false};
    };

    /// Kills the process if `limit` passes without a beat(), so a deadlock fails the test
    /// instead of hanging the run while a merely slow run (wine under parallel load) does not.
    class watchdog {
      public:
        explicit watchdog(std::chrono::milliseconds limit)
            : limit_(limit),
              last_(std::chrono::steady_clock::now().time_since_epoch().count()),
              thread_([this] -> void {
                  while (!done_.load()) {
                      const auto last = std::chrono::steady_clock::time_point {
                          std::chrono::steady_clock::duration {last_.load()}};
                      if (std::chrono::steady_clock::now() > last + limit_) {
                          std::fputs("watchdog: deadlock, terminating\n", stderr);
                          std::fflush(stderr);
                          TerminateProcess(GetCurrentProcess(), 3);
                      }
                      std::this_thread::sleep_for(10ms);
                  }
              }) {}
        watchdog(const watchdog &)                     = delete;
        auto operator=(const watchdog &) -> watchdog & = delete;
        watchdog(watchdog &&)                          = delete;
        auto operator=(watchdog &&) -> watchdog &      = delete;
        ~watchdog() {
            done_.store(true);
            thread_.join();
        }

        /// Records progress.
        void beat() { last_.store(std::chrono::steady_clock::now().time_since_epoch().count()); }

      private:
        std::chrono::milliseconds                   limit_;
        std::atomic<std::chrono::steady_clock::rep> last_;
        std::atomic<bool>                           done_ {false};
        std::thread                                 thread_;
    };

    /// Instruction pointer of `t`, read while it is briefly suspended.
    auto ip_of(HANDLE t) -> std::uintptr_t {
        if (SuspendThread(t) == static_cast<DWORD>(-1)) {
            return 0;
        }
        CONTEXT ctx {};
        ctx.ContextFlags  = CONTEXT_CONTROL;
        std::uintptr_t ip = 0;
        if (GetThreadContext(t, &ctx) != 0) {
#ifdef SHNG_ARCH_X64
            ip = ctx.Rip;
#elifdef SHNG_ARCH_ARM64
            ip = ctx.Pc;
#else
            ip = ctx.Eip;
#endif
        }
        ResumeThread(t);
        return ip;
    }

    using spin_fn = int SHNG_TEST_FASTCALL(volatile std::uint8_t *);

    auto SHNG_TEST_FASTCALL spin_seven(volatile std::uint8_t * /*flag*/) -> int {
        return 7;
    }

#ifdef SHNG_ARCH_ARM64
    /// Spins while `*flag` (first argument, x0) is zero, then returns 42:
    ///   0: nop
    ///   4: ldrb w9, [x0]
    ///   8: cbz w9, 4
    ///  12: mov w0, #42
    ///  16: ret
    /// The whole loop lies inside the 16 bytes the absolute patch steals (stolen_policies), so
    /// a thread spinning in it only survives the patch if its CONTEXT.Pc is moved into the
    /// trampoline copy, whose relocated cbz loops on the same flag.
    constexpr auto k_spin_until_flag =
        test::a64<5>({0xD503'201F, 0x3940'0009, 0x34FF'FFE9, 0x5280'0540, 0xD65F'03C0});
    constexpr std::uintptr_t k_spin_loop_lo = 4;
    constexpr std::uintptr_t k_spin_loop_hi = 12;

    /// mov w0, #5; ret. Placed on the target's page and called from inside the freeze.
    constexpr auto k_ret5 = test::a64<2>({0x5280'00A0, 0xD65F'03C0});
#else
    /// Spins while `*flag` (first argument, ecx/rcx) is zero, then returns 42:
    ///   0: xor eax, eax
    ///   2: cmp byte [ecx/rcx], al
    ///   4: je 2
    ///   6: mov eax, 42
    ///  11: ret
    /// The whole loop lies inside the 5 patched bytes of a rel32 hook, so a thread spinning in
    /// it only survives the patch if it is moved into the trampoline copy, whose relocated je
    /// loops on the same flag.
    constexpr std::array<std::uint8_t, 12> k_spin_until_flag {
        0x31, 0xC0, 0x38, 0x01, 0x74, 0xFC, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::uintptr_t k_spin_loop_lo = 2;
    constexpr std::uintptr_t k_spin_loop_hi = 6;

    /// Returns 5. Placed on the target's page and called from inside the freeze.
    constexpr std::array<std::uint8_t, 6> k_ret5 {0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3};
#endif

    /// The default memory policy, except that every write first calls `helper`.
    struct helper_calling_memory : default_policies::memory {
        static inline int (*helper)()   = nullptr;
        static inline int helper_result = 0;

        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            helper_result = helper();
            return default_policies::memory::write(address, bytes);
        }
    };

    // The rest drives win_trap's own fault handling and sweep, which ARM64 does not have (there
    // win_trap is win_suspend_all<>), or hooks x86 call sites.
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    /// True if an exception raised now reaches the frame that raised it.
    auto raise_is_handled() -> bool {
        __try {
            RaiseException(0xE0000001U, 0, 0, nullptr);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return true;
        }
        return false;
    }

    volatile int g_image_base = 40;

    /// Lives in the test image, which holds observing_memory::restore below, so win_trap never
    /// traps its page, whether the library is linked statically or as a DLL.
    __declspec(noinline) auto image_43() -> int {
        return g_image_base + 3;
    }

    int (*volatile g_image_43)() = &image_43;

    /// The default memory policy, except that every write first checks that a worker thread is
    /// frozen and that the page holding `watch` is still executable, which it is not while
    /// win_trap traps it. `restore` is defined here so the policy's module is the test image
    /// even when the inherited one is exported from the library DLL.
    struct observing_memory : default_policies::memory {
        static inline std::uintptr_t                    watch       = 0;
        static inline const std::atomic<std::uint64_t> *spins       = nullptr;
        static inline bool                              frozen      = false;
        static inline bool                              watch_execs = false;
        static inline int                               writes      = 0;

        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            ++writes;
            const std::uint64_t before = spins->load();
            const auto          until  = std::chrono::steady_clock::now() + 30ms;
            while (std::chrono::steady_clock::now() < until) {
                YieldProcessor();
            }
            frozen = spins->load() == before;
            MEMORY_BASIC_INFORMATION mbi {};
            constexpr DWORD k_exec = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                     PAGE_EXECUTE_WRITECOPY;
            watch_execs = VirtualQuery(reinterpret_cast<const void *>(watch), &mbi, sizeof(mbi)) !=
                              0 &&
                          (mbi.Protect & k_exec) != 0;
            return default_policies::memory::write(address, bytes);
        }

        static void restore(const memory::restore_token &token) {
            default_policies::memory::restore(token);
        }
    };
    /// win_trap, keeping the maps of every run_frozen.
    struct recording_trap {
        static inline std::vector<std::vector<threads::ip_map>> maps;

        template<memory::memory_policy M>
        static auto run_frozen(std::span<const threads::ip_map>                   m,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &o) -> std::expected<void, error> {
            maps.emplace_back(m.begin(), m.end());
            return threads::win_trap::template run_frozen<M>(m, fn, o);
        }
    };

    /// The default memory policy, except that every write first records whether the page it
    /// writes is executable, which it is not while win_trap traps it.
    struct exec_checking_memory : default_policies::memory {
        static inline int writes          = 0;
        static inline int executable_page = 0;

        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            ++writes;
            MEMORY_BASIC_INFORMATION mbi {};
            constexpr DWORD k_exec = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                     PAGE_EXECUTE_WRITECOPY;
            if (VirtualQuery(reinterpret_cast<const void *>(address), &mbi, sizeof(mbi)) == 0 ||
                (mbi.Protect & k_exec) != 0) {
                ++executable_page;
            }
            return default_policies::memory::write(address, bytes);
        }
    };

    /// Caller that keeps the stack aligned across `call rel32` to `mov eax, 1; ret` at 16, with
    /// `mov eax, 2; ret` at 24 as the hook destination. Returns the offset of the call.
    auto make_call_site(std::array<std::uint8_t, 32> &code) -> std::size_t {
        code.fill(0xCC);
#    ifdef SHNG_ARCH_X64
        constexpr std::array<std::uint8_t, 4> pro {0x48, 0x83, 0xEC, 0x08};
        constexpr std::array<std::uint8_t, 4> epi {0x48, 0x83, 0xC4, 0x08};
#    else
        constexpr std::array<std::uint8_t, 3> pro {0x83, 0xEC, 0x0C};
        constexpr std::array<std::uint8_t, 3> epi {0x83, 0xC4, 0x0C};
#    endif
        const std::size_t site = pro.size();
        std::ranges::copy(pro, code.begin());
        code.at(site)     = 0xE8;
        const auto rel    = static_cast<std::uint32_t>(16 - (site + 5));
        code.at(site + 1) = static_cast<std::uint8_t>(rel);
        code.at(site + 2) = static_cast<std::uint8_t>(rel >> 8);
        code.at(site + 3) = static_cast<std::uint8_t>(rel >> 16);
        code.at(site + 4) = static_cast<std::uint8_t>(rel >> 24);
        std::ranges::copy(epi, code.begin() + static_cast<std::ptrdiff_t>(site + 5));
        code.at(site + 5 + epi.size()) = 0xC3;
        constexpr std::array<std::uint8_t, 6> ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
        constexpr std::array<std::uint8_t, 6> ret2 {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
        std::ranges::copy(ret1, code.begin() + 16);
        std::ranges::copy(ret2, code.begin() + 24);
        return site;
    }
#endif
} // namespace

TEMPLATE_TEST_CASE("hooking a function other threads are spinning in",
                   "[threads]",
                   threads::win_trap,
                   threads::win_suspend_all<>,
                   threads::win_suspend_all<threads::enumerator::toolhelp>) {
    auto code = test::make_code(k_split43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    spin_workers workers {4, target, 43, 7};
    std::size_t  failures = 0;
    std::string  last_failure;
    for (int i = 0; i < 200; ++i) {
        auto hook =
            inline_hook<int(), stolen_policies<TestType>>::create(target, &seven, k_stolen_options);
        if (!hook) {
            ++failures;
            last_failure = test::describe(hook);
            continue;
        }
        hook->reset();
    }
    const auto calls = workers.calls();
    workers.stop();

    INFO(last_failure);
    CHECK(failures == 0);
    CHECK(workers.bad() == 0);
    CHECK(calls > 0);
    CHECK(target() == 43);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEMPLATE_TEST_CASE("ip inside stolen bytes is moved to trampoline",
                   "[threads]",
                   threads::win_trap,
                   threads::win_suspend_all<>,
                   threads::win_suspend_all<threads::enumerator::toolhelp>) {
    auto code = test::make_code(k_spin_until_flag);
    REQUIRE(code.address() != 0);
    auto *target = code.as<spin_fn>();

    volatile std::uint8_t flag = 0;
    std::atomic<int>      result {0};
    std::thread           worker([&] -> void { result.store(target(&flag)); });

    // Hooking before the worker reaches the loop would send it to the destination instead.
    const auto loop_lo  = code.address() + k_spin_loop_lo;
    const auto loop_hi  = code.address() + k_spin_loop_hi;
    bool       spinning = false;
    for (int i = 0; i < 1000 && !spinning; ++i) {
        const auto ip = ip_of(worker.native_handle());
        spinning      = ip >= loop_lo && ip < loop_hi;
        if (!spinning) {
            std::this_thread::sleep_for(1ms);
        }
    }
    if (!spinning) {
        flag = 1;
        worker.join();
    }
    REQUIRE(spinning);

    auto hook = inline_hook<spin_fn, stolen_policies<TestType>>::create(target,
                                                                        &spin_seven,
                                                                        k_stolen_options);
    // Unhooking would move the worker back, so only the enable path is exercised here.
    REQUIRE(hook.has_value());
    flag = 1;
    worker.join();

    CHECK(result.load() == 42);
    CHECK(target(&flag) == 7);
}

TEMPLATE_TEST_CASE("trap policy survives target on installer page",
                   "[threads]",
                   threads::win_trap) {
    std::array<std::uint8_t, 64 + k_ret5.size()> bytes {};
    std::ranges::copy(k_ret43, bytes.begin());
    std::ranges::copy(k_ret5, bytes.begin() + 64);
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): code inside the buffer.
    helper_calling_memory::helper        = reinterpret_cast<int (*)()>(code.address() + 64);
    helper_calling_memory::helper_result = 0;

    using policies = with_threads<with_memory<default_policies, helper_calling_memory>, TestType>;
    const watchdog dog {30s};
    auto           hook = inline_hook<int(), policies>::create(target, &seven);
    REQUIRE(hook.has_value());
    CHECK(helper_calling_memory::helper_result == 5);
    CHECK(target() == 7);
    hook->reset();
    CHECK(target() == 43);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEMPLATE_TEST_CASE("suspend_all no deadlock with heap-hammering threads",
                   "[threads]",
                   threads::win_suspend_all<>,
                   threads::win_suspend_all<threads::enumerator::toolhelp>) {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    std::atomic<bool>        stop {false};
    std::vector<std::thread> hammers;
    hammers.reserve(4);
    for (int i = 0; i < 4; ++i) {
        hammers.emplace_back([&stop, i] -> void {
            auto *const heap = GetProcessHeap();
            std::size_t size = 16 + (static_cast<std::size_t>(i) * 8);
            while (!stop.load(std::memory_order_relaxed)) {
                void *p = HeapAlloc(heap, 0, size);
                if (p != nullptr) {
                    HeapFree(heap, 0, p);
                }
                size = (size % 4096) + 24;
            }
        });
    }

    // No watchdog: a deadlocked freeze would leave it suspended too. The 30 s bound applies to
    // each cycle, not to all 100: under parallel load on wine every toolhelp snapshot is a
    // wineserver round trip, and the total then runs past 30 s without anything deadlocking.
    std::size_t                         failures = 0;
    std::chrono::steady_clock::duration longest {};
    for (int i = 0; i < 100; ++i) {
        const auto start = std::chrono::steady_clock::now();
        auto       hook  = inline_hook<int(), with<TestType>>::create(target, &seven);
        if (!hook || target() != 7) {
            ++failures;
        }
        if (hook) {
            hook->reset();
        }
        longest = (std::max)(longest, std::chrono::steady_clock::now() - start);
    }
    stop.store(true);
    for (auto &t : hammers) {
        t.join();
    }

    CHECK(failures == 0);
    CHECK(longest < 30s);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEMPLATE_TEST_CASE("concurrent installs from two threads",
                   "[threads]",
                   threads::win_trap,
                   threads::win_suspend_all<>,
                   threads::win_suspend_all<threads::enumerator::toolhelp>) {
    std::array<test::code_buffer, 2> code {test::make_code(k_ret43), test::make_code(k_ret43)};
    REQUIRE(std::get<0>(code).address() != 0);
    REQUIRE(std::get<1>(code).address() != 0);

    std::array<std::atomic<int>, 2> ok {};
    std::atomic<int>                ready {0};
    watchdog                        dog {30s};
    auto                            run = [&](std::size_t k) -> void {
        auto *target = code.at(k).as<int()>();
        ready.fetch_add(1);
        while (ready.load() != 2) {
            std::this_thread::yield();
        }
        for (int i = 0; i < 100; ++i) {
            auto hook = inline_hook<int(), with<TestType>>::create(target, &seven);
            if (hook && target() == 7) {
                hook->reset();
                if (target() == 43) {
                    ok.at(k).fetch_add(1);
                }
            }
            dog.beat();
        }
    };

    {
        std::thread a(run, 0);
        std::thread b(run, 1);
        a.join();
        b.join();
    }
    CHECK(std::get<0>(ok).load() == 100);
    CHECK(std::get<1>(ok).load() == 100);
}

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("unloading a module that used win_trap removes its handler - threads", "[threads]") {
    HMODULE dll = LoadLibraryW(L"safetyhook-ng.trap_unload.dll");
    REQUIRE(dll != nullptr);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): GetProcAddress result.
    auto *trap_once = reinterpret_cast<int (*)()>(GetProcAddress(dll, "shng_test_trap_once"));
    REQUIRE(trap_once != nullptr);
    CHECK(trap_once() == 0);
    REQUIRE(FreeLibrary(dll) != 0);

    // A handler left behind points into the unloaded image, so this would crash.
    CHECK(raise_is_handled());
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("win_trap moves a descheduled thread out of stolen bytes - threads", "[threads]") {
    auto code = test::make_code(k_spin_until_flag);
    REQUIRE(code.address() != 0);
    auto *target = code.as<spin_fn>();

    volatile std::uint8_t flag = 0;
    std::atomic<int>      result {0};
    std::thread           worker([&] -> void { result.store(target(&flag)); });
    auto *const           h = worker.native_handle();

    // Park the worker inside the loop and keep it suspended across the install, so it can
    // never fault on the trapped page: only the sweep can find it.
    bool parked = false;
    for (int i = 0; i < 1000 && !parked; ++i) {
        REQUIRE(SuspendThread(h) != static_cast<DWORD>(-1));
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_CONTROL;
        REQUIRE(GetThreadContext(h, &ctx) != 0);
#    ifdef SHNG_ARCH_X64
        const std::uintptr_t ip = ctx.Rip;
#    else
        const std::uintptr_t ip = ctx.Eip;
#    endif
        parked = ip >= code.address() + 2 && ip < code.address() + 6;
        if (!parked) {
            ResumeThread(h);
            std::this_thread::sleep_for(1ms);
        }
    }
    if (!parked) {
        flag = 1;
        worker.join();
    }
    REQUIRE(parked);

    auto hook = inline_hook<spin_fn, with<threads::win_trap>>::create(target, &spin_seven);
    // Still suspended: its instruction pointer must already have left the patched bytes.
    CONTEXT after {};
    after.ContextFlags = CONTEXT_CONTROL;
    const bool read    = GetThreadContext(h, &after) != 0;
    ResumeThread(h);
    flag = 1;
    worker.join();
    REQUIRE(read);
#    ifdef SHNG_ARCH_X64
    const std::uintptr_t moved = after.Rip;
#    else
    const std::uintptr_t moved = after.Eip;
#    endif
    CHECK((moved < code.address() || moved >= code.address() + k_spin_until_flag.size()));

    REQUIRE(hook.has_value());
    CHECK(result.load() == 42);
    CHECK(target(&flag) == 7);
}

TEST_CASE("win_trap fails cleanly when the freeze times out - threads", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    // Another thread, so the sweep has a thread to inspect after the deadline.
    std::atomic<bool> stop {false};
    std::thread       idle([&] -> void {
        while (!stop.load()) {
            std::this_thread::sleep_for(1ms);
        }
    });

    options o;
    o.freeze_timeout_ms = 0;
    auto hook           = inline_hook<int(), with<threads::win_trap>>::create(target, &seven, o);
    stop.store(true);
    idle.join();

    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::thread_freeze_failed);
    CHECK(std::ranges::equal(std::span {code.as<const std::uint8_t>(), k_ret43.size()}, k_ret43));
    CHECK(target() == 43);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("win_trap freezes everything when the target page cannot be trapped - threads",
          "[threads]") {
    std::atomic<std::uint64_t> spins {0};
    std::atomic<bool>          stop {false};
    std::thread                worker([&] -> void {
        while (!stop.load(std::memory_order_relaxed)) {
            spins.fetch_add(1, std::memory_order_relaxed);
        }
    });
    while (spins.load() == 0) {
        std::this_thread::yield();
    }
    observing_memory::spins  = &spins;
    observing_memory::writes = 0;

    using policies =
        with_threads<with_memory<default_policies, observing_memory>, threads::win_trap>;
    options o;
    o.start_disabled = true;
    auto hook        = inline_hook<int(), policies>::create(&image_43, &seven, o);
    REQUIRE(hook.has_value());
    observing_memory::watch = reinterpret_cast<std::uintptr_t>(hook->original());

    observing_memory::frozen      = false;
    observing_memory::watch_execs = false;
    const bool enabled            = hook->enable().has_value();
    const bool enable_frozen      = observing_memory::frozen;
    const bool enable_execs       = observing_memory::watch_execs;
    const int  hooked             = g_image_43();

    observing_memory::frozen      = false;
    observing_memory::watch_execs = false;
    const bool disabled           = hook->disable().has_value();
    const bool disable_frozen     = observing_memory::frozen;
    const bool disable_execs      = observing_memory::watch_execs;
    const int  unhooked           = g_image_43();

    stop.store(true);
    worker.join();

    CHECK(observing_memory::writes == 2);
    CHECK(enabled);
    CHECK(enable_frozen);
    CHECK(enable_execs);
    CHECK(hooked == 7);
    CHECK(disabled);
    CHECK(disable_frozen);
    CHECK(disable_execs);
    CHECK(unhooked == 43);
}
#endif

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEMPLATE_TEST_CASE("install times out on a freeze lock held by another thread",
                   "[threads]",
                   threads::win_trap,
                   threads::win_suspend_all<>,
                   threads::win_suspend_all<threads::enumerator::toolhelp>) {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    // Holds the freeze lock on another thread; gives it up after 3 s at the latest, so an
    // install that ignores the timeout fails the checks below instead of hanging.
    std::atomic<bool> held {false};
    std::atomic<bool> release {false};
    std::thread       holder([&] -> void {
        detail::freeze_lock_acquire();
        held.store(true);
        const auto give_up = std::chrono::steady_clock::now() + 3s;
        while (!release.load() && std::chrono::steady_clock::now() < give_up) {
            std::this_thread::sleep_for(1ms);
        }
        detail::freeze_lock_release();
    });
    while (!held.load()) {
        std::this_thread::yield();
    }

    options o;
    o.lock_timeout_ms  = 100;
    const auto start   = std::chrono::steady_clock::now();
    auto       hook    = inline_hook<int(), with<TestType>>::create(target, &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    release.store(true);
    holder.join();

    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 1s);
    CHECK(std::ranges::equal(std::span {code.as<const std::uint8_t>(), k_ret43.size()}, k_ret43));
    CHECK(target() == 43);
}

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("call_site_hook under win_trap traps the site page while workers call through it - "
          "threads",
          "[threads]") {
    std::array<std::uint8_t, 32> bytes {};
    const std::size_t            off  = make_call_site(bytes);
    auto                         code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    auto      *entry = code.as<int()>();
    const auto site  = code.address() + off;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): code inside the buffer.
    const auto g = reinterpret_cast<int (*)()>(code.address() + 24);
    REQUIRE(entry() == 1);

    using policies =
        with_threads<with_memory<default_policies, exec_checking_memory>, recording_trap>;
    recording_trap::maps.clear();
    exec_checking_memory::writes          = 0;
    exec_checking_memory::executable_page = 0;

    watchdog     dog {60s};
    spin_workers workers {4, entry, 1, 2};
    std::size_t  failures = 0;
    for (int i = 0; i < 200; ++i) {
        auto hook = call_site_hook<int(), policies>::create(reinterpret_cast<void *>(site), g);
        if (!hook) {
            ++failures;
            continue;
        }
        hook->reset();
        dog.beat();
    }
    const auto calls = workers.calls();
    workers.stop();

    CHECK(failures == 0);
    CHECK(workers.bad() == 0);
    CHECK(calls > 0);
    CHECK(entry() == 1);
    CHECK(exec_checking_memory::writes == 400);
    CHECK(exec_checking_memory::executable_page == 0);
    REQUIRE(recording_trap::maps.size() == 400);
    CHECK(std::ranges::all_of(recording_trap::maps,
                              [&](const std::vector<threads::ip_map> &m) -> bool {
                                  return std::ranges::any_of(m, [&](const threads::ip_map &e) {
                                      return e.from == site && e.to == site;
                                  });
                              }));
}
#endif
