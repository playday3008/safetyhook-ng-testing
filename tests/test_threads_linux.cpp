#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "support/code_buffer.hpp"

namespace {
    using namespace shng;
    using namespace std::chrono_literals;

    using stop_policies = with_threads<default_policies, threads::linux_signal_stop<>>;

    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret.
    constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};

    /// xor eax, eax; cmp al, [rdx]; jz -4; mov eax, 42; ret. The loop at offset 2 spins while
    /// the byte rdx (edx on x86) points at is 0, and lies entirely inside the 6 bytes a rel32
    /// patch steals, so its relocated copy in the trampoline reads the same flag.
    constexpr std::array<std::uint8_t, 12> k_spin_at_2 {
        0x31, 0xC0, 0x3A, 0x02, 0x74, 0xFC, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};

#if defined(SHNG_ARCH_X64)
    /// The third integer argument travels in rdx.
    using spin_fn = int(int, int, const volatile std::uint8_t *);

    auto spin_seven(int /*a*/, int /*b*/, const volatile std::uint8_t * /*flag*/) -> int {
        return 7;
    }

    auto call_spin(spin_fn *fn, const volatile std::uint8_t *flag) -> int {
        return fn(0, 0, flag);
    }
#else
    /// The second fastcall argument travels in edx, and nothing is left on the stack.
    using spin_fn = int __attribute__((fastcall)) (int, const volatile std::uint8_t *);

    auto __attribute__((fastcall)) spin_seven(int /*a*/, const volatile std::uint8_t * /*flag*/)
        -> int {
        return 7;
    }

    auto call_spin(spin_fn *fn, const volatile std::uint8_t *flag) -> int {
        return fn(0, flag);
    }
#endif

    auto seven() -> int {
        return 7;
    }

    using ret43_hook = inline_hook<int(), stop_policies>;

    auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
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

    /// SA_RESTORER, which glibc's sigaction adds to every action it installs, SIG_DFL included,
    /// so a restored default reads back with it set.
    constexpr int k_sa_restorer = 0x04000000;

    struct disposition {
        void (*handler)(int, siginfo_t *, void *);
        int flags;
    };

    auto rt_dispositions() -> std::vector<disposition> {
        std::vector<disposition> out;
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            struct sigaction sa {};
            sigaction(sig, nullptr, &sa);
            out.push_back({sa.sa_sigaction, sa.sa_flags & ~k_sa_restorer});
        }
        return out;
    }

    std::atomic<int> g_host_calls {0};

    void host_handler(int /*sig*/, siginfo_t * /*info*/, void * /*ctx*/) {
        g_host_calls.fetch_add(1, std::memory_order_relaxed);
    }
} // namespace

TEST_CASE("signal_stop is the linux default", "[threads]") {
    STATIC_REQUIRE(std::is_same_v<default_policies::threads, threads::linux_signal_stop<>>);
    STATIC_REQUIRE(std::is_same_v<threads::platform_default, threads::linux_signal_stop<>>);
    STATIC_REQUIRE(threads::thread_policy<threads::linux_signal_stop<3>>);
}

TEST_CASE("hooking a function other threads are spinning in", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *fn = code.as<int()>();

    std::atomic<int>           wrong {0};
    std::atomic<int>           hooked {0};
    std::atomic<std::uint64_t> calls {0};
    spin_workers               workers;
    workers.spawn(4, [&](const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            const int r = fn();
            if (r == 7) {
                hooked.fetch_add(1, std::memory_order_relaxed);
            } else if (r != 43) {
                wrong.fetch_add(1, std::memory_order_relaxed);
            }
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return calls.load() >= 4000; });

    int failures = 0;
    for (int i = 0; i < 200; ++i) {
        auto h = ret43_hook::create(fn, &seven);
        if (!h) {
            ++failures;
            continue;
        }
        std::this_thread::sleep_for(100us);
        h->reset();
    }
    workers.stop();

    CHECK(failures == 0);
    CHECK(wrong.load() == 0);
    CHECK(hooked.load() > 0);
    CHECK(fn() == 43);
}

TEST_CASE("ip inside stolen bytes is moved to trampoline", "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, patch::rel32_only>>;
    auto code    = test::make_code(k_spin_at_2);
    REQUIRE(code.address() != 0);

    volatile std::uint8_t flag {0};
    std::atomic<bool>     entered {false};
    std::atomic<int>      result {0};
    std::thread           worker([&] {
        entered.store(true);
        result.store(call_spin(code.as<spin_fn>(), &flag));
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits in the loop at offset 2 or 4 when it is frozen.
    std::this_thread::sleep_for(50ms);

    auto h = hook_t::create(code.as<spin_fn>(), &spin_seven);
    flag   = 1;
    worker.join();

    REQUIRE(h.has_value());
    CHECK(h->original_bytes().size() == 6);
    // 42 only if the worker left the loop through the trampoline copy; 7 would mean it was not
    // yet inside the target, and a missed remap would have crashed in the patch bytes.
    CHECK(result.load() == 42);
}

TEST_CASE("signal_stop no deadlock with malloc-hammering threads", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    std::atomic<std::uint64_t> rounds {0};
    spin_workers               workers;
    workers.spawn(4, [&](const std::atomic<bool> &stop) {
        std::size_t size = 16;
        while (!stop.load(std::memory_order_relaxed)) {
            void *volatile p = std::malloc(size);
            if (p != nullptr) {
                static_cast<volatile char *>(p)[0] = 1;
            }
            std::free(p);
            size = size >= 65536 ? 16 : size * 2;
            rounds.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return rounds.load() >= 4000; });

    const auto start    = std::chrono::steady_clock::now();
    int        failures = 0;
    for (int i = 0; i < 100; ++i) {
        auto h = ret43_hook::create(code.as<int()>(), &seven);
        if (!h) {
            ++failures;
            continue;
        }
        if (code.as<int()>()() != 7) {
            ++failures;
        }
        h->reset();
    }
    const auto elapsed = std::chrono::steady_clock::now() - start;
    workers.stop();

    CHECK(failures == 0);
    CHECK(elapsed < 30s);
}

TEST_CASE("signal_stop fails cleanly when a thread blocks the signal", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    std::atomic<bool>          blocked {false};
    std::atomic<std::uint64_t> spins {0};
    spin_workers               workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) {
        sigset_t set;
        sigemptyset(&set);
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            sigaddset(&set, sig);
        }
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        blocked.store(true);
        while (!stop.load(std::memory_order_relaxed)) {
            spins.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return blocked.load(); });

    options o;
    o.freeze_timeout_ms = 100;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;

    const auto spins_after = spins.load();
    std::this_thread::sleep_for(20ms);
    const bool still_spinning = spins.load() > spins_after;
    workers.stop();

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 2s);
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(still_spinning);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop leaves host handlers alone", "[threads]") {
    struct sigaction host {};
    host.sa_sigaction = &host_handler;
    host.sa_flags     = SA_SIGINFO;
    sigemptyset(&host.sa_mask);
    struct sigaction saved {};
    REQUIRE(sigaction(SIGRTMIN, &host, &saved) == 0);
    g_host_calls.store(0);
    const auto before = rt_dispositions();

    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    std::atomic<std::uint64_t> calls {0};
    spin_workers               workers;
    workers.spawn(2, [&](const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return calls.load() >= 1000; });

    auto       h       = ret43_hook::create(code.as<int()>(), &seven);
    const bool created = h.has_value();
    if (h) {
        h->reset();
    }
    workers.stop();
    const auto after = rt_dispositions();

    struct sigaction now {};
    sigaction(SIGRTMIN, nullptr, &now);
    sigaction(SIGRTMIN, &saved, nullptr);

    CHECK(created);
    CHECK(now.sa_sigaction == &host_handler);
    CHECK((now.sa_flags & SA_SIGINFO) != 0);
    CHECK(g_host_calls.load() == 0);
    REQUIRE(after.size() == before.size());
    for (std::size_t i = 0; i < before.size(); ++i) {
        CHECK(after[i].handler == before[i].handler);
        CHECK(after[i].flags == before[i].flags);
    }
}

TEST_CASE("signal_stop fails when no signal is free", "[threads]") {
    using far_hook =
        inline_hook<int(), with_threads<default_policies, threads::linux_signal_stop<1000>>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    auto h = far_hook::create(code.as<int()>(), &seven);

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
}

namespace {
    /// True once /proc reports `tid` of this process as a zombie.
    auto is_zombie(pid_t tid) -> bool {
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d/stat", static_cast<int>(tid));
        const int fd = ::open(path.data(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        std::array<char, 512> buf {};
        const auto            n = ::read(fd, buf.data(), buf.size() - 1);
        ::close(fd);
        const char *paren = n > 0 ? std::strrchr(buf.data(), ')') : nullptr;
        return paren != nullptr && paren[1] == ' ' && paren[2] == 'Z';
    }

    std::atomic<std::uint64_t> g_child_spins {0};

    void *spin_forever(void * /*arg*/) {
        for (;;) {
            g_child_spins.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// Runs in a forked child once its main thread has exited and become a zombie leader.
    /// Calls the policy directly: a hook would also need /proc/self/maps, which reads empty
    /// once the leader is a zombie. Exits 0 only if the freeze succeeds and the spinner stays
    /// parked while fn runs.
    void *freeze_after_leader_exit(void *leader) {
        const pid_t pid = *static_cast<const pid_t *>(leader);
        for (int i = 0; i < 5000 && !is_zombie(pid); ++i) {
            usleep(1000);
        }
        if (!is_zombie(pid)) {
            _exit(2);
        }
        bool parked = false;
        auto fn     = [&]() -> std::expected<void, error> {
            const auto before = g_child_spins.load();
            const auto until  = std::chrono::steady_clock::now() + 20ms;
            while (std::chrono::steady_clock::now() < until) {
            }
            parked = g_child_spins.load() == before;
            return {};
        };
        const auto r =
            threads::linux_signal_stop<>::run_frozen<default_policies::memory>({}, fn, options {});
        _exit(r.has_value() && parked ? 0 : 1);
    }
} // namespace

TEST_CASE("signal_stop ignores a zombie thread-group leader", "[threads]") {
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        static pid_t leader = getpid();
        pthread_t    spinner {};
        pthread_t    worker {};
        if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0 ||
            pthread_create(&worker, nullptr, &freeze_after_leader_exit, &leader) != 0) {
            _exit(4);
        }
        // pthread_exit would force-unwind through Catch2's catch (...) and abort; the raw exit
        // ends only this thread, leaving the leader a zombie the same way.
        syscall(SYS_exit, 0);
    }

    int  status = 0;
    bool exited = false;
    for (int i = 0; i < 10000 && !exited; ++i) {
        exited = waitpid(child, &status, WNOHANG) == child;
        if (!exited) {
            usleep(1000);
        }
    }
    if (!exited) {
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
    }
    REQUIRE(exited);
    INFO("child status " << status);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("concurrent installs from two threads", "[threads]") {
    std::array codes {test::make_code(k_ret43), test::make_code(k_ret43)};
    REQUIRE(codes[0].address() != 0);
    REQUIRE(codes[1].address() != 0);

    std::array<std::atomic<int>, 2> installed {};
    std::array<std::atomic<int>, 2> wrong {};
    std::atomic<int>                ready {0};
    auto                            installer = [&](std::size_t k) {
        auto *fn = codes[k].as<int()>();
        ready.fetch_add(1);
        wait_for([&] { return ready.load() == 2; });
        for (int i = 0; i < 100; ++i) {
            auto h = ret43_hook::create(fn, &seven);
            if (!h) {
                continue;
            }
            installed[k].fetch_add(1);
            if (fn() != 7) {
                wrong[k].fetch_add(1);
            }
            h->reset();
            if (fn() != 43) {
                wrong[k].fetch_add(1);
            }
        }
    };
    std::thread a(installer, 0);
    std::thread b(installer, 1);
    a.join();
    b.join();

    CHECK(installed[0].load() == 100);
    CHECK(installed[1].load() == 100);
    CHECK(wrong[0].load() == 0);
    CHECK(wrong[1].load() == 0);
}
