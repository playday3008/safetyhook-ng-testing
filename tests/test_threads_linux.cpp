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
#include <span>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "support/code_buffer.hpp"

namespace {
    using namespace shng;
    using namespace std::chrono_literals;

    using stop_policies = with_threads<default_policies, threads::linux_signal_stop<>>;

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_X86)
    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret.
    constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};

    /// mov eax, 43; ret, then padding: rel32 fits, the 14-byte absolute form does not.
    constexpr std::array<std::uint8_t, 16> k_short43 {0xB8,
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
    constexpr std::array<std::uint8_t, 12> k_spin {
        0x31, 0xC0, 0x3A, 0x02, 0x74, 0xFC, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};

    /// The patch that steals exactly the loop of k_spin.
    using spin_patch                    = patch::rel32_only;
    constexpr std::size_t k_spin_stolen = 6;
#elifdef SHNG_ARCH_ARM64
    /// mov w0, #42; mov w1, #1; add w0, w0, w1; nop; ret.
    constexpr std::array<std::uint8_t, 20> k_ret43 {0x40, 0x05, 0x80, 0x52, 0x21, 0x00, 0x80,
                                                    0x52, 0x00, 0x00, 0x01, 0x0B, 0x1F, 0x20,
                                                    0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};

    /// mov w0, #43; ret, then brk #0 padding: B fits, the 16-byte absolute form does not,
    /// because stealing stops at the ret (src/arch/arm64/inline_plan.cpp).
    constexpr std::array<std::uint8_t, 16> k_short43 {0x60,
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
    constexpr std::array<std::uint8_t, 20> k_spin {0x00, 0x00, 0x80, 0x52, 0x49, 0x00, 0x40,
                                                   0x39, 0xE9, 0xFF, 0xFF, 0x34, 0x40, 0x05,
                                                   0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6};

    /// The patch that steals exactly the loop of k_spin; B would steal only the first word.
    using spin_patch                    = patch::abs_only;
    constexpr std::size_t k_spin_stolen = 16;
#endif

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
    /// The third integer argument travels in rdx (x2 on ARM64).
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

#ifdef SHNG_ARCH_ARM64
    /// prefer_rel32 has a single form on ARM64; with the absolute form after it, a retry
    /// after a failed freeze would show.
    struct rel32_then_abs {
        static constexpr std::array forms {jump_form::rel32, jump_form::abs_indirect};
    };
    using retry_hook = inline_hook<int(), with_patch<stop_policies, rel32_then_abs>>;
#else
    using retry_hook = ret43_hook;
#endif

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

    /// tools/arm64-container.sh sets SHNG_TEST_UNDER_QEMU=1, as the tests run under qemu-user
    /// there.
    auto under_qemu() -> bool {
        const char *v = std::getenv("SHNG_TEST_UNDER_QEMU");
        return v != nullptr && v[0] == '1';
    }

    /// The state letter /proc reports for thread `tid` of this process, or 0.
    auto task_state(pid_t tid) -> char {
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d/stat", static_cast<int>(tid));
        const int fd = ::open(path.data(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return 0;
        }
        std::array<char, 512> buf {};
        const auto            n = ::read(fd, buf.data(), buf.size() - 1);
        ::close(fd);
        const char *paren = n > 0 ? std::strrchr(buf.data(), ')') : nullptr;
        return paren != nullptr && paren[1] == ' ' ? paren[2] : 0;
    }

    /// A thread that cannot take the stop signal although signal_stop does not see it block
    /// the signal. Natively it is the parent side of a vfork, which sleeps uninterruptibly until
    /// the child, waiting on a pipe, exits on release(). qemu-user runs vfork as fork, but a
    /// guest thread there can simply block the signal: the SigBlk mask signal_stop reads is the
    /// emulator's host mask, in which the guest's real-time signals have other numbers.
    class stalled_thread {
      public:
        stalled_thread() {
            REQUIRE(::pipe2(pipe_.data(), O_CLOEXEC) == 0);
            if (under_qemu()) {
                thread_ = std::thread([this] { block_and_wait(); });
                wait_for([&] { return tid_.load() != 0; });
                return;
            }
            thread_ = std::thread([this] { run(); });
            wait_for([&] { return tid_.load() != 0; });
            for (int i = 0; i < 5000 && task_state(tid_.load()) != 'D'; ++i) {
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(task_state(tid_.load()) == 'D');
        }
        stalled_thread(const stalled_thread &)                     = delete;
        auto operator=(const stalled_thread &) -> stalled_thread & = delete;
        ~stalled_thread() { release(); }

        /// Lets the thread go and joins it; true if its child exited normally.
        auto release() -> bool {
            if (thread_.joinable()) {
                const char go = 1;
                static_cast<void>(::write(pipe_[1], &go, 1));
                thread_.join();
                ::close(pipe_[0]);
                ::close(pipe_[1]);
            }
            return ok_.load();
        }

      private:
        void run() {
            tid_.store(static_cast<pid_t>(syscall(SYS_gettid)));
            // The child only blocks in read and exits, both raw system calls.
            // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.vfork)
            const pid_t child = vfork();
            if (child == 0) {
                char go = 0;
                syscall(SYS_read, pipe_[0], &go, 1);
                syscall(SYS_exit_group, 0);
            }
            int status = 0;
            ok_.store(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status));
        }

        void block_and_wait() {
            sigset_t set;
            sigemptyset(&set);
            for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
                sigaddset(&set, sig);
            }
            pthread_sigmask(SIG_BLOCK, &set, nullptr);
            tid_.store(static_cast<pid_t>(syscall(SYS_gettid)));
            char       go      = 0;
            const bool read_ok = ::read(pipe_[0], &go, 1) == 1;
            // A stop signal left pending would end the process here.
            pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
            ok_.store(read_ok);
        }

        std::array<int, 2> pipe_ {-1, -1};
        std::atomic<pid_t> tid_ {0};
        std::atomic<bool>  ok_ {false};
        std::thread        thread_;
    };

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
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);

    volatile std::uint8_t flag {0};
    std::atomic<bool>     entered {false};
    std::atomic<int>      result {0};
    std::thread           worker([&] {
        entered.store(true);
        result.store(call_spin(code.as<spin_fn>(), &flag));
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits in the loop when it is frozen.
    std::this_thread::sleep_for(50ms);

    options o;
    // The absolute form on ARM64 clobbers x16, which k_spin leaves dead.
    o.allow_scratch_clobber = true;
    auto h                  = hook_t::create(code.as<spin_fn>(), &spin_seven, o);
    flag                    = 1;
    worker.join();

    REQUIRE(h.has_value());
    CHECK(h->original_bytes().size() == k_spin_stolen);
    // 42 only if the worker left the loop through the trampoline copy; 7 would mean it was not
    // yet inside the target, and a missed remap would have crashed in the patch bytes.
    CHECK(result.load() == 42);
}

namespace {
    std::atomic<bool> g_writing {false};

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
            g_writing.store(true);
            const auto until = std::chrono::steady_clock::now() + 2ms;
            while (std::chrono::steady_clock::now() < until) {
            }
            auto r = memory::posix_mprotect::write(address, bytes);
            g_writing.store(false);
            return r;
        }
    };
} // namespace

TEST_CASE("signal_stop stops threads that are being created", "[threads]") {
    using marking_hook = inline_hook<int(), with_memory<stop_policies, marking_memory>>;
    auto code          = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *fn = code.as<int()>();

    // A new thread starts with every signal blocked and unblocks them only once it runs, so
    // the freeze can find it blocked. Each one runs the target and records whether it ever ran
    // while a write was in progress.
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

    int failures = 0;
    for (int i = 0; i < 200; ++i) {
        auto h = marking_hook::create(fn, &seven);
        if (!h) {
            ++failures;
            continue;
        }
        h->reset();
    }
    creators.stop();

    CHECK(failures == 0);
    CHECK(ran_during_write.load() == 0);
    CHECK(wrong.load() == 0);
    CHECK(fn() == 43);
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

TEST_CASE("signal_stop goes on without a thread that keeps the signal blocked", "[threads]") {
    if (under_qemu()) {
        SKIP("qemu-user shows its host signal mask, so a blocking guest thread is not seen");
    }
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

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
        // An instance of the stop signal left pending here would take its default action,
        // which ends the process, once unblocked.
        pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    });
    wait_for([&] { return blocked.load(); });

    options o;
    o.freeze_timeout_ms = 1000;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    const auto spins_after = spins.load();
    std::this_thread::sleep_for(20ms);
    const bool still_spinning = spins.load() > spins_after;
    workers.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(hooked);
    // The freeze waited only the settle grace for it, not the freeze timeout.
    CHECK(elapsed < 500ms);
    CHECK(still_spinning);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop fails cleanly when a thread cannot take the signal", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    stalled_thread stalled;

    options o;
    o.freeze_timeout_ms = 100;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;

    // The stop signal still queued for the thread would kill the process once it wakes, unless
    // the freeze discarded it.
    CHECK(stalled.release());
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 2s);
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop freeze failure is not retried with the next form", "[threads]") {
    auto short_code = test::make_code(k_short43);
    auto long_code  = test::make_code(k_ret43);
    REQUIRE(short_code.address() != 0);
    REQUIRE(long_code.address() != 0);

    stalled_thread stalled;

    constexpr int timeout_ms = 300;
    options       o;
    o.freeze_timeout_ms     = timeout_ms;
    o.allow_scratch_clobber = true;
    const auto short_hook   = retry_hook::create(short_code.as<int()>(), &seven, o);
    // Every form analyses on the long target, so a retry would freeze once per form.
    const auto start     = std::chrono::steady_clock::now();
    const auto long_hook = retry_hook::create(long_code.as<int()>(), &seven, o);
    const auto elapsed   = std::chrono::steady_clock::now() - start;
    CHECK(stalled.release());

    REQUIRE_FALSE(short_hook.has_value());
    CHECK(short_hook.error().code == errc::thread_freeze_failed);
    CHECK(short_hook.error().attempt_count == 0);
    REQUIRE_FALSE(long_hook.has_value());
    CHECK(long_hook.error().code == errc::thread_freeze_failed);
    CHECK(long_hook.error().attempt_count == 0);
    // One freeze takes just under the timeout; two take just under twice it.
    CHECK(elapsed < std::chrono::milliseconds {timeout_ms * 3 / 2});
    CHECK(short_code.as<int()>()() == 43);
    CHECK(long_code.as<int()>()() == 43);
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
        return task_state(tid) == 'Z';
    }

    std::atomic<std::uint64_t> g_child_spins {0};

    void *spin_forever(void * /*arg*/) {
        for (;;) {
            g_child_spins.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// Waits for `child` for up to 10 s, killing it after that. Returns its wait status, or -1
    /// if it had to be killed.
    auto wait_child(pid_t child) -> int {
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

    pid_t g_leader = 0;

    /// Waits until the leader of this (child) process is a zombie, or exits 2.
    void await_zombie_leader() {
        for (int i = 0; i < 5000 && !is_zombie(g_leader); ++i) {
            usleep(1000);
        }
        if (!is_zombie(g_leader)) {
            _exit(2);
        }
    }

    /// Forks. The child starts a spinner and `body` on new threads, then its main thread exits,
    /// leaving the leader a zombie; `body` ends the child with _exit. Returns the child's wait
    /// status, or -1 if it did not finish.
    auto run_after_leader_exit(void *(*body)(void *)) -> int {
        const pid_t child = fork();
        if (child < 0) {
            return -1;
        }
        if (child == 0) {
            g_leader = getpid();
            pthread_t spinner {};
            pthread_t worker {};
            if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0 ||
                pthread_create(&worker, nullptr, body, nullptr) != 0) {
                _exit(4);
            }
            // pthread_exit would force-unwind through Catch2's catch (...) and abort; the raw
            // exit ends only this thread, leaving the leader a zombie the same way.
            syscall(SYS_exit, 0);
        }
        return wait_child(child);
    }

    /// Exits 0 only if a default-policy hook installs, runs and comes off.
    void *hook_after_leader_exit(void * /*arg*/) {
        await_zombie_leader();
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        auto h = inline_hook<int()>::create(code.as<int()>(), &seven);
        if (!h || code.as<int()>()() != 7) {
            _exit(1);
        }
        if (!h->disable() || code.as<int()>()() != 43) {
            _exit(1);
        }
        _exit(0);
    }

    /// Writes `bytes` over `code` with linux_proc_self_mem and reads them back.
    auto proc_mem_roundtrip(const test::code_buffer &code, std::span<const std::uint8_t> bytes)
        -> bool {
        if (!memory::linux_proc_self_mem::write(code.address(), bytes)) {
            return false;
        }
        return std::memcmp(reinterpret_cast<const void *>(code.address()),
                           bytes.data(),
                           bytes.size()) == 0;
    }

    constexpr std::array<std::uint8_t, 4> k_marker {0xDE, 0xAD, 0xBE, 0xEF};

    /// Exits 0 only if a linux_proc_self_mem write lands.
    void *proc_mem_after_leader_exit(void * /*arg*/) {
        await_zombie_leader();
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        _exit(proc_mem_roundtrip(code, k_marker) ? 0 : 1);
    }
} // namespace

TEST_CASE("signal_stop ignores a zombie thread-group leader", "[threads]") {
    if (under_qemu()) {
        // Checked with a plain C program: once the leader is a zombie, reading /proc/self/maps
        // there kills qemu-user with an internal SIGSEGV.
        SKIP("qemu-user crashes reading /proc/self/maps after the leader exits");
    }
    const int status = run_after_leader_exit(&hook_after_leader_exit);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("proc_self_mem writes after the leader exits", "[threads]") {
    if (under_qemu()) {
        // Checked with a plain C program: once the leader is a zombie, reading /proc/self/maps
        // there kills qemu-user with an internal SIGSEGV.
        SKIP("qemu-user crashes reading /proc/self/maps after the leader exits");
    }
    const int status = run_after_leader_exit(&proc_mem_after_leader_exit);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("proc_self_mem descriptor outlives the thread that opened it", "[threads]") {
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        // The forked child owns no descriptor yet, so prepare() on the helper opens it.
        pid_t opener = 0;
        std::thread([&] {
            opener = static_cast<pid_t>(syscall(SYS_gettid));
            memory::linux_proc_self_mem::prepare();
        }).join();
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d", static_cast<int>(opener));
        for (int i = 0; i < 5000 && ::access(path.data(), F_OK) == 0; ++i) {
            usleep(1000);
        }
        if (::access(path.data(), F_OK) == 0) {
            _exit(2);
        }
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        _exit(proc_mem_roundtrip(code, k_marker) ? 0 : 1);
    }
    const int status = wait_child(child);
    INFO("child status " << status);
    REQUIRE(status != -1);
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

TEST_CASE("install times out on a freeze lock held by another thread - threads", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    // Holds the freeze lock on another thread; gives it up after 3 s at the latest, so an
    // install that ignores the timeout fails the checks below instead of hanging.
    std::atomic<bool> held {false};
    std::atomic<bool> release {false};
    std::thread       holder([&] {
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
    auto       hook    = ret43_hook::create(target, &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    release.store(true);
    holder.join();

    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 1s);
    CHECK(std::memcmp(reinterpret_cast<const void *>(code.address()),
                      k_ret43.data(),
                      k_ret43.size()) == 0);
    CHECK(target() == 43);
}
