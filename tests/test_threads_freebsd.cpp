#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <fcntl.h>
#include <optional>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/types.h>
// sys/types.h first: the headers below need its types.
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/threads.hpp>

#include "support/code_buffer.hpp"
#include "support/describe.hpp"
#include "support/signal_stop_support.hpp"
#include "support/time_scale.hpp"

#ifdef SHNG_TEST_INTERNALS
#    include "policy/freebsd/signal_stop.hpp"
#    include "policy/posix/signal_freeze.hpp"
#endif

namespace {
    using namespace shng;
    using namespace std::chrono_literals;
    using namespace shng::test;

    using stop_policies = with_threads<default_policies, threads::freebsd_signal_stop<>>;

    using ret43_hook = inline_hook<int(), stop_policies>;
    using retry_hook = inline_hook<int(), test::retry_policies<stop_policies>>;

    auto current_tid() -> pid_t {
        long id = 0; // NOLINT(google-runtime-int): thr_self takes a long.
        thr_self(&id);
        return static_cast<pid_t>(id);
    }

    /// The kern.proc.pid record of thread `tid` of this process, if it is listed.
    auto thread_record(pid_t tid) -> std::optional<kinfo_proc> {
        const std::array<int, 4> mib {CTL_KERN,
                                      KERN_PROC,
                                      KERN_PROC_PID | KERN_PROC_INC_THREAD,
                                      getpid()};
        for (int attempt = 0; attempt < 4; ++attempt) {
            std::size_t len = 0;
            if (sysctl(mib.data(), mib.size(), nullptr, &len, nullptr, 0) != 0) {
                return std::nullopt;
            }
            std::vector<kinfo_proc> records((len / sizeof(kinfo_proc)) + 8);
            len = records.size() * sizeof(kinfo_proc);
            if (sysctl(mib.data(), mib.size(), records.data(), &len, nullptr, 0) != 0) {
                if (errno == ENOMEM) {
                    continue;
                }
                return std::nullopt;
            }
            for (std::size_t i = 0; i < len / sizeof(kinfo_proc); ++i) {
                if (records[i].ki_tid == tid) {
                    return records[i];
                }
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

#ifdef SHNG_TEST_INTERNALS
    /// The freeze lock and the thread listing a freeze holds, which sample() reads, for as long
    /// as it lives.
    class held_listing {
      public:
        held_listing()
            : locked_(detail::freeze_lock_try_acquire(10'000)),
              mapped_(locked_ && detail::freeze::open_listing(10'000) == 0) {}
        held_listing(const held_listing &)                     = delete;
        auto operator=(const held_listing &) -> held_listing & = delete;
        ~held_listing() {
            if (locked_) {
                detail::freeze::close_listing();
                detail::freeze_lock_release();
            }
        }

        [[nodiscard]] auto ok() const -> bool { return mapped_; }

      private:
        bool locked_;
        bool mapped_;
    };
#endif

    /// Closes `fd` when it goes out of scope.
    class fd_guard {
      public:
        explicit fd_guard(int fd) : fd_(fd) {}
        fd_guard(const fd_guard &)                     = delete;
        auto operator=(const fd_guard &) -> fd_guard & = delete;
        ~fd_guard() { ::close(fd_); }

      private:
        int fd_;
    };

    /// Every real-time signal.
    auto rt_set() -> sigset_t {
        sigset_t set;
        sigemptyset(&set);
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            sigaddset(&set, sig);
        }
        return set;
    }

    /// True if thread `tid` of this process sleeps on the wait channel `wmesg`.
    auto sleeps_on(pid_t tid, std::string_view wmesg) -> bool {
        const auto r = thread_record(tid);
        return r && r->ki_stat == SSLEEP && std::string_view {r->ki_wmesg} == wmesg;
    }

    /// A thread that cannot take the stop signal although signal_stop does not see it block
    /// the signal: the parent side of a vfork, which sleeps uninterruptibly on "ppwait" until
    /// the child, waiting on a pipe, exits on release(). The kernel's vfork wait runs before
    /// signal delivery on its way back to user mode (TDA_VFORK precedes TDA_SIG). With
    /// `block_rt`, the thread blocks every real-time signal before the vfork.
    class stalled_thread {
      public:
        explicit stalled_thread(bool block_rt = false) : block_rt_(block_rt) {
            REQUIRE(::pipe2(pipe_.data(), O_CLOEXEC) == 0);
            thread_ = std::thread([this] { run(); });
            wait_for([&] { return tid_.load() != 0; });
            for (int i = 0; i < 5000 && !sleeps_on(tid_.load(), "ppwait"); ++i) {
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(sleeps_on(tid_.load(), "ppwait"));
        }
        stalled_thread(const stalled_thread &)                     = delete;
        auto operator=(const stalled_thread &) -> stalled_thread & = delete;
        ~stalled_thread() { release(); }

        /// Lets the thread go and joins it; true if its child exited normally.
        auto release() -> bool {
            if (thread_.joinable()) {
                const char go = 1;

                [[maybe_unused]] const ssize_t sent = ::write(pipe_[1], &go, 1);
                thread_.join();
                ::close(pipe_[0]);
                ::close(pipe_[1]);
            }
            return ok_.load();
        }

      private:
        void run() {
            if (block_rt_) {
                const sigset_t set = rt_set();
                pthread_sigmask(SIG_BLOCK, &set, nullptr);
            }
            tid_.store(current_tid());
            // The child only blocks in read and exits, both raw system calls.
            // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.vfork)
            const pid_t child = vfork();
            if (child == 0) {
                char go = 0;
                syscall(SYS_read, pipe_[0], &go, 1);
                syscall(SYS_exit, 0);
            }
            int status = 0;
            ok_.store(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status));
        }

        bool               block_rt_;
        std::array<int, 2> pipe_ {-1, -1};
        std::atomic<pid_t> tid_ {0};
        std::atomic<bool>  ok_ {false};
        std::thread        thread_;
    };
} // namespace

TEST_CASE("signal_stop is the freebsd default", "[threads]") {
    STATIC_REQUIRE(std::is_same_v<default_policies::threads, threads::freebsd_signal_stop<>>);
    STATIC_REQUIRE(std::is_same_v<threads::platform_default, threads::freebsd_signal_stop<>>);
    STATIC_REQUIRE(threads::thread_policy<threads::freebsd_signal_stop<3>>);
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
    for (int i = 0; i < 100; ++i) {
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
        result.store(call_spin(short_code_entry<spin_fn>(code.address()), &flag));
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits in the loop when it is frozen.
    std::this_thread::sleep_for(50ms);

    options o;
    // The absolute form on ARM64 clobbers x16, which k_spin leaves dead.
    o.allow_scratch_clobber = true;
    auto h = hook_t::create(short_code_entry<spin_fn>(code.address()), &spin_seven, o);
    flag   = 1;
    worker.join();

    REQUIRE(h.has_value());
    CHECK(h->original_bytes().size() == k_spin_stolen);
    // 42 only if the worker left the loop through the trampoline copy; 7 would mean it was not
    // yet inside the target, and a missed remap would have crashed in the patch bytes.
    CHECK(result.load() == 42);
}

#ifdef SHNG_ARCH_ARM32
namespace {
    /// T32 void fn(const volatile std::uint8_t *flag, std::uint32_t *out): loads a pattern into
    /// r3-r12 and lr and sets N, C, Q and GE 0101, spins on `ldrb r2, [r0]; cbnz r2; b`, which
    /// leaves the flags alone, until *flag is nonzero, then stores the APSR, r3-r12 and lr to
    /// out[0..11]. Saves and restores r4-r11 and lr.
    constexpr std::array<std::uint8_t, 112> k_thumb_regs {
        0x2D, 0xE9, 0xF0, 0x4F, 0x0E, 0x4B, 0x0F, 0x4C, 0x0F, 0x4D, 0x10, 0x4E, 0x10, 0x4F,
        0xDF, 0xF8, 0x44, 0x80, 0xDF, 0xF8, 0x44, 0x90, 0xDF, 0xF8, 0x44, 0xA0, 0xDF, 0xF8,
        0x44, 0xB0, 0xDF, 0xF8, 0x44, 0xC0, 0xDF, 0xF8, 0x44, 0xE0, 0x11, 0x4A, 0x82, 0xF3,
        0x00, 0x8C, 0x02, 0x78, 0x02, 0xB9, 0xFC, 0xE7, 0xEF, 0xF3, 0x00, 0x82, 0xA1, 0xE8,
        0xFC, 0x5F, 0xBD, 0xE8, 0xF0, 0x8F, 0x00, 0xBF, 0x03, 0x03, 0xA5, 0xA5, 0x04, 0x04,
        0xA5, 0xA5, 0x05, 0x05, 0xA5, 0xA5, 0x06, 0x06, 0xA5, 0xA5, 0x07, 0x07, 0xA5, 0xA5,
        0x08, 0x08, 0xA5, 0xA5, 0x09, 0x09, 0xA5, 0xA5, 0x0A, 0x0A, 0xA5, 0xA5, 0x0B, 0x0B,
        0xA5, 0xA5, 0x0C, 0x0C, 0xA5, 0xA5, 0x0E, 0x0E, 0xA5, 0xA5, 0x00, 0x00, 0x05, 0xA8};
    using thumb_regs_fn = void(const volatile std::uint8_t *, std::uint32_t *);
} // namespace

TEST_CASE("signal_stop resumes a Thumb thread with its registers and flags", "[threads]") {
    // Under an arm64 kernel, a 32-bit thread cannot be returned to Thumb state from a signal
    // handler directly; the freeze handler goes through an A32 stub instead
    // (src/policy/freebsd/signal_stop.cpp). Without it, the first freeze ends the process.
    auto worker_code = test::make_code(k_thumb_regs);
    auto target      = test::make_code(k_ret43);
    REQUIRE(worker_code.address() != 0);
    REQUIRE(target.address() != 0);
    auto *const fn = reinterpret_cast<thumb_regs_fn *>(worker_code.address() | 1U);

    volatile std::uint8_t         flag {0};
    std::array<std::uint32_t, 12> out {};
    std::atomic<bool>             entered {false};
    std::thread                   worker([&] {
        entered.store(true);
        fn(&flag, out.data());
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits in the loop when it is first frozen.
    std::this_thread::sleep_for(50ms);

    int failures = 0;
    for (int i = 0; i < 20; ++i) {
        auto h = ret43_hook::create(target.as<int()>(), &seven);
        if (!h || target.as<int()>()() != 7) {
            ++failures;
            continue;
        }
        h->reset();
    }
    flag = 1;
    worker.join();

    CHECK(failures == 0);
    // N, Z, C, V, Q and GE as set; the rest of the APSR reads as zero or unknown.
    CHECK((out[0] & 0xF80F'0000U) == 0xA805'0000U);
    for (std::size_t i = 1; i < 11; ++i) {
        CAPTURE(i + 2);
        CHECK(out.at(i) == (0xA5A5'0000U | static_cast<std::uint32_t>(((i + 2) << 8) | (i + 2))));
    }
    CHECK(out[11] == 0xA5A5'0E0EU);
}
#endif

#if defined(SHNG_ARCH_ARM32) && defined(SHNG_TEST_INTERNALS)
// The A32 return stub in src/policy/freebsd/signal_stop.cpp.
extern "C" void shng_freebsd_thumb_resume();

TEST_CASE("signal_stop handler sees a Thumb thread still on the return stub where it is",
          "[threads]") {
    namespace fz                    = shng::detail::freeze;
    constexpr std::uint32_t k_t     = 1U << 5;
    constexpr std::uint32_t k_flags = 0xA805'0010U; // N, C, Q, GE 0101, user mode
    const auto              stub    = reinterpret_cast<__greg_t>(&shng_freebsd_thumb_resume);

    // A context prepare_return() left for a thread at 0x1000, which took the next freeze's
    // signal before running the stub.
    std::array<std::uint32_t, 4> stack {0, 0, 0x1001, 0};
    const auto                   slot = reinterpret_cast<__greg_t>(&stack[2]);
    ucontext_t                   uc {};
    auto                        &gr = uc.uc_mcontext.__gregs;
    gr[_REG_PC]                     = stub;
    gr[_REG_SP]                     = slot;
    gr[_REG_CPSR]                   = k_flags;

    fz::unwind_return(uc);
    CHECK(gr[_REG_PC] == 0x1000);
    CHECK(gr[_REG_SP] == slot + 4);
    CHECK(gr[_REG_CPSR] == (k_flags | k_t));
    CHECK(fz::ip(uc) == 0x1000);

    // The remap moves it, and the return goes through the stub again, with the new address.
    fz::set_ip(uc, 0x2000);
    fz::prepare_return(uc);
    CHECK(gr[_REG_PC] == stub);
    CHECK(gr[_REG_SP] == slot);
    CHECK(gr[_REG_CPSR] == k_flags);
    CHECK(stack[2] == 0x2001);

    // Contexts not on the stub are left alone: A32 code elsewhere, and Thumb code.
    ucontext_t a32 {};
    a32.uc_mcontext.__gregs[_REG_PC]   = 0x3000;
    a32.uc_mcontext.__gregs[_REG_SP]   = slot;
    a32.uc_mcontext.__gregs[_REG_CPSR] = k_flags;
    fz::unwind_return(a32);
    CHECK(a32.uc_mcontext.__gregs[_REG_PC] == 0x3000);
    CHECK(a32.uc_mcontext.__gregs[_REG_SP] == slot);
    ucontext_t thumb                     = a32;
    thumb.uc_mcontext.__gregs[_REG_CPSR] = k_flags | k_t;
    fz::unwind_return(thumb);
    CHECK(thumb.uc_mcontext.__gregs[_REG_PC] == 0x3000);
    CHECK(thumb.uc_mcontext.__gregs[_REG_CPSR] == (k_flags | k_t));

    // A Thumb context inside an IT block is never rerouted.
    ucontext_t in_it                     = thumb;
    in_it.uc_mcontext.__gregs[_REG_CPSR] = k_flags | k_t | (1U << 10);
    fz::prepare_return(in_it);
    CHECK(in_it.uc_mcontext.__gregs[_REG_PC] == 0x3000);
    CHECK(in_it.uc_mcontext.__gregs[_REG_SP] == slot);
}

TEST_CASE("signal_stop moves a Thumb thread through back-to-back freezes", "[threads]") {
    // create() moves the worker into the trampoline and reset() moves it back right away, so a
    // freeze can find it still on the return stub of the one before.
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);
    auto *const target = short_code_entry<spin_fn>(code.address());

    volatile std::uint8_t flag {0};
    std::atomic<bool>     entered {false};
    std::atomic<int>      result {0};
    std::thread           worker([&] {
        entered.store(true);
        result.store(call_spin(target, &flag));
    });
    wait_for([&] { return entered.load(); });
    std::this_thread::sleep_for(50ms);

    int failures = 0;
    for (int i = 0; i < 50; ++i) {
        auto h = hook_t::create(target, &spin_seven);
        if (!h) {
            ++failures;
            continue;
        }
        h->reset();
    }
    flag = 1;
    worker.join();

    CHECK(failures == 0);
    // 42 only if every remap found the worker and it left the loop in the original code.
    CHECK(result.load() == 42);
}
#endif

struct flags_memory {
    static inline std::atomic<int> sa_flags {-1};
    static inline std::atomic<int> sig {0};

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
        struct sigaction cur {};
        if (sigaction(sig.load(), nullptr, &cur) == 0) {
            sa_flags.store(cur.sa_flags);
        }
        return memory::posix_mprotect::write(address, bytes);
    }
};

TEST_CASE("signal_stop takes the stop signal on the alternate stack", "[threads]") {
    using flags_hook = inline_hook<int(), with_memory<stop_policies, flags_memory>>;
    auto code        = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    const int sig = stop_signal();
    REQUIRE(sig != 0);
    flags_memory::sig.store(sig);
    flags_memory::sa_flags.store(-1);
    auto h = flags_hook::create(code.as<int()>(), &seven);
    REQUIRE(h.has_value());

    const int flags = flags_memory::sa_flags.load();
    REQUIRE(flags != -1);
    CHECK((flags & SA_ONSTACK) != 0);
    CHECK((flags & SA_SIGINFO) != 0);
}

TEST_CASE("signal_stop fails a freeze that would move a thread inside a handler on its alternate "
          "stack",
          "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);
    auto      *target = short_code_entry<spin_fn>(code.address());
    const auto before = bytes_at(code.address(), k_spin.size());

    handler_thread nested {handler_entry::altstack};
    REQUIRE(nested.inside());

    options o;
    // The absolute form on ARM64 clobbers x16, which k_spin leaves dead.
    o.allow_scratch_clobber = true;
    o.freeze_timeout_ms     = 300 * time_scale();
    const auto refused      = hook_t::create(target, &spin_seven, o);
    INFO(test::describe(refused));
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_spin.size()) == before);

    nested.release();
    const auto h = hook_t::create(target, &spin_seven, o);
    INFO(test::describe(h));
    CHECK(h.has_value());
}

TEST_CASE("signal_stop with no maps ignores a thread on its alternate stack", "[threads]") {
    const handler_thread nested {handler_entry::altstack};
    REQUIRE(nested.inside());

    options o;
    o.freeze_timeout_ms = 300 * time_scale();
    bool       ran      = false;
    const auto frozen   = threads::freebsd_signal_stop<>::run_frozen<memory::posix_mprotect>(
        {},
        [&ran]() -> std::expected<void, error> {
            ran = true;
            return {};
        },
        o);
    INFO(test::describe(frozen));
    CHECK(frozen.has_value());
    CHECK(ran);
}

TEST_CASE("signal_stop fails a freeze that would move a thread inside a fault handler",
          "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_spin.size());

    const handler_thread nested {handler_entry::fault};
    REQUIRE(nested.inside());

    options o;
    o.allow_scratch_clobber = true;
    o.freeze_timeout_ms     = 300 * time_scale();
    const auto refused = hook_t::create(short_code_entry<spin_fn>(code.address()), &spin_seven, o);
    INFO(test::describe(refused));
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_spin.size()) == before);
}

TEST_CASE("signal_stop stops threads that are being created", "[threads]") {
    using marking_hook = inline_hook<int(), with_memory<stop_policies, marking_memory>>;
    auto code          = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto r =
        hook_while_creating<marking_hook>(reinterpret_cast<void *>(code.address()), 200, o);

    INFO("first error " << test::describe(r.first_error));
    CAPTURE(r.ran_during_write,
            r.wrong,
            r.create_errors,
            r.disable_errors,
            r.create_timeouts,
            r.disable_timeouts,
            r.created);
    CHECK(r.ran_during_write == 0);
    CHECK(r.wrong == 0);
    CHECK(r.create_errors == 0);
    CHECK(r.disable_errors == 0);
    CHECK(r.create_timeouts == 0);
    CHECK(r.disable_timeouts == 0);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop waits for a thread inside posix_spawn", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    fifo_spawn spawner(
        []() -> pid_t {
            long tid = 0;
            thr_self(&tid);
            return static_cast<pid_t>(tid);
        },
        50);
    REQUIRE(spawner.ready());
    // The spawning thread waits for its child, which blocks opening the FIFO before it execs.
    std::string wmesg;
    for (int i = 0; i < 5000 * time_scale() && !sleeps_on(spawner.tid(), "ppwait"); ++i) {
        std::this_thread::sleep_for(1ms);
    }
    if (const auto r = thread_record(spawner.tid())) {
        wmesg = r->ki_wmesg;
    }
    INFO("wait channel " << wmesg);
    REQUIRE(sleeps_on(spawner.tid(), "ppwait"));

    options o;
    o.freeze_timeout_ms = 2000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    spawner.release();
    auto       h       = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const bool hooked  = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }

    INFO("first error " << test::describe(h));
    CHECK(hooked);
    // The freeze waited for the spawn to end instead of going on without the thread.
    CHECK(elapsed >= 50ms);
    CHECK(spawner.finish());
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
    CHECK(elapsed < 30s * time_scale());
}

#ifdef SHNG_TEST_INTERNALS
TEST_CASE("signal_stop sample tells a libc-internal block from an application block", "[threads]") {
    namespace fz           = shng::detail::freeze;
    const int          sig = SIGRTMIN;
    const sigset_t     rt  = rt_set();
    std::array<int, 2> fds {-1, -1};
    REQUIRE(::pipe2(fds.data(), O_CLOEXEC) == 0);
    const fd_guard read_end {fds.at(0)};

    std::atomic<pid_t> free_tid {0};
    std::atomic<pid_t> app_tid {0};
    std::atomic<pid_t> sleep_tid {0};
    std::atomic<pid_t> raw_tid {0};
    spin_workers       workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        free_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        pthread_sigmask(SIG_BLOCK, &rt, nullptr);
        app_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> & /*stop*/) -> void {
        pthread_sigmask(SIG_BLOCK, &rt, nullptr);
        sleep_tid.store(current_tid());
        char c = 0;
        while (::read(fds.at(0), &c, 1) < 0 && errno == EINTR) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        // Past libthr, which keeps SIGTHR out of every mask it is given.
        sigset_t all;
        sigfillset(&all);
        syscall(SYS_sigprocmask, SIG_BLOCK, &all, nullptr);
        raw_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    // Closed first on the way out, so the sleeper reads end of file and can be joined.
    const fd_guard write_end {fds.at(1)};
    wait_for([&] -> bool {
        return free_tid.load() != 0 && app_tid.load() != 0 && sleep_tid.load() != 0 &&
               raw_tid.load() != 0;
    });
    pid_t gone = 0;
    std::thread([&] -> void { gone = current_tid(); }).join();

    const held_listing listing;
    REQUIRE(listing.ok());
    // A fresh snapshot for every reading.
    const auto sample = [&](pid_t tid) -> fz::thread_sample {
        fz::begin_pass();
        return fz::sample(tid, sig);
    };

    const auto free_s = sample(free_tid.load());
    CHECK(free_s.valid);
    CHECK(!free_s.blocked);
    CHECK(!free_s.worker);

    const auto app_1 = sample(app_tid.load());
    std::this_thread::sleep_for(20ms);
    const auto app_2 = sample(app_tid.load());
    CHECK(app_1.valid);
    CHECK(app_2.valid);
    CHECK(app_2.blocked);
    CHECK(!app_2.internal);
    CHECK(!app_2.asleep);
    CHECK(app_2.cpu_ns > app_1.cpu_ns);

    for (int i = 0; i < 5000 && !sample(sleep_tid.load()).asleep; ++i) {
        std::this_thread::sleep_for(1ms);
    }
    const auto sleep_1 = sample(sleep_tid.load());
    std::this_thread::sleep_for(20ms);
    const auto sleep_2 = sample(sleep_tid.load());
    CHECK(sleep_1.valid);
    CHECK(sleep_2.blocked);
    CHECK(!sleep_2.internal);
    CHECK(sleep_1.asleep);
    CHECK(sleep_2.asleep);
    CHECK(sleep_2.cpu_ns == sleep_1.cpu_ns);

    const auto raw_s = sample(raw_tid.load());
    CHECK(raw_s.valid);
    CHECK(raw_s.blocked);
    CHECK(raw_s.internal);

    CHECK(!sample(gone).valid);
}
#endif

TEST_CASE("signal_stop waits for a thread inside a libc-internal block", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    std::atomic<bool> blocked {false};
    std::atomic<bool> unblock {false};
    std::atomic<bool> unblocked {false};
    spin_workers      workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        // Past libthr, which keeps SIGTHR out of every mask it is given.
        sigset_t all;
        sigfillset(&all);
        sigset_t old;
        sigemptyset(&old);
        syscall(SYS_sigprocmask, SIG_BLOCK, &all, &old);
        blocked.store(true);
        while (!unblock.load(std::memory_order_relaxed) && !stop.load(std::memory_order_relaxed)) {
        }
        syscall(SYS_sigprocmask, SIG_SETMASK, &old, nullptr);
        unblocked.store(true);
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    wait_for([&] -> bool { return blocked.load(); });

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms = timeout_ms;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    // The deadline is counted in whole milliseconds.
    CHECK(elapsed >= std::chrono::milliseconds {timeout_ms - 1});
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);

    unblock.store(true);
    wait_for([&] -> bool { return unblocked.load(); });
    o.freeze_timeout_ms = 1000 * time_scale();
    auto again          = ret43_hook::create(code.as<int()>(), &seven, o);
    INFO("error " << (again ? 0 : static_cast<int>(again.error().code)));
    CHECK((again.has_value() && code.as<int()>()() == 7));
    if (again) {
        again->reset();
    }
    workers.stop();
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop waits for a blocked thread in an uninterruptible sleep", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    stalled_thread stalled {true};

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms = timeout_ms;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    CHECK(stalled.release());

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    // The deadline is counted in whole milliseconds.
    CHECK(elapsed >= std::chrono::milliseconds {timeout_ms - 1});
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop goes on without a sleeping thread that blocks the signal", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    std::array<int, 2> fds {-1, -1};
    REQUIRE(::pipe2(fds.data(), O_CLOEXEC) == 0);
    const fd_guard read_end {fds.at(0)};

    std::atomic<pid_t> tid {0};
    spin_workers       workers;
    workers.spawn(1, [&](const std::atomic<bool> & /*stop*/) -> void {
        const sigset_t set = rt_set();
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        tid.store(current_tid());
        char c = 0;
        while (::read(fds.at(0), &c, 1) < 0 && errno == EINTR) {
        }
    });
    // Closed first on the way out, so the sleeper reads end of file and can be joined.
    const fd_guard write_end {fds.at(1)};
    wait_for([&] -> bool { return tid.load() != 0; });
    for (int i = 0; i < 5000 && !sleeps_on(tid.load(), "piperd"); ++i) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(sleeps_on(tid.load(), "piperd"));

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(hooked);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop goes on without a thread that keeps the signal blocked", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    std::atomic<bool>          blocked {false};
    std::atomic<std::uint64_t> spins {0};
    spin_workers               workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) {
        const sigset_t set = rt_set();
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
    o.freeze_timeout_ms = 1000 * time_scale();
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
    // The freeze left the thread once it had used the CPU threshold, not at the freeze timeout.
    CHECK(elapsed < 500ms * time_scale());
    CHECK(still_spinning);
    CHECK(code.as<int()>()() == 43);
}

namespace {
    /// Runs `body` in a forked child `runs` times; each child must exit 0.
    template<class Body>
    void in_children(int runs, Body body) {
        for (int run = 0; run < runs; ++run) {
            const pid_t child = fork();
            REQUIRE(child >= 0);
            if (child == 0) {
                body();
            }
            const int status = wait_child(child);
            INFO("run " << run << " child status " << status);
            REQUIRE(status != -1);
            REQUIRE(WIFEXITED(status));
            CHECK(WEXITSTATUS(status) == 0);
        }
    }

    /// Options for the late-signal cases. The absolute form on ARM64 clobbers x16, which k_spin
    /// leaves dead. RV64 ignores it.
    auto late_options() -> options {
        options o;
        o.allow_scratch_clobber = true;
        o.freeze_timeout_ms     = 1000 * time_scale();
        return o;
    }

    using spin_hook = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
} // namespace

TEST_CASE("signal_stop moves a thread that took the signal after the freeze", "[threads]") {
    // The signal interrupts the worker at a mapped address only when it lands past the loop's
    // first instruction, so the child runs several times.
    in_children(5, [] { late_signal_child<spin_hook>(late_options(), &current_tid); });
}

#ifdef SHNG_TEST_INTERNALS
// join_memory recognises the parked thread with the freeze's own sample().
TEST_CASE("signal_stop parks a thread that takes its late signal during the next freeze",
          "[threads]") {
    using join_hook =
        inline_hook<spin_fn, with_memory<with_patch<stop_policies, spin_patch>, join_memory>>;
    in_children(3, [] { late_join_child<join_hook>(late_options(), &current_tid); });
}
#endif

TEST_CASE("signal_stop moves a late thread through every freeze kept since it was left",
          "[threads]") {
    in_children(3, [] { late_composition_child<spin_hook>(late_options(), &current_tid); });
}

namespace {
    using fork_hook = inline_hook<int(), with_memory<stop_policies, fork_memory>>;
} // namespace

TEST_CASE("signal_stop gives back the signal it holds in a child forked mid-freeze", "[threads]") {
    in_children(1,
                [] { fork_mid_freeze_child<fork_hook>(late_options(), &stop_signal_given_back); });
}

TEST_CASE("signal_stop leaves the freeze lock free in a child forked mid-freeze", "[threads]") {
    in_children(1, [] {
        fork_mid_freeze_child<fork_hook>(late_options(), &first_freeze_succeeds<ret43_hook>);
    });
}

namespace {
    /// A thread that blocks every real-time signal for good and sleeps on a pipe. drain() has it
    /// take every queued real-time signal with sigtimedwait; wake() ends it.
    class blocked_sleeper {
      public:
        blocked_sleeper() {
            REQUIRE(::pipe2(fds_.data(), O_CLOEXEC) == 0);
            thread_ = std::thread([this]() -> void { run(); });
            wait_for([&]() -> bool { return tid_.load() != 0; });
            for (int i = 0; i < 5000 && !sleeps_on(tid_.load(), "piperd"); ++i) {
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(sleeps_on(tid_.load(), "piperd"));
        }
        blocked_sleeper(const blocked_sleeper &)                     = delete;
        auto operator=(const blocked_sleeper &) -> blocked_sleeper & = delete;
        blocked_sleeper(blocked_sleeper &&)                          = delete;
        auto operator=(blocked_sleeper &&) -> blocked_sleeper &      = delete;
        ~blocked_sleeper() {
            wake();
            ::close(fds_.at(0));
            ::close(fds_.at(1));
        }

        /// How many instances of a freeze's signal the thread had queued, which it takes with
        /// sigtimedwait; it keeps the signals blocked and sleeps again.
        auto drain() -> int {
            drained_.store(-1);
            command('d');
            for (int i = 0; i < 5000 && drained_.load() < 0; ++i) {
                std::this_thread::sleep_for(1ms);
            }
            return drained_.load();
        }

        /// Lets the thread end and joins it.
        void wake() {
            if (thread_.joinable()) {
                command('q');
                thread_.join();
            }
        }

      private:
        void command(char c) { [[maybe_unused]] const ssize_t sent = ::write(fds_.at(1), &c, 1); }

        void run() {
            const sigset_t set = rt_set();
            pthread_sigmask(SIG_BLOCK, &set, nullptr);
            tid_.store(current_tid());
            for (;;) {
                char       c = 0;
                const auto n = ::read(fds_.at(0), &c, 1);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n != 1 || c != 'd') {
                    return;
                }
                int       count = 0;
                siginfo_t info {};
                timespec  none {};
                while (sigtimedwait(&set, &info, &none) > 0) {
                    count += static_cast<int>(info.si_code == SI_QUEUE && info.si_pid == getpid());
                }
                drained_.store(count);
            }
        }

        std::array<int, 2> fds_ {-1, -1};
        std::atomic<pid_t> tid_ {0};
        std::atomic<int>   drained_ {0};
        std::thread        thread_;
    };
} // namespace

TEST_CASE("signal_stop does not queue a second signal to a thread that still holds one",
          "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    // Three freezes with maps, each of which goes on without the sleeper and keeps its maps for
    // it. A second instance would make it take the second freeze's maps twice.
    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    const auto off = h->disable();
    INFO("disable " << test::describe(off));
    REQUIRE(off.has_value());
    const auto on = h->enable();
    INFO("enable " << test::describe(on));
    REQUIRE(on.has_value());
    const int held = sleeper.drain();
    h->reset();

    CHECK(held == 1);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop gives the signal back once no thread holds a late one", "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    // The sleeper was left behind with the signal queued, so the handler stays.
    struct sigaction kept {};
    REQUIRE(sigaction(sig, nullptr, &kept) == 0);
    CHECK((kept.sa_flags & SA_SIGINFO) != 0);
    h->reset();

    sleeper.wake();
    auto again = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(again.has_value());
    again->reset();

    struct sigaction now {};
    REQUIRE(sigaction(sig, nullptr, &now) == 0);
    CHECK((now.sa_flags & SA_SIGINFO) == 0);
    CHECK(now.sa_handler == SIG_DFL);
}

TEST_CASE("signal_stop gives the signal back once a thread took its signal in sigtimedwait",
          "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    h->reset();
    struct sigaction kept {};
    REQUIRE(sigaction(sig, nullptr, &kept) == 0);
    REQUIRE((kept.sa_flags & SA_SIGINFO) != 0);
    CHECK(sleeper.drain() == 1);

    // The sleeper holds nothing now and still blocks the signal, so the next freeze drops what
    // was kept for it. With no maps, that freeze keeps nothing of its own.
    const auto frozen = threads::freebsd_signal_stop<>::run_frozen<memory::posix_mprotect>(
        {},
        []() -> std::expected<void, error> { return {}; },
        o);
    REQUIRE(frozen.has_value());

    struct sigaction now {};
    REQUIRE(sigaction(sig, nullptr, &now) == 0);
    CHECK((now.sa_flags & SA_SIGINFO) == 0);
    CHECK(now.sa_handler == SIG_DFL);
}

TEST_CASE("signal_stop retries when a thread takes the signal and then blocks it", "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    // The first pass finds the waiter not blocking the signal, then its sigwaitinfo takes the
    // signal, and it never reaches the handler. Only a fresh pass, which finds it blocking the
    // signal, can go on without it.
    sigwait_thread waiter(sig, &current_tid);
    wait_for([&]() -> bool {
        const auto r = thread_record(waiter.tid());
        return r && sigismember(&r->ki_sigmask, sig) == 0;
    });

    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    waiter.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(waiter.taken() == 1);
    CHECK(hooked);
    // A retry costs settle graces and a back-off, not the freeze timeout.
    CHECK(elapsed < 500ms * time_scale());
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop freezes more threads than the kernel queues signals for", "[threads]") {
    // A thread-directed sigqueue fails with EAGAIN once this many queued signals of the process
    // are pending.
    int         limit = 0;
    std::size_t size  = sizeof(limit);
    REQUIRE(sysctlbyname("kern.sigqueue.max_pending_per_proc", &limit, &size, nullptr, 0) == 0);
    if (limit > 1024) {
        SKIP("kern.sigqueue.max_pending_per_proc is " << limit);
    }
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    // Every worker has the signal blocked when it is sent it, so it stays queued until the
    // worker unblocks it at unblock_at, 50 ms after the install starts. A worker the freeze
    // parked takes the signal on unblocking and returns from it only after the write; one the
    // freeze missed keeps sampling g_writing through the write, until done is set after the
    // install, and counts a run during it.
    using marking_hook = inline_hook<int(), with_memory<stop_policies, marking_memory>>;
    const auto                count = static_cast<std::size_t>(limit) + 64;
    std::atomic<std::size_t>  blocked {0};
    std::atomic<std::int64_t> unblock_at {0};
    std::atomic<std::size_t>  ran_during_write {0};
    std::atomic<bool>         done {false};
    spin_workers              workers;
    // Releases the workers on every exit, so the destructor of workers can join them.
    struct release_guard {
        std::atomic<std::int64_t> &unblock_at;
        std::atomic<bool>         &done;
        ~release_guard() {
            std::int64_t unset = 0;
            unblock_at.compare_exchange_strong(unset, 1);
            unblock_at.notify_all();
            done.store(true);
        }
    } release {unblock_at, done};
    workers.spawn(count, [&](const std::atomic<bool> &stop) {
        const sigset_t set = rt_set();
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        blocked.fetch_add(1);
        unblock_at.wait(0);
        using clock = std::chrono::steady_clock;
        std::this_thread::sleep_until(clock::time_point(clock::duration(unblock_at.load())));
        if (stop.load(std::memory_order_relaxed)) {
            return;
        }
        pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
        while (!done.load()) {
            if (g_writing.load()) {
                ran_during_write.fetch_add(1);
            }
        }
        stop.wait(false);
    });
    wait_for([&] { return blocked.load() == count; });

    options o;
    o.freeze_timeout_ms = 5000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    unblock_at.store((start + 50ms).time_since_epoch().count());
    unblock_at.notify_all();
    auto       h       = marking_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    done.store(true);
    const bool hooked = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    workers.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)) << " os "
                  << (h ? 0U : h.error().os_code));
    CHECK(hooked);
    // The sends waited for the workers to unblock and take their signals, not for the timeout.
    CHECK(elapsed >= 50ms);
    CHECK(ran_during_write.load() == 0);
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
    CHECK(elapsed < 2s * time_scale());
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop freeze failure is not retried with the next form", "[threads]") {
    auto short_code = test::make_code(k_short43);
    auto long_code  = test::make_code(k_ret43);
    REQUIRE(short_code.address() != 0);
    REQUIRE(long_code.address() != 0);

    stalled_thread stalled;

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms     = timeout_ms;
    o.allow_scratch_clobber = true;
    const auto short_hook =
        retry_hook::create(short_code_entry<int()>(short_code.address()), &seven, o);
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
    CHECK(short_code_entry<int()>(short_code.address())() == 43);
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
        inline_hook<int(), with_threads<default_policies, threads::freebsd_signal_stop<1000>>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    auto h = far_hook::create(code.as<int()>(), &seven);

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
}

namespace {
    std::atomic<std::uint64_t> g_child_spins {0};

    void *spin_forever(void * /*arg*/) {
        for (;;) {
            g_child_spins.fetch_add(1, std::memory_order_relaxed);
        }
    }
} // namespace

TEST_CASE("signal_stop in a forked child", "[threads]") {
    // The parent has other threads running when it forks; the child has only the forking one
    // until it starts its own.
    std::atomic<std::uint64_t> calls {0};
    spin_workers               workers;
    workers.spawn(2, [&](const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return calls.load() >= 1000; });

    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        pthread_t spinner {};
        if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0) {
            _exit(4);
        }
        while (g_child_spins.load() < 1000) {
        }
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        auto h = inline_hook<int()>::create(code.as<int()>(), &seven);
        if (!h || code.as<int()>()() != 7) {
            _exit(1);
        }
        if (!h->disable() || code.as<int()>()() != 43) {
            _exit(2);
        }
        _exit(0);
    }
    const int status = wait_child(child);
    workers.stop();
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

namespace {
    std::atomic<bool> g_installer_ready {false};
    std::atomic<bool> g_cancel_pending {false};
    std::atomic<bool> g_installed {false};
    std::uintptr_t    g_cancel_target = 0;

    /// Enables cancellation in prepare(), which runs right before the freeze and after the
    /// hook's analysis, so the pending cancel can only act inside the freeze or after it.
    struct cancel_enabling_memory : default_policies::memory {
        static void prepare() {
            default_policies::memory::prepare();
            int old = 0;
            pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old);
        }
    };

    using cancel_hook = inline_hook<int(), with_memory<default_policies, cancel_enabling_memory>>;

    std::optional<cancel_hook> g_cancel_hook;

    /// Creates a hook with a cancellation pending but disabled until the policy's prepare(),
    /// then reaches a cancellation point where the cancel must land.
    void *install_with_pending_cancel(void * /*arg*/) {
        int old = 0;
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
        g_installer_ready.store(true);
        while (!g_cancel_pending.load()) {
            usleep(100);
        }
        auto h = cancel_hook::create(reinterpret_cast<int (*)()>(g_cancel_target), &seven);
        if (h) {
            g_cancel_hook.emplace(std::move(*h));
            g_installed.store(true);
        }
        pthread_testcancel();
        return nullptr;
    }

    template<class Pred>
    auto child_wait(Pred pred) -> bool {
        for (int i = 0; i < 5000 && !pred(); ++i) {
            usleep(1000);
        }
        return pred();
    }
} // namespace

TEST_CASE("signal_stop finishes a freeze its thread is cancelled in", "[threads]") {
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        g_cancel_target = code.address();
        pthread_t spinner {};
        pthread_t installer {};
        if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0 ||
            pthread_create(&installer, nullptr, &install_with_pending_cancel, nullptr) != 0) {
            _exit(4);
        }
        if (!child_wait([] { return g_installer_ready.load(); })) {
            _exit(5);
        }
        pthread_cancel(installer);
        g_cancel_pending.store(true);
        void *ret = nullptr;
        pthread_join(installer, &ret);
        if (ret != PTHREAD_CANCELED) {
            _exit(6);
        }
        if (!g_installed.load()) {
            _exit(7);
        }
        const auto before = g_child_spins.load();
        if (!child_wait([&] { return g_child_spins.load() > before; })) {
            _exit(8);
        }
        g_cancel_hook.reset();
        auto h = inline_hook<int()>::create(code.as<int()>(), &seven);
        if (!h || code.as<int()>()() != 7) {
            _exit(9);
        }
        if (!h->disable() || code.as<int()>()() != 43) {
            _exit(10);
        }
        _exit(0);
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

    // Holds the freeze lock on another thread; gives it up after 3 s (scaled) at the latest, so an
    // install that ignores the timeout fails the checks below instead of hanging.
    std::atomic<bool> held {false};
    std::atomic<bool> release {false};
    std::thread       holder([&] {
        detail::freeze_lock_acquire();
        held.store(true);
        const auto give_up = std::chrono::steady_clock::now() + 3s * time_scale();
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
    CHECK(elapsed < 1s * time_scale());
    CHECK(std::memcmp(reinterpret_cast<const void *>(code.address()),
                      k_ret43.data(),
                      k_ret43.size()) == 0);
    CHECK(target() == 43);
}
