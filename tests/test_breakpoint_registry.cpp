#include <shng/config.hpp>

#if ((defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD) || defined(SHNG_OS_WINDOWS)) && \
     (defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64))) ||                              \
    ((defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)) &&                             \
     (defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)))

#    include <cinttypes>
#    include <csignal>
#    include <cstddef>
#    include <cstdint>
#    include <cstdio>
#    include <cstdlib>
#    include <cstring>

#    include <algorithm>
#    include <array>
#    include <atomic>
#    include <chrono>
#    include <expected>
#    include <memory>
#    include <optional>
#    include <span>
#    include <thread>
#    include <type_traits>

#    ifdef SHNG_OS_WINDOWS
#        include <windows.h>
#    elifdef SHNG_OS_FREEBSD
#        include <pthread.h>
#        include <sys/types.h>
// sys/types.h first: sys/thr.h needs its types.
#        include <sys/thr.h>
#        include <unistd.h>
#    else
#        include <pthread.h>
#        include <sys/syscall.h>
#        include <unistd.h>
#    endif
#    ifndef SHNG_OS_WINDOWS
#        include <cerrno>

#        include <sys/mman.h>
#        include <sys/wait.h>
#    endif

#    include <catch2/catch_test_macros.hpp>

#    include <shng/context.hpp>
#    include <shng/detail/breakpoint.hpp>
#    include <shng/detail/freeze_lock.hpp>
#    include <shng/error.hpp>
#    include <shng/mid_hook.hpp>
#    include <shng/options.hpp>
#    include <shng/os.hpp>
#    include <shng/policy/threads.hpp>

#    include "engine/breakpoint_registry.hpp"
#    ifdef SHNG_OS_WINDOWS
#        include "os/windows/breakpoint_dr.hpp"
#        include "os/windows/breakpoint_veh.hpp"
#        include "os/windows/teb.hpp"
#    else
#        include "os/posix/breakpoint_signal.hpp"
#        include "os/posix/peek.hpp"
#        include "policy/posix/signal_freeze.hpp"
#    endif
#    include "support/code_buffer.hpp"
#    include "support/time_scale.hpp"

namespace {
    using namespace shng::detail;

    auto own_tid() -> std::uint32_t {
#    ifdef SHNG_OS_WINDOWS
        return static_cast<std::uint32_t>(GetCurrentThreadId());
#    elifdef SHNG_OS_FREEBSD
        long id = 0; // NOLINT(google-runtime-int): thr_self takes a long.
        thr_self(&id);
        return static_cast<std::uint32_t>(id);
#    else
        return static_cast<std::uint32_t>(syscall(SYS_gettid));
#    endif
    }

    /// settle() with `timeout_ms` to answer in. The record's slot matters only to a thread
    /// that is in it.
    auto settle(const bp::record    &r,
                std::uint32_t        timeout_ms,
                const bp::slot_exit &slot   = {},
                int                  offset = 0) -> bool {
        return settle(r, slot, offset, shng::options {.freeze_timeout_ms = timeout_ms});
    }

#    ifndef SHNG_OS_WINDOWS
    /// Blocks every signal on the calling thread for its lifetime, as the trap handler does
    /// before it marks the thread.
    class all_signals_blocked {
      public:
        all_signals_blocked() {
            sigset_t all;
            sigfillset(&all);
            pthread_sigmask(SIG_BLOCK, &all, &saved_);
        }
        all_signals_blocked(const all_signals_blocked &)                     = delete;
        auto operator=(const all_signals_blocked &) -> all_signals_blocked & = delete;
        all_signals_blocked(all_signals_blocked &&)                          = delete;
        auto operator=(all_signals_blocked &&) -> all_signals_blocked &      = delete;
        ~all_signals_blocked() { pthread_sigmask(SIG_SETMASK, &saved_, nullptr); }

      private:
        sigset_t saved_ {};
    };

    /// A thread that marks itself as leaving the handler toward `r`, the way the handler's
    /// tail does, and then does what the test tells it.
    struct leaving_thread {
        enum class step : std::uint8_t { start, spin_blocked, sleep_blocked, unblocked, done };

        explicit leaving_thread(bp::record &r)
            : thread {[this, &r] {
                  tid.store(own_tid());
                  {
                      const all_signals_blocked blocked;
                      bp::begin_exit(r);
                      at.store(step::spin_blocked);
                      // Runnable with every signal blocked: indistinguishable from the tail.
                      while (want.load() == step::spin_blocked) {
                      }
                      if (want.load() == step::done) {
                          // Exits with its signals still blocked.
                          return;
                      }
                      if (want.load() == step::sleep_blocked) {
                          at.store(step::sleep_blocked);
                          while (want.load() == step::sleep_blocked) {
                              std::this_thread::sleep_for(std::chrono::milliseconds {1});
                          }
                      }
                  }
                  at.store(step::unblocked);
                  while (want.load() != step::done) {
                      std::this_thread::sleep_for(std::chrono::milliseconds {1});
                  }
              }} {
            while (at.load() != step::spin_blocked) {
                std::this_thread::yield();
            }
        }

        void go(step next) {
            want.store(next);
            while (next != step::done && at.load() != next) {
                std::this_thread::yield();
            }
        }

        std::atomic<std::uint32_t> tid {0};
        std::atomic<step>          want {step::spin_blocked};
        std::atomic<step>          at {step::start};
        std::thread                thread;
    };

    using step = leaving_thread::step;

    /// How many real-time signals have an action other than SIG_DFL, and the lowest of them.
    struct claimed_signals {
        int count {};
        int lowest {};
    };

    auto claimed() -> claimed_signals {
        claimed_signals c {};
        for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
            struct sigaction sa {};
            if (sigaction(s, nullptr, &sa) == 0 &&
                ((sa.sa_flags & SA_SIGINFO) != 0 || sa.sa_handler != SIG_DFL)) {
                if (c.count++ == 0) {
                    c.lowest = s;
                }
            }
        }
        return c;
    }
#    endif

    /// Waits for `done`, for a long time: a loaded machine must not fail the test, and a
    /// thread that never gets there must not hang it.
    auto wait_for(const std::atomic<bool> &done,
                  std::chrono::seconds limit = std::chrono::seconds {20} * shng::test::time_scale())
        -> bool {
        const auto deadline = std::chrono::steady_clock::now() + limit;
        while (!done.load()) {
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        return true;
    }

#    ifdef SHNG_OS_WINDOWS
    /// Where `thread` is, from its context while it is suspended; 0 if that cannot be read.
    auto sampled_pc(HANDLE thread) -> std::uintptr_t {
        if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
            return 0;
        }
        CONTEXT ctx {};
        ctx.ContextFlags  = CONTEXT_CONTROL;
        std::uintptr_t pc = 0;
        if (GetThreadContext(thread, &ctx) != FALSE) {
#        ifdef SHNG_ARCH_X64
            pc = ctx.Rip;
#        else
            pc = ctx.Eip;
#        endif
        }
        ResumeThread(thread);
        return pc;
    }
#    else
    constinit std::atomic<std::uintptr_t> g_sampled_pc {0};
    constinit std::atomic<bool>           g_sampled {false};

    // NOLINTNEXTLINE(misc-const-correctness)
    void record_pc(int /*sig*/, siginfo_t * /*info*/, void *ctx) {
        g_sampled_pc.store(freeze::ip(*static_cast<const ucontext_t *>(ctx)));
        g_sampled.store(true);
    }

    /// Where `thread` is: the pc a SIGUSR1 interrupts it at, or 0 if it does not take the
    /// signal within 5 s. The signal's previous action is back afterwards.
    auto sampled_pc(pthread_t thread) -> std::uintptr_t {
        struct sigaction sa {};
        struct sigaction saved {};
        sa.sa_sigaction = &record_pc;
        sa.sa_flags     = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGUSR1, &sa, &saved) != 0) {
            return 0;
        }
        g_sampled.store(false);
        std::uintptr_t pc = 0;
        if (pthread_kill(thread, SIGUSR1) == 0 &&
            wait_for(g_sampled, std::chrono::seconds {5} * shng::test::time_scale())) {
            pc = g_sampled_pc.load();
        } else {
            // Ignoring the signal discards it if it is still pending, so the previous action
            // never sees it.
            struct sigaction ignore {};
            ignore.sa_handler = SIG_IGN;
            sigemptyset(&ignore.sa_mask);
            sigaction(SIGUSR1, &ignore, nullptr);
        }
        sigaction(SIGUSR1, &saved, nullptr);
        return pc;
    }
#    endif

    /// Ends the run with where a worker that never finished is: `pc`, its offsets from `slot`
    /// and `target`, and the four bytes now at `slot`. Joining the worker would hang.
    [[noreturn]] void
        stuck(const char *what, std::uintptr_t pc, std::uintptr_t slot, std::uintptr_t target) {
        std::array<std::uint8_t, 4> bytes {};
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
        std::memcpy(bytes.data(), reinterpret_cast<const void *>(slot), bytes.size());
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        std::fprintf(stderr,
                     "%s: the worker never finished; pc 0x%" PRIxPTR " (slot %+" PRIdPTR
                     ", target %+" PRIdPTR "), bytes at slot %02x %02x %02x %02x\n",
                     what,
                     pc,
                     static_cast<std::intptr_t>(pc - slot),
                     static_cast<std::intptr_t>(pc - target),
                     bytes.at(0),
                     bytes.at(1),
                     bytes.at(2),
                     bytes.at(3));
        std::_Exit(EXIT_FAILURE);
    }

#    if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
    /// 32-bit instruction words as the bytes the CPU fetches.
    template<std::size_t N>
    constexpr auto words(const std::array<std::uint32_t, N> &w) -> std::array<std::uint8_t, 4 * N> {
        std::array<std::uint8_t, 4 * N> out {};
        for (std::size_t i = 0; i < 4 * N; ++i) {
            out.at(i) = static_cast<std::uint8_t>(w.at(i / 4) >> (8 * (i % 4)));
        }
        return out;
    }
#    endif

#    ifdef SHNG_ARCH_ARM64
    constexpr std::uint32_t k_ret_word = 0xD65F'03C0U;
    constexpr std::uint32_t k_nop_word = 0xD503'201FU;

    /// nop; mov w0, #1; ret. The nop is where the trap goes.
    constexpr auto k_target = words<3>({k_nop_word, 0x5280'0020U, k_ret_word});
    /// b .; mov w0, #9; ret; mov w0, #7; ret. A slot a thread never leaves by itself, then
    /// where it ends up if the slot is taken away under it, then where the slot's map leads.
    constexpr auto k_slot =
        words<5>({0x1400'0000U, 0x5280'0120U, k_ret_word, 0x5280'00E0U, k_ret_word});
    constexpr std::size_t k_slot_size   = 4;
    constexpr std::size_t k_slot_mapped = 12;
    /// mov w0, #0; add w0, w0, #1; ret. Returns 1, or 0 if the add is skipped; the add is
    /// where the trap goes.
    constexpr auto        k_carry    = words<3>({0x5280'0000U, 0x1100'0400U, k_ret_word});
    constexpr std::size_t k_carry_at = 4;
    /// brk #0x5348, a breakpoint hook's trap.
    constexpr std::uint32_t k_int3 = 0xD42A'6900U;
    /// What turns the slot's `b .` into a fall-through.
    constexpr std::uint32_t k_unspin  = k_nop_word;
    constexpr std::size_t   k_spin_at = 0;
    /// b .
    constexpr std::uint32_t k_spin_word = 0x1400'0000U;
    /// mov w0, #9; ret
    constexpr auto k_return9 = words<2>({0x5280'0120U, k_ret_word});
#    elifdef SHNG_ARCH_RV64
    constexpr std::uint32_t k_ret_word = 0x0000'8067U;
    constexpr std::uint32_t k_nop_word = 0x0000'0013U;

    /// nop; li a0, 1; ret. The nop is where the trap goes.
    constexpr auto k_target = words<3>({k_nop_word, 0x0010'0513U, k_ret_word});
    /// j .; li a0, 9; ret; li a0, 7; ret. A slot a thread never leaves by itself, then where it
    /// ends up if the slot is taken away under it, then where the slot's map leads.
    constexpr auto k_slot =
        words<5>({0x0000'006FU, 0x0090'0513U, k_ret_word, 0x0070'0513U, k_ret_word});
    constexpr std::size_t k_slot_size   = 4;
    constexpr std::size_t k_slot_mapped = 12;
    /// li a0, 0; addi a0, a0, 1; ret. Returns 1, or 0 if the addi is skipped; the addi is
    /// where the trap goes.
    constexpr auto        k_carry    = words<3>({0x0000'0513U, 0x0015'0513U, k_ret_word});
    constexpr std::size_t k_carry_at = 4;
    /// ebreak, a breakpoint hook's trap.
    constexpr std::uint32_t k_int3 = 0x0010'0073U;
    /// What turns the slot's `j .` into a fall-through.
    constexpr std::uint32_t k_unspin  = k_nop_word;
    constexpr std::size_t   k_spin_at = 0;
    /// j .
    constexpr std::uint32_t k_spin_word = 0x0000'006FU;
    /// li a0, 9; ret
    constexpr auto k_return9 = words<2>({0x0090'0513U, k_ret_word});
#    elifdef SHNG_ARCH_ARM32
    // A32: the state the registry and the handler are tested in. The Thumb paths are tested
    // through the hooks.
    constexpr std::uint32_t k_ret_word = 0xE12F'FF1EU;
    constexpr std::uint32_t k_nop_word = 0xE320'F000U;

    /// nop; mov r0, #1; bx lr. The nop is where the trap goes.
    constexpr auto k_target = words<3>({k_nop_word, 0xE3A0'0001U, k_ret_word});
    /// b .; mov r0, #9; bx lr; mov r0, #7; bx lr. A slot a thread never leaves by itself, then
    /// where it ends up if the slot is taken away under it, then where the slot's map leads.
    constexpr auto k_slot =
        words<5>({0xEAFF'FFFEU, 0xE3A0'0009U, k_ret_word, 0xE3A0'0007U, k_ret_word});
    constexpr std::size_t k_slot_size   = 4;
    constexpr std::size_t k_slot_mapped = 12;
    /// mov r0, #0; add r0, r0, #1; bx lr. Returns 1, or 0 if the add is skipped; the add is
    /// where the trap goes.
    constexpr auto        k_carry    = words<3>({0xE3A0'0000U, 0xE280'0001U, k_ret_word});
    constexpr std::size_t k_carry_at = 4;
    /// udf #0x5348, a breakpoint hook's trap.
    constexpr std::uint32_t k_int3 = 0xE7F5'34F8U;
    /// What turns the slot's `b .` into a fall-through.
    constexpr std::uint32_t k_unspin  = k_nop_word;
    constexpr std::size_t   k_spin_at = 0;
#    else
    /// nop; mov eax, 1; ret. The nop is where the trap goes.
    constexpr std::array<std::uint8_t, 7> k_target {0x90, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    /// jmp $; mov eax, 9; ret; mov eax, 7; ret. A slot a thread never leaves by itself, then
    /// where it ends up if the slot is taken away under it, then where the slot's map leads.
    constexpr std::array<std::uint8_t, 14> k_slot {
        0xEB, 0xFE, 0xB8, 0x09, 0x00, 0x00, 0x00, 0xC3, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_slot_size   = 2;
    constexpr std::size_t k_slot_mapped = 8;
    /// clc; stc; mov eax, 0; adc eax, 0; ret. Returns 1, or 0 if the stc is skipped; the stc
    /// is where the trap goes.
    constexpr std::array<std::uint8_t, 11> k_carry {
        0xF8, 0xF9, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xD0, 0x00, 0xC3};
    constexpr std::size_t   k_carry_at = 1;
    constexpr std::uint32_t k_int3     = 0xCC;
    /// What turns the slot's `jmp $` into a jump to the next instruction, and where.
    constexpr std::uint32_t k_unspin  = 0x00;
    constexpr std::size_t   k_spin_at = 1;
#    endif

    void SHNG_MID_CC no_callback(shng::context & /*ctx*/, void * /*user*/) {}

    /// Writes one instruction's worth (x86: the low byte of `code`, otherwise the word)
    /// at `address`, as one store, and makes it visible to instruction fetch.
    void poke(std::uintptr_t address, std::uint32_t code) {
#    if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
        *reinterpret_cast<volatile std::uint32_t *>(address) = code;
        // Not __builtin___clear_cache: compiler-rt's __clear_cache aborts on FreeBSD RV64.
        shng::os::flush_icache(address, sizeof(code));
#    else
        *reinterpret_cast<volatile std::uint8_t *>(address) = static_cast<std::uint8_t>(code);
#    endif
    }

    /// The instruction (x86: the byte) at `at` in `code`, as poke() takes it.
    template<std::size_t N>
    auto code_at(const std::array<std::uint8_t, N> &code, std::size_t at) -> std::uint32_t {
#    if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
        return static_cast<std::uint32_t>(code.at(at)) |
               (static_cast<std::uint32_t>(code.at(at + 1)) << 8) |
               (static_cast<std::uint32_t>(code.at(at + 2)) << 16) |
               (static_cast<std::uint32_t>(code.at(at + 3)) << 24);
#    else
        return code.at(at);
#    endif
    }

    /// A hand-made hook over k_target whose slot is k_slot, and a thread that hits it: the
    /// real handler runs the callback and sends the thread into the slot, where it stays
    /// until something moves it.
    struct trapped_thread {
        trapped_thread()
            : target {shng::test::make_code(k_target)},
              slot {shng::test::make_code(k_slot)} {
            REQUIRE(target.address() != 0);
            REQUIRE(slot.address() != 0);
            REQUIRE(bp::ensure_handler().has_value());
            rec.fn           = &callback;
            rec.user         = this;
            rec.trap_address = target.address();
            rec.slot_entry   = slot.address();
            maps[0]          = {.from = slot.address(), .to = slot.address() + k_slot_mapped};
            REQUIRE(bp::publish(rec).has_value());
            // As enable() does.
            rec.trap_writes.fetch_add(1);
            rec.armed.store(true);
            poke(target.address(), k_int3);
            thread = std::thread {[this] {
                result.store(target.as<int()>()());
                done.store(true);
            }};
            REQUIRE(wait_for(in_callback));
        }
        trapped_thread(const trapped_thread &)                     = delete;
        auto operator=(const trapped_thread &) -> trapped_thread & = delete;
        trapped_thread(trapped_thread &&)                          = delete;
        auto operator=(trapped_thread &&) -> trapped_thread &      = delete;
        ~trapped_thread() {
            free_slot();
            thread.join();
            bp::retract(rec);
        }

        /// Waits in the callback. POSIX: with every signal blocked as in the handler's tail,
        /// so a probe sent meanwhile is taken straight from the handler's return.
        static void SHNG_MID_CC callback(shng::context & /*ctx*/, void *user) {
            auto &self = *static_cast<trapped_thread *>(user);
#    ifndef SHNG_OS_WINDOWS
            sigset_t all;
            sigfillset(&all);
            pthread_sigmask(SIG_BLOCK, &all, nullptr);
#    endif
            self.tid.store(own_tid());
            self.in_callback.store(true);
            while (!self.leave_callback.load()) {
            }
        }

        /// As disable() and the first half of reset() do: afterwards the thread is in the
        /// slot or on its way there.
        void retire() {
            poke(target.address(), code_at(k_target, 0));
            rec.armed.store(false);
            rec.trap_writes.fetch_add(1);
            leave_callback.store(true);
            bp::retract(rec);
            bp::wait_idle(rec);
        }

        /// What freeing the slot amounts to for a thread still in it: `jmp $` becomes a jump
        /// to the next instruction, and the thread returns 9.
        void free_slot() const { poke(slot.address() + k_spin_at, k_unspin); }

        [[nodiscard]] auto exit() const -> bp::slot_exit {
            return {.begin = slot.address(), .end = slot.address() + k_slot_size, .maps = maps};
        }

        shng::test::code_buffer              target;
        shng::test::code_buffer              slot;
        bp::record                           rec {};
        std::array<shng::threads::ip_map, 1> maps {};
        std::atomic<std::uint32_t>           tid {0};
        std::atomic<bool>                    in_callback {false};
        std::atomic<bool>                    leave_callback {false};
        std::atomic<int>                     result {0};
        std::atomic<bool>                    done {false};
        std::thread                          thread;
    };

    auto elapsed_ms(std::chrono::steady_clock::time_point since) -> long long {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - since)
            .count();
    }
} // namespace

#    ifndef SHNG_OS_WINDOWS
TEST_CASE("settle waits for a thread that is leaving the handler", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record     r {};
    leaving_thread t {r};

    // Marked, with every signal blocked, as on its way out of the handler: the probe cannot
    // reach it, so nothing shows that it has left.
    const auto start = std::chrono::steady_clock::now();
    CHECK_FALSE(settle(r, 50));
    CHECK(elapsed_ms(start) >= 50);
    // The mark survives a failed settle, so the next one asks again.
    CHECK_FALSE(settle(r, 1));

    // Its mask is back, as after the handler's return: it takes the probe and the mark goes.
    t.go(step::unblocked);
    CHECK(settle(r, 5000));

    // With the mark gone, a later settle has nobody to ask.
    t.go(step::done);
    t.thread.join();
    CHECK(settle(r, 1));
}

TEST_CASE("settle waits out a thread that keeps every signal blocked", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record     r {};
    leaving_thread t {r};
    // Asleep or running makes no difference: only the probe's answer counts.
    t.go(step::sleep_blocked);
    const auto start = std::chrono::steady_clock::now();
    CHECK_FALSE(settle(r, 50));
    CHECK(elapsed_ms(start) >= 50);

    t.go(step::unblocked);
    CHECK(settle(r, 5000));
    t.go(step::done);
    t.thread.join();
}

TEST_CASE("settle counts a thread that exited as gone", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record    r {};
    std::uint32_t tid = 0;
    {
        leaving_thread t {r};
        tid = t.tid.load();
        // It never takes a probe: it exits with its signals blocked and its mark in place.
        t.want.store(step::done);
        t.thread.join();
    }
    // Join returns a little before the kernel has finished with the thread; settle waits for
    // that.
    CHECK(settle(r, 5000));
    CHECK(bp::thread_gone(tid));
}

#    endif

TEST_CASE("settle refuses a record with an untracked thread", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record r {};
    CHECK(settle(r, 1));
    r.untracked.store(true);
    CHECK_FALSE(settle(r, 1000));
}

TEST_CASE("settle never waits for the calling thread", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record r {};
#    ifndef SHNG_OS_WINDOWS
    const all_signals_blocked blocked;
#    endif
    bp::begin_exit(r);
    const auto start = std::chrono::steady_clock::now();
    CHECK(settle(r, 2000));
    CHECK(elapsed_ms(start) < 1000);
}

#    ifndef SHNG_OS_WINDOWS
TEST_CASE("a probe the thread has yet to take when its mark goes is discarded without a wait",
          "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record        r {};
    std::atomic<bool> marked {false};
    std::atomic<bool> settled {false};
    std::atomic<bool> still_pending {true};
    const auto        rt_pending = [] {
        sigset_t pending;
        sigpending(&pending);
        for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
            if (sigismember(&pending, s) == 1) {
                return true;
            }
        }
        return false;
    };
    std::thread t {[&] {
        {
            const all_signals_blocked blocked;
            bp::begin_exit(r);
            marked.store(true);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
            while (!rt_pending() && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::yield();
            }
            // As its next callback entry would: the mark goes with the probe still pending.
            const auto self = bp::own_thread();
            REQUIRE(self.has_value());
            bp::clear_mark(self->index, r);
            // settle() has no thread to wait for any more and discards the probe at once.
            const auto wait_end = std::chrono::steady_clock::now() + std::chrono::seconds {20};
            while (!settled.load() && std::chrono::steady_clock::now() < wait_end) {
                std::this_thread::yield();
            }
            still_pending.store(rt_pending());
        }
    }};
    REQUIRE(wait_for(marked));
    const auto start = std::chrono::steady_clock::now();
    CHECK(settle(r, 20000));
    CHECK(elapsed_ms(start) < 1000 * shng::test::time_scale());
    settled.store(true);
    t.join();
    CHECK_FALSE(still_pending.load());
}

TEST_CASE("a probe still pending when settle gives up is discarded", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    const claimed_signals before = claimed();
    auto                  first  = std::make_unique<bp::record>();
    leaving_thread        t {*first};
    // The probe is queued and stays pending; the hook gives up and its record goes away.
    CHECK_FALSE(settle(*first, 20));
    first.reset();
    // The signal is back to its default action, which would end the process if the probe
    // were delivered now.
    CHECK(claimed().count == before.count);

    t.go(step::unblocked);
    t.go(step::done);
    t.thread.join();

    // Nothing is left of it for a record that reuses the address, or any other.
    bp::record second {};
    CHECK(settle(second, 1));
}

TEST_CASE("settle holds a probe signal from the freeze's range only while it waits",
          "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    constexpr int         k_offset = 3;
    const claimed_signals before   = claimed();
    bp::record            r {};
    leaving_thread        t {r};

    // Nobody but the caller to ask: no signal is taken at all.
    bp::record idle {};
    CHECK(settle(idle, 1000, {}, k_offset));
    CHECK(claimed().count == before.count);

    std::atomic<std::uint32_t> bystander_tid {0};
    std::atomic<bool>          stop {false};
    std::atomic<int>           loops {0};
    std::thread                bystander {[&] {
        bystander_tid.store(own_tid());
        while (!stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
            loops.fetch_add(1);
        }
    }};

    std::atomic<bool> settled {false};
    std::atomic<bool> returned {false};
    std::thread       settler {[&] {
        settled.store(settle(r, 60000, {}, k_offset));
        returned.store(true);
    }};
    // The marked thread does not answer yet, so the settle stays open: exactly one more
    // signal has an action, and it is from the range the offset leaves.
    claimed_signals during {};
    const auto      deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
    while (during.count == before.count && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
        during = claimed();
    }
    CHECK(during.count == before.count + 1);
    if (before.count == 0) {
        CHECK(during.lowest >= SIGRTMIN + k_offset);
    }
    CHECK_FALSE(returned.load());

    // A probe to a thread that marked nothing does nothing to it. The settle installs the
    // probe's action before it publishes the signal, so the first probes may find none yet.
    while (bystander_tid.load() == 0) {
        std::this_thread::yield();
    }
    bp::probe_result probe = bp::send_exit_probe(bystander_tid.load());
    while (probe == bp::probe_result::failed && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
        probe = bp::send_exit_probe(bystander_tid.load());
    }
    CHECK(probe == bp::probe_result::sent);
    const int seen = loops.load();
    while (loops.load() < seen + 3) {
        std::this_thread::yield();
    }

    t.go(step::unblocked);
    settler.join();
    CHECK(settled.load());
    CHECK(claimed().count == before.count);
    // No signal, no probe.
    CHECK(bp::send_exit_probe(bystander_tid.load()) == bp::probe_result::failed);

    stop.store(true);
    bystander.join();
    t.go(step::done);
    t.thread.join();
}

TEST_CASE("the probe moves a thread out of the slot before its mark clears", "[breakpoint]") {
    trapped_thread t;
    t.retire();
    // The thread has left the handler for the slot, or is about to: its saved ip is the
    // slot entry and every signal is blocked until it gets there. Either way it must be out
    // of the slot when settle returns.
    CHECK(settle(t.rec, 60000, t.exit()));
    // What reset() does next.
    t.free_slot();
    CHECK(wait_for(t.done));
    CHECK(t.result.load() == 7);
}

TEST_CASE("a probe taken while another record settles leaves the mark alone", "[breakpoint]") {
    trapped_thread t;
    bp::record     other {};
    leaving_thread blocker {other};

    // `other` settles and stays open, as its thread does not answer.
    std::atomic<bool> settled {false};
    std::thread       settler {[&] { settled.store(settle(other, 60000)); }};
    // A probe for the trapped thread, which is in its callback with every signal blocked:
    // it stays pending and is delivered at the handler's return, on the slot entry.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
    while (bp::send_exit_probe(t.tid.load()) != bp::probe_result::sent &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
    }
    t.retire();
    // Time for the thread to return and take that probe while `other` is still settling. If
    // it has not by then, the probe is discarded, which is as good.
    std::this_thread::sleep_for(std::chrono::milliseconds {50});
    CHECK_FALSE(t.done.load());

    blocker.go(step::unblocked);
    settler.join();
    CHECK(settled.load());
    blocker.go(step::done);
    blocker.thread.join();

    // The mark for its own record survived the foreign probe: this settle still finds the
    // thread and moves it. Had the mark been cleared, the thread would be left in the slot.
    CHECK_FALSE(t.done.load());
    CHECK(settle(t.rec, 60000, t.exit()));
    t.free_slot();
    CHECK(wait_for(t.done));
    CHECK(t.result.load() == 7);
}

#    else
namespace {
    /// ret.
    constexpr std::array<std::uint8_t, 1> k_ret {0xC3};
    /// jmp $. Where a thread stays until somebody moves it.
    constexpr std::array<std::uint8_t, 2> k_spin {0xEB, 0xFE};

    auto ip_of(CONTEXT &ctx) -> auto & {
#        ifdef SHNG_ARCH_X64
        return ctx.Rip;
#        else
        return ctx.Eip;
#        endif
    }

    void set_ip(CONTEXT &ctx, std::uintptr_t ip) {
        ip_of(ctx) = static_cast<std::remove_reference_t<decltype(ip_of(ctx))>>(ip);
    }

    /// A thread that leaves the handler toward `dest` for `r`, the way the handler's tail
    /// does, and then does what the test tells it: stay short of its landing, exit there, or
    /// land, which runs the code at `dest`.
    struct departing_thread {
        enum class step : std::uint8_t { start, departed, landed, done };

        departing_thread(bp::record &r, std::uintptr_t dest)
            : thread {[this, &r, dest] {
                  tid.store(own_tid());
                  CONTEXT ctx {};
                  set_ip(ctx, dest);
                  bp::depart(r, ctx);
                  untracked.store(r.untracked.load());
                  landing.store(ip_of(ctx));
                  index.store(bp::own_thread()->index);
                  at.store(step::departed);
                  // What the system does between the handler's return and the landing.
                  while (want.load() == step::departed) {
                  }
                  if (want.load() == step::done) {
                      return;
                  }
                  reinterpret_cast<void (*)()>(landing.load())();
                  at.store(step::landed);
                  while (want.load() != step::done) {
                      std::this_thread::sleep_for(std::chrono::milliseconds {1});
                  }
              }} {
            while (at.load() != step::departed) {
                std::this_thread::yield();
            }
        }

        void go(step next) {
            want.store(next);
            while (next != step::done && at.load() != next) {
                std::this_thread::yield();
            }
        }

        std::atomic<std::uint32_t>  tid {0};
        std::atomic<std::uintptr_t> landing {0};
        std::atomic<std::size_t>    index {0};
        std::atomic<bool>           untracked {false};
        std::atomic<step>           want {step::departed};
        std::atomic<step>           at {step::start};
        std::thread                 thread;
    };

    using step = departing_thread::step;
} // namespace

TEST_CASE("settle waits for a thread between the handler and its landing", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    auto ret = shng::test::make_code(k_ret);
    REQUIRE(ret.address() != 0);
    bp::record       r {};
    departing_thread t {r, ret.address()};
    // The handler pointed the thread at its landing instead of the destination.
    CHECK(t.landing.load() == bp::landing_of(t.index.load()).entry);
    CHECK(t.landing.load() != ret.address());

    // Marked and not landed: it may be anywhere on the system's way back, so it counts as
    // still to come, wherever its context says it is.
    const auto start = std::chrono::steady_clock::now();
    CHECK_FALSE(settle(r, 50));
    CHECK(elapsed_ms(start) >= 50);
    // The mark survives a failed settle, so the next one looks again.
    CHECK_FALSE(settle(r, 1));

    // Landed, and not in the slot: it has left.
    t.go(step::landed);
    CHECK(settle(r, 5000));

    t.go(step::done);
    t.thread.join();
    CHECK_FALSE(t.untracked.load());
    CHECK(settle(r, 1));
}

TEST_CASE("settle counts a thread that exited as gone", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    auto ret = shng::test::make_code(k_ret);
    REQUIRE(ret.address() != 0);
    bp::record    r {};
    std::uint32_t tid = 0;
    {
        departing_thread t {r, ret.address()};
        tid = t.tid.load();
        // It never lands: it exits with its mark in place.
        t.want.store(step::done);
        t.thread.join();
        // The tracking entry outlives the thread, and a later thread may be given its id.
        bp::landing_of(t.index.load()).in_tail->store(0);
    }
    CHECK(settle(r, 5000));
    CHECK(bp::thread_gone(tid));
}

TEST_CASE("settle called between the handler and the landing fails at once", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    auto ret = shng::test::make_code(k_ret);
    REQUIRE(ret.address() != 0);
    bp::record             r {};
    std::atomic<bool>      untracked {false};
    std::atomic<bool>      early {true};
    std::atomic<bool>      late {false};
    std::atomic<long long> ms {0};
    std::thread            thread {[&] {
        CONTEXT ctx {};
        set_ip(ctx, ret.address());
        bp::depart(r, ctx);
        untracked.store(r.untracked.load());
        // Code the system runs on the way back, such as a vectored continue handler, resets
        // the hook: the thread is the caller and is still to land in the slot.
        const auto start = std::chrono::steady_clock::now();
        early.store(settle(r, 5000));
        ms.store(elapsed_ms(start));
        reinterpret_cast<void (*)()>(ip_of(ctx))();
        late.store(settle(r, 5000));
    }};
    thread.join();
    CHECK_FALSE(untracked.load());
    CHECK_FALSE(early.load());
    CHECK(ms.load() < 2500);
    CHECK(late.load());
}

TEST_CASE("settle moves a thread out of the slot before its mark clears", "[breakpoint]") {
    trapped_thread t;
    t.retire();
    // The thread is on its way from the handler to the slot, or in it, where it stays.
    // Either way it must be out of the slot when settle returns.
    CHECK(settle(t.rec, 60000, t.exit()));
    // What reset() does next.
    t.free_slot();
    CHECK(wait_for(t.done));
    CHECK(t.result.load() == 7);
}

TEST_CASE("settle moves a thread that stands on its landing's jump into the slot", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    auto spin = shng::test::make_code(k_spin);
    auto slot = shng::test::make_code(k_slot);
    REQUIRE(spin.address() != 0);
    REQUIRE(slot.address() != 0);
    bp::record                                 r {};
    const std::array<shng::threads::ip_map, 1> maps {
        {{.from = slot.address(), .to = slot.address() + k_slot_mapped}}};
    const bp::slot_exit exit {.begin = slot.address(),
                              .end   = slot.address() + k_slot_size,
                              .maps  = maps};

    std::atomic<std::size_t> index {0};
    std::atomic<bool>        untracked {false};
    std::atomic<bool>        departed {false};
    std::atomic<int>         result {0};
    std::atomic<bool>        done {false};
    std::thread              thread {[&] {
        CONTEXT ctx {};
        set_ip(ctx, slot.address());
        bp::depart(r, ctx);
        untracked.store(r.untracked.load());
        index.store(bp::own_thread()->index);
        departed.store(true);
        // Called, so that whatever the thread is moved to can return here.
        result.store(spin.as<int()>()());
        done.store(true);
    }};
    REQUIRE(wait_for(departed));

    // Put the thread where the landing's first instruction leaves it: landed, and about to
    // jump to its destination, the slot.
    HANDLE  handle = thread.native_handle();
    CONTEXT ctx {};
    ctx.ContextFlags = CONTEXT_CONTROL;
    for (;;) {
        REQUIRE(SuspendThread(handle) != static_cast<DWORD>(-1));
        REQUIRE(GetThreadContext(handle, &ctx) != 0);
        if (ip_of(ctx) == spin.address()) {
            break;
        }
        ResumeThread(handle);
        std::this_thread::yield();
    }
    const bp::landing_view landing = bp::landing_of(index.load());
    REQUIRE(*landing.dest == slot.address());
    landing.in_tail->store(0);
    set_ip(ctx, landing.jump);
    REQUIRE(SetThreadContext(handle, &ctx) != 0);

    // Its context is not in the slot, but its next instruction takes it there: settle has to
    // move it as if it were.
    CHECK(settle(r, 5000, exit));
    // What freeing the slot amounts to for a thread that got into it after all.
    poke(slot.address() + 1, 0x00);
    ResumeThread(handle);
    CHECK(wait_for(done));
    thread.join();
    CHECK_FALSE(untracked.load());
    CHECK(result.load() == 7);
}

TEST_CASE("a trap taken between the handler and the landing is left untracked", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    auto ret    = shng::test::make_code(k_ret);
    auto target = shng::test::make_code(k_target);
    REQUIRE(ret.address() != 0);
    REQUIRE(target.address() != 0);
    bp::record outer {};
    // A hook over the nop of k_target that resumes after it.
    bp::record inner {};
    inner.fn           = &no_callback;
    inner.trap_address = target.address();
    inner.slot_entry   = target.address() + 1;
    REQUIRE(bp::publish(inner).has_value());
    inner.trap_writes.fetch_add(1);
    inner.armed.store(true);
    poke(target.address(), k_int3);

    std::atomic<int>         result {0};
    std::atomic<std::size_t> index {0};
    std::atomic<bool>        trapped {false};
    std::atomic<bool>        land {false};
    std::thread              thread {[&] {
        CONTEXT ctx {};
        set_ip(ctx, ret.address());
        bp::depart(outer, ctx);
        index.store(bp::own_thread()->index);
        // Code that runs after the handler has returned, such as a vectored continue
        // handler, hits another hook.
        result.store(target.as<int()>()());
        trapped.store(true);
        while (!land.load()) {
        }
        reinterpret_cast<void (*)()>(ip_of(ctx))();
    }};
    REQUIRE(wait_for(trapped));
    CHECK(result.load() == 1);

    // The inner trap could not use the landing, which still holds the outer destination, so
    // its hook can never be told that the thread has left its slot.
    CHECK(inner.untracked.load());
    CHECK(*bp::landing_of(index.load()).dest == ret.address());
    // The outer one is as it was: marked and not landed.
    CHECK_FALSE(settle(outer, 20));
    land.store(true);
    thread.join();
    CHECK(settle(outer, 5000));

    poke(target.address(), code_at(k_target, 0));
    inner.armed.store(false);
    inner.trap_writes.fetch_add(1);
    bp::retract(inner);
    bp::wait_idle(inner);
}

TEST_CASE("the TEB's thread id and last error are the system's", "[breakpoint]") {
    CHECK(teb::thread_id() == GetCurrentThreadId());
    SetLastError(0x1234);
    CHECK(teb::last_error() == 0x1234);
    teb::set_last_error(0x4321);
    CHECK(GetLastError() == 0x4321);
    bool        agrees = false;
    std::thread other([&] { agrees = teb::thread_id() == GetCurrentThreadId(); });
    other.join();
    CHECK(agrees);
}

namespace {
    using dr_reg = decltype(CONTEXT::Dr7);

    /// Debug register `n` of `ctx`.
    auto dr(CONTEXT &ctx, unsigned n) -> dr_reg & {
        std::array<dr_reg *, 4> regs = {&ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3};
        return *regs.at(n);
    }

    /// A context with only debug registers: register `n` holding `address`, enabled with the
    /// Dr7 condition bits `rw_len`, and Dr6 `dr6`.
    auto dr_context(unsigned n, std::uintptr_t address, dr_reg dr6, dr_reg rw_len = 0) -> CONTEXT {
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dr(ctx, n)       = static_cast<dr_reg>(address);
        ctx.Dr7          = (dr_reg {1} << (2 * n)) | (rw_len << (16 + (4 * n)));
        ctx.Dr6          = dr6;
        return ctx;
    }

    /// Never executed: only its address is armed.
    alignas(16) const std::array<std::uint8_t, 32> g_never_run {};

    /// The start routine of a thread that is never resumed until it is put back where it
    /// started.
    auto WINAPI never_started(void * /*param*/) -> DWORD {
        return 0;
    }

    /// A thread created suspended, which never runs until it is put back where it started and
    /// lets exit: a freeze finds it standing wherever the test moves it, as a thread between a
    /// hit and its dispatch stands.
    struct parked_thread {
        parked_thread() {
            handle = CreateThread(nullptr, 0, &never_started, nullptr, CREATE_SUSPENDED, &id);
            REQUIRE(handle != nullptr);
            start.ContextFlags = CONTEXT_CONTROL;
            REQUIRE(GetThreadContext(handle, &start) != 0);
        }
        parked_thread(const parked_thread &)                     = delete;
        auto operator=(const parked_thread &) -> parked_thread & = delete;
        parked_thread(parked_thread &&)                          = delete;
        auto operator=(parked_thread &&) -> parked_thread &      = delete;
        ~parked_thread() { finish(); }

        void move_to(std::uintptr_t ip) {
            CONTEXT ctx = start;
            set_ip(ctx, ip);
            REQUIRE(SetThreadContext(handle, &ctx) != 0);
        }

        void move_home() { REQUIRE(SetThreadContext(handle, &start) != 0); }

        /// Puts it back where it started, resumes it and waits until it has exited.
        void finish() {
            if (handle == nullptr) {
                return;
            }
            CHECK(SetThreadContext(handle, &start) != 0);
            CHECK(ResumeThread(handle) != static_cast<DWORD>(-1));
            CHECK(WaitForSingleObject(handle, INFINITE) == WAIT_OBJECT_0);
            CloseHandle(handle);
            handle = nullptr;
        }

        HANDLE  handle {};
        DWORD   id {};
        CONTEXT start {};
    };

    /// A context a freeze rewrote between a hit and its dispatch: no register enabled, Dr6
    /// cleared.
    auto rewritten_context() -> CONTEXT {
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        return ctx;
    }

    /// A hardware record for `address`, published and armed; empty if this process cannot arm
    /// one.
    struct armed_record {
        explicit armed_record(std::uintptr_t address) {
            rec.trap_address = address;
            rec.kind         = shng::breakpoint_kind::hardware;
            REQUIRE(bp::ensure_handler().has_value());
            REQUIRE(bp::publish(rec).has_value());
            rec.armed.store(true);
            armed = bp::hw_arm(rec, {}).has_value();
        }
        armed_record(const armed_record &)                     = delete;
        auto operator=(const armed_record &) -> armed_record & = delete;
        armed_record(armed_record &&)                          = delete;
        auto operator=(armed_record &&) -> armed_record &      = delete;
        ~armed_record() {
            disarm();
            bp::retract(rec);
        }

        void disarm() {
            if (armed) {
                CHECK(bp::hw_disarm(rec, {}).has_value());
                rec.armed.store(false);
                armed = false;
            }
        }

        /// The debug register it was given: the one whose hit at its address is the library's.
        [[nodiscard]] auto slot() const -> unsigned {
            unsigned found = 4;
            for (unsigned n = 0; n < 4; ++n) {
                const CONTEXT ctx = dr_context(n, rec.trap_address, dr_reg {1} << n);
                if (bp::is_own_dr_hit(rec.trap_address, ctx, GetCurrentThreadId())) {
                    CHECK(found == 4);
                    found = n;
                }
            }
            return found;
        }

        bp::record rec {};
        bool       armed {};
    };

    /// Skips the running test with `reason`, or fails it when the environment variable
    /// SHNG_TEST_REQUIRE_HARDWARE is exactly "1".
    void hardware_unavailable(const char *reason) {
        char       required[2] = {};
        const auto length      = GetEnvironmentVariableA("SHNG_TEST_REQUIRE_HARDWARE", required, 2);
        if (length == 1 && required[0] == '1') {
            FAIL(reason);
        }
        SKIP(reason);
    }
} // namespace

TEST_CASE("a debug register hit is the library's in its own register at its address without BS",
          "[breakpoint][hardware]") {
    const auto   address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    const DWORD  tid     = GetCurrentThreadId();
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const unsigned n = a.slot();
    REQUIRE(n < 4);
    const dr_reg hit = dr_reg {1} << n;

    CHECK(bp::is_own_dr_hit(address, dr_context(n, address, hit), tid));
    // A trap flag step, whatever B bits Dr6 still has.
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(n, address, hit | 0x4000U), tid));
    // A B bit left in Dr6 while the register holds another address.
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(n, address + 1, hit), tid));
    CHECK_FALSE(bp::is_own_dr_hit(address + 1, dr_context(n, address + 1, hit), tid));
    // Somebody else's register at another address that fired, next to the library's.
    const unsigned m      = (n + 1) % 4;
    CONTEXT        beside = dr_context(n, address, dr_reg {1} << m);
    dr(beside, m)         = static_cast<dr_reg>(address + 1);
    beside.Dr7 |= dr_reg {1} << (2 * m);
    CHECK_FALSE(bp::is_own_dr_hit(address, beside, tid));
    // Another register with this address, fired or not.
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(m, address, dr_reg {1} << m), tid));
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(m, address, 0), tid));
    // No debug registers in the context.
    CONTEXT bare      = dr_context(n, address, hit);
    bare.ContextFlags = CONTEXT_CONTROL;
    CHECK_FALSE(bp::is_own_dr_hit(address, bare, tid));

    // Freed, the register's address is still the library's.
    a.disarm();
    CHECK(bp::is_own_dr_hit(address, dr_context(n, address, hit), tid));
}

TEST_CASE("a context no freeze rewrote is the library's only through its register's bit",
          "[breakpoint][hardware]") {
    const auto   address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    const DWORD  tid     = GetCurrentThreadId();
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const unsigned n = a.slot();
    REQUIRE(n < 4);
    const dr_reg hit = dr_reg {1} << n;

    // What a freeze between a hit and its dispatch leaves, and also what a trap flag step on a
    // thread without an enabled debug register carries: the library's register with Dr6
    // cleared, or with the bit of a register that is not enabled; no register enabled, with
    // Dr6 cleared or with the bit of the register that fired; a cleared register whose enable
    // bit is still set.
    const unsigned m = (n + 1) % 4;
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(n, address, 0), tid));
    CHECK_FALSE(bp::is_own_dr_hit(address, dr_context(n, address, dr_reg {1} << m), tid));
    CONTEXT rewritten {};
    rewritten.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, tid));
    rewritten.Dr6 = hit;
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, tid));
    rewritten.Dr7 = dr_reg {1} << (2 * n);
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, tid));
    rewritten.Dr6 |= 0x4000U;
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, tid));

    a.disarm();
    CONTEXT freed {};
    freed.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK_FALSE(bp::is_own_dr_hit(address, freed, tid));
    freed.Dr6 = hit;
    CHECK_FALSE(bp::is_own_dr_hit(address, freed, tid));
    freed.Dr7 = dr_reg {1} << (2 * n);
    CHECK_FALSE(bp::is_own_dr_hit(address, freed, tid));
}

TEST_CASE("a context a freeze rewrote at a hook's address is the library's on that thread, once",
          "[breakpoint][hardware]") {
    const auto    address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    parked_thread t;
    t.move_to(address);
    const armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const CONTEXT rewritten = rewritten_context();
    CHECK(bp::is_own_dr_hit(address, rewritten, t.id));
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, t.id));
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, GetCurrentThreadId()));
}

// A thread whose exception context a freeze rewrote is on its way to the handler, out of the
// kernel by the time another freeze finds it.
TEST_CASE("a context a freeze rewrote stays the library's past a freeze that finds the thread "
          "elsewhere",
          "[breakpoint][hardware]") {
    const auto    address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    parked_thread t;
    t.move_to(address);
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    t.move_home();
    REQUIRE(bp::hw_refresh(a.rec, {}).has_value());
    const CONTEXT rewritten = rewritten_context();
    CHECK(bp::is_own_dr_hit(address, rewritten, t.id));
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten, t.id));
}

TEST_CASE("a context a freeze rewrote is no longer the library's once a single step of the "
          "thread was dispatched",
          "[breakpoint][hardware]") {
    const auto    address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    parked_thread t;
    t.move_to(address);
    const armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const unsigned n = a.slot();
    REQUIRE(n < 4);
    // Its own register's hit, taken by its bit, is the step the freeze's write was for.
    CHECK(bp::is_own_dr_hit(address, dr_context(n, address, dr_reg {1} << n), t.id));
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten_context(), t.id));
}

TEST_CASE("a context a freeze rewrote is no longer the library's once its thread has exited",
          "[breakpoint][hardware]") {
    const auto    address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    parked_thread t;
    t.move_to(address);
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const DWORD tid = t.id;
    t.finish();
    REQUIRE(bp::hw_refresh(a.rec, {}).has_value());
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten_context(), tid));
}

TEST_CASE("a context a freeze rewrote is no longer the library's once its address is not",
          "[breakpoint][hardware]") {
    // Addresses of its own: pushing one out of what its register remembers must not take
    // another case's with it.
    alignas(16) static const std::array<std::uint8_t, 32> never_run {};
    const auto    address = reinterpret_cast<std::uintptr_t>(never_run.data());
    parked_thread t;
    t.move_to(address);
    unsigned n = 4;
    {
        const armed_record a {address};
        if (!a.armed) {
            hardware_unavailable("hardware breakpoints cannot be armed here");
        }
        n = a.slot();
        REQUIRE(n < 4);
    }
    // Eight other addresses freed from the same register: it no longer remembers this one.
    for (std::uintptr_t i = 1; i <= 8; ++i) {
        const armed_record other {address + i};
        REQUIRE(other.armed);
        if (other.slot() != n) {
            hardware_unavailable("another hook was given another debug register");
        }
    }
    // Armed again, with the thread elsewhere: only a pair from before could make the context
    // the library's.
    t.move_home();
    const armed_record again {address};
    REQUIRE(again.armed);
    CHECK_FALSE(bp::is_own_dr_hit(address, rewritten_context(), t.id));
}

TEST_CASE("a hook toggled many times through a register keeps an earlier owner's left-over",
          "[breakpoint][hardware]") {
    // Addresses of its own: a slot's freed addresses are process-wide and outlive the test, and
    // the other cases take g_never_run's for somebody else's.
    alignas(16) static const std::array<std::uint8_t, 32> never_run {};
    const auto address = reinterpret_cast<std::uintptr_t>(never_run.data());
    const auto other   = reinterpret_cast<std::uintptr_t>(&never_run.back());
    unsigned   n       = 4;
    {
        armed_record a {address};
        if (!a.armed) {
            hardware_unavailable("hardware breakpoints cannot be armed here");
        }
        n = a.slot();
        REQUIRE(n < 4);
    }
    // More toggles than the register remembers addresses.
    armed_record b {other};
    REQUIRE(b.armed);
    if (b.slot() != n) {
        hardware_unavailable("the second hook was given another debug register");
    }
    for (int i = 0; i < 10; ++i) {
        b.disarm();
        b.armed = bp::hw_arm(b.rec, {}).has_value();
        REQUIRE(b.armed);
        b.rec.armed.store(true);
        REQUIRE(b.slot() == n);
    }
    CHECK(
        bp::is_own_dr_hit(address, dr_context(n, address, dr_reg {1} << n), GetCurrentThreadId()));
}

TEST_CASE("the handler's debug register sync leaves somebody else's registers alone",
          "[breakpoint][hardware]") {
    const auto   address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const unsigned n = a.slot();
    REQUIRE(n < 4);
    const auto   other  = reinterpret_cast<std::uintptr_t>(&g_never_run.back());
    const dr_reg enable = dr_reg {3} << (2 * n);
    const dr_reg cond   = dr_reg {0xF} << (16 + (4 * n));

    // A slot not enabled in the context: the hook's register is added.
    CONTEXT empty {};
    empty.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    dr(empty, n)       = 0x1234;
    bp::sync_debug_registers(empty);
    CHECK(dr(empty, n) == address);
    CHECK((empty.Dr7 & enable) == (dr_reg {1} << (2 * n)));
    CHECK((empty.Dr7 & cond) == 0);

    // Somebody else's watchpoint in that slot: untouched.
    CONTEXT       foreign = dr_context(n, other, 0, 0xD);
    const CONTEXT before  = foreign;
    bp::sync_debug_registers(foreign);
    CHECK(dr(foreign, n) == other);
    CHECK(foreign.Dr7 == before.Dr7);

    // No debug registers in the context: untouched.
    CONTEXT bare      = {};
    bare.ContextFlags = CONTEXT_CONTROL;
    bp::sync_debug_registers(bare);
    CHECK(bare.Dr7 == 0);
    CHECK(dr(bare, n) == 0);

    // Freed: the library's left-over is cleared, somebody else's stays.
    a.disarm();
    CONTEXT left = dr_context(n, address, 0);
    bp::sync_debug_registers(left);
    CHECK((left.Dr7 & (enable | cond)) == 0);
    CONTEXT still = dr_context(n, other, 0, 0xD);
    bp::sync_debug_registers(still);
    CHECK(dr(still, n) == other);
    CHECK(still.Dr7 == before.Dr7);

    // Given to another hook, the slot's left-over is replaced by the new address.
    armed_record b {other};
    REQUIRE(b.armed);
    if (b.slot() == n) {
        CHECK(bp::is_own_dr_hit(address,
                                dr_context(n, address, dr_reg {1} << n),
                                GetCurrentThreadId()));
        CONTEXT stale = dr_context(n, address, 0);
        bp::sync_debug_registers(stale);
        CHECK(dr(stale, n) == other);
        CHECK((stale.Dr7 & enable) == (dr_reg {1} << (2 * n)));
    }
}

TEST_CASE("the handler's debug register sync takes over a register enabled at 0",
          "[breakpoint][hardware]") {
    const auto   address = reinterpret_cast<std::uintptr_t>(g_never_run.data());
    armed_record a {address};
    if (!a.armed) {
        hardware_unavailable("hardware breakpoints cannot be armed here");
    }
    const unsigned n = a.slot();
    REQUIRE(n < 4);
    const dr_reg enable = dr_reg {3} << (2 * n);
    const dr_reg cond   = dr_reg {0xF} << (16 + (4 * n));

    CONTEXT zero = dr_context(n, 0, 0);
    bp::sync_debug_registers(zero);
    CHECK(dr(zero, n) == address);
    CHECK((zero.Dr7 & enable) == (dr_reg {1} << (2 * n)));
    CHECK((zero.Dr7 & cond) == 0);

    a.disarm();
    CONTEXT freed = dr_context(n, 0, 0);
    bp::sync_debug_registers(freed);
    CHECK((freed.Dr7 & (enable | cond)) == 0);
}
#    endif

#    ifdef SHNG_DETAIL_BP_RETURN_TRAPS
namespace {
#        ifdef SHNG_ARCH_ARM64
    /// brk #0x5349, the return trap's BRK, and the marker after it.
    constexpr std::uint32_t k_return_brk    = 0xD42A'6920U;
    constexpr std::uint32_t k_return_marker = 0x0000'5352U;
    /// Where a slot's return trap may start after a one-instruction copy.
    constexpr std::size_t k_return_trap_at = 4;
#        else
    /// ebreak, the return trap's trap, and the marker after it.
    constexpr std::uint32_t k_return_brk    = 0x0010'0073U;
    constexpr std::uint32_t k_return_marker = 0x5352'707FU;
    /// A return trap is 16-aligned.
    constexpr std::size_t k_return_trap_at = 16;
#        endif

    /// A return trap that continues at `to`, then `ret`.
    auto return_trap_code(std::uintptr_t to) -> std::array<std::uint8_t, 20> {
        auto code = words<5>({k_return_brk,
                              k_return_marker,
                              static_cast<std::uint32_t>(to),
                              static_cast<std::uint32_t>(static_cast<std::uint64_t>(to) >> 32),
                              k_ret_word});
        return code;
    }
} // namespace

TEST_CASE("a return trap's destination is read only for a thread with no entry", "[breakpoint]") {
    const auto bytes = return_trap_code(0x1234'5678);
    auto       code  = shng::test::make_code(bytes);
    REQUIRE(code.address() != 0);
    CHECK(bp::return_literal(code.address()) == 0x1234'5678);

    // Not a return trap: another BRK, or no marker after it.
    auto other = bytes;
    other[0]   = 0x00;
    auto plain = shng::test::make_code(other);
    REQUIRE(plain.address() != 0);
    CHECK(bp::return_literal(plain.address()) == 0);
    other       = bytes;
    other[4]    = 0x00;
    auto plain2 = shng::test::make_code(other);
    REQUIRE(plain2.address() != 0);
    CHECK(bp::return_literal(plain2.address()) == 0);
#        ifdef SHNG_ARCH_RV64
    // Every EBREAK looks like the start of one; only a 16-aligned one is read past, so the
    // read stays in its page.
    std::array<std::uint8_t, 24> shifted {};
    std::copy(bytes.begin(), bytes.end(), shifted.begin() + 4);
    auto misaligned = shng::test::make_code(shifted);
    REQUIRE(misaligned.address() != 0);
    CHECK(bp::return_literal(misaligned.address() + 4) == 0);
#        endif

    // A thread that never left a handler has no traps of its own to go by.
    constexpr std::uintptr_t k_sp = 0x8000;
    bp::resolution           seen {};
    std::thread              t {[&] { seen = bp::resolve(code.address(), k_sp); }};
    t.join();
    CHECK(seen.what == bp::verdict::leave);
    CHECK(seen.to == 0x1234'5678);
}

TEST_CASE("a thread's exit traps are forgotten once one is taken", "[breakpoint]") {
    // Plain code at both addresses, so return_literal() finds nothing there either.
    auto code = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    bp::record rec {};
    rec.resume            = 0x1000;
    rec.return_trap       = code.address();
    rec.branch_target     = 0x2000;
    rec.branch_trap       = code.address() + 4;
    std::uintptr_t first  = 0;
    std::uintptr_t again  = 0;
    std::uintptr_t branch = 0;
    std::thread    t {[&] {
        REQUIRE(bp::keep_exit_traps(rec));
        first  = bp::return_destination(rec.return_trap);
        again  = bp::return_destination(rec.return_trap);
        branch = bp::return_destination(rec.branch_trap);
    }};
    t.join();
    CHECK(first == 0x1000);
    // A foreign trap at a freed slot's address later is not redirected.
    CHECK(again == 0);
    CHECK(branch == 0);
}

TEST_CASE("a return trap resumes from the thread's own entry, not the slot", "[breakpoint]") {
    auto target = shng::test::make_code(k_target);
    REQUIRE(target.address() != 0);
    // b . (j .), nops up to where a return trap goes, then the return trap to the instruction
    // after the target's nop.
    std::array<std::uint8_t, k_return_trap_at + 20> bytes {};
    const auto                                      spin = words<1>({k_spin_word});
    const auto                                      nop  = words<1>({k_nop_word});
    const auto                                      trap = return_trap_code(target.address() + 4);
    std::copy(spin.begin(), spin.end(), bytes.begin());
    for (std::size_t at = 4; at < k_return_trap_at; at += 4) {
        std::copy(nop.begin(), nop.end(), bytes.begin() + static_cast<std::ptrdiff_t>(at));
    }
    std::copy(trap.begin(), trap.end(), bytes.begin() + k_return_trap_at);
    auto slot = shng::test::make_code(bytes);
    REQUIRE(slot.address() != 0);
    REQUIRE(bp::ensure_handler().has_value());

    static std::atomic<bool> entered {false};
    static std::atomic<int>  entries {0};
    entered = false;
    entries = 0;
    bp::record rec {};
    rec.fn = [](shng::context & /*ctx*/, void * /*user*/) {
        entries.fetch_add(1);
        entered.store(true);
    };
    rec.trap_address = target.address();
    rec.slot_entry   = slot.address();
    rec.resume       = target.address() + 4;
    rec.return_trap  = slot.address() + k_return_trap_at;
    REQUIRE(bp::publish(rec).has_value());
    rec.trap_writes.fetch_add(1);
    rec.armed.store(true);
    poke(target.address(), k_int3);

    std::atomic<int>  result {0};
    std::atomic<bool> done {false};
    std::thread       thread {[&] {
        result.store(target.as<int()>()());
        done.store(true);
    }};
    REQUIRE(wait_for(entered));
    // Disabled and gone, as reset() leaves it; the thread spins in the slot.
    poke(target.address(), code_at(k_target, 0));
    rec.armed.store(false);
    rec.trap_writes.fetch_add(1);
    bp::retract(rec);
    bp::wait_idle(rec);
    // What a freed and reused slot may hold by now: a literal that leads somewhere else
    // (code that returns 9).
    auto elsewhere = shng::test::make_code(k_return9);
    REQUIRE(elsewhere.address() != 0);
    const auto wrong = static_cast<std::uint64_t>(elsewhere.address());
    poke(slot.address() + k_return_trap_at + 8, static_cast<std::uint32_t>(wrong));
    poke(slot.address() + k_return_trap_at + 12, static_cast<std::uint32_t>(wrong >> 32U));
    // The thread takes the return trap, and its own entry says where it goes.
    poke(slot.address(), k_unspin);
    if (!wait_for(done)) {
        std::array<char, 128> what {};
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        std::snprintf(what.data(),
                      what.size(),
                      "a return trap resumes from the thread's own entry (callback entries: %d)",
                      entries.load());
        stuck(what.data(), sampled_pc(thread.native_handle()), slot.address(), target.address());
    }
    thread.join();
    CHECK(result.load() == 1);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("an armed hook runs before its trap is read as a slot's way out", "[breakpoint]") {
    // A hook armed on bytes that also read as a return trap, which the library never arms one
    // on: the registry decides first, so the hit runs the callback and then the slot (code
    // that returns 9), and the literal, which leads to code that returns 1, is never read.
    const auto elsewhere = shng::test::make_code(k_target);
    REQUIRE(elsewhere.address() != 0);
    const auto code = shng::test::make_code(return_trap_code(elsewhere.address()));
    REQUIRE(code.address() != 0);
    const auto slot = shng::test::make_code(k_return9);
    REQUIRE(slot.address() != 0);
    REQUIRE(bp::ensure_handler().has_value());

    static std::atomic<int> entries {0};
    entries = 0;
    bp::record rec {};
    rec.fn = [](shng::context & /*ctx*/, void * /*user*/) -> void {
        entries.fetch_add(1);
    };
    rec.trap_address = code.address();
    rec.slot_entry   = slot.address();
    REQUIRE(bp::publish(rec).has_value());
    rec.trap_writes.fetch_add(1);
    rec.armed.store(true);

    // A new thread, so no tracking entry of its own decides before the registry.
    std::atomic<int>  result {0};
    std::atomic<bool> done {false};
    std::thread       thread {[&] {
        result.store(code.as<int()>()());
        done.store(true);
    }};
    if (!wait_for(done)) {
        stuck("an armed hook on a return trap's bytes",
              sampled_pc(thread.native_handle()),
              code.address(),
              slot.address());
    }
    thread.join();
    CHECK(entries.load() == 1);
    CHECK(result.load() == 9);
    rec.armed.store(false);
    rec.trap_writes.fetch_add(1);
    bp::retract(rec);
    bp::wait_idle(rec);
}
#    endif

TEST_CASE("a stale trap is retried once per hook state, then passed on", "[breakpoint]") {
    // What a thread that faults at a hook's address over the restored instruction sees: the
    // first time it runs the instruction again; the same thread faulting there again in the same
    // state means the instruction itself faulted (ARM32: one the CPU does not implement).
    constexpr std::uintptr_t k_sp = 0x8000;
    auto                     code = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    const std::uintptr_t at = code.address();
    bp::record           first {};
    first.fn           = &no_callback;
    first.trap_address = at;
    REQUIRE(bp::publish(first).has_value());
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    // Another hook at the address, whose own count starts from zero as the first one's did:
    // still a new state, so a trap of the first one that this thread took late is retried.
    bp::retract(first);
    bp::record second {};
    second.fn           = &no_callback;
    second.trap_address = at;
    REQUIRE(bp::publish(second).has_value());
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    // The hook enabled and disabled meanwhile: a new state.
    second.trap_writes.fetch_add(2);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    // Destroyed: a new state again.
    bp::retract(second);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    // For another thread it is a first time.
    std::atomic<int> other {-1};
    std::thread      t {[&] { other.store(static_cast<int>(bp::resolve(at, k_sp).what)); }};
    t.join();
    CHECK(other.load() == static_cast<int>(bp::verdict::resume));
}

TEST_CASE("a stale trap taken again from a nested frame is retried", "[breakpoint]") {
    // A signal handler that interrupts the trap handler before it resolves can call the hooked
    // function and trap at the same address in a nested frame. Each frame is sent back once:
    // the outer one resolving after the inner one has not run the instruction yet.
    constexpr std::uintptr_t k_outer = 0x8000;
    constexpr std::uintptr_t k_inner = 0x7000;
    const auto               code    = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    const std::uintptr_t at = code.address();
    bp::record           r {};
    r.fn           = &no_callback;
    r.trap_address = at;
    REQUIRE(bp::publish(r).has_value());
    CHECK(bp::resolve(at, k_inner).what == bp::verdict::resume);
    CHECK(bp::resolve(at, k_outer).what == bp::verdict::resume);
    // The outer frame faulting again: the instruction itself faulted.
    CHECK(bp::resolve(at, k_outer).what == bp::verdict::pass);
    bp::retract(r);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("a destroyed hook's tombstone survives publishes into a full registry", "[breakpoint]") {
    constexpr std::uintptr_t k_sp = 0x8000;
    const auto               code = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    const std::uintptr_t at = code.address();
    bp::record           r {};
    r.fn           = &no_callback;
    r.trap_address = at;
    REQUIRE(bp::publish(r).has_value());

    // Filled to capacity rather than to k_max_breakpoints, as other tests may hold entries.
    // The fillers' addresses are never read by publish() or retract().
    constexpr std::uintptr_t k_fillers = 0x1000;
    const auto  fillers = std::make_unique<std::array<bp::record, bp::k_max_breakpoints + 1>>();
    std::size_t count   = 0;
    std::expected<void, shng::error> published;
    for (;; ++count) {
        bp::record &f  = fillers->at(count);
        f.fn           = &no_callback;
        f.trap_address = k_fillers + count;
        published      = bp::publish(f);
        if (!published.has_value()) {
            break;
        }
    }
    REQUIRE(published.error().code == shng::errc::not_enough_space);
    bp::retract(r);
    // Takes the entry `r` left.
    REQUIRE(bp::publish(fillers->at(count)).has_value());
    ++count;

    SECTION("a trap there is resumed") {
        CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    }
    SECTION("until k_max_tombstones later removals have pushed it out") {
        --count;
        bp::retract(fillers->at(count));
        bp::record other {};
        other.fn            = &no_callback;
        other.trap_address  = k_fillers + bp::k_max_breakpoints + 1;
        std::size_t removed = 0;
        while (removed < bp::k_max_tombstones + 1 && bp::publish(other).has_value()) {
            bp::retract(other);
            ++removed;
        }
        REQUIRE(removed == bp::k_max_tombstones + 1);
        CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);
    }
    for (std::size_t i = 0; i < count; ++i) {
        bp::retract(fillers->at(i));
    }
}

TEST_CASE("a hook's own trap in flight is retried and never passed on", "[breakpoint]") {
    auto code = shng::test::make_code(k_carry);
    REQUIRE(code.address() != 0);
    REQUIRE(bp::ensure_handler().has_value());
    const std::uintptr_t trap = code.address() + k_carry_at;
    bp::record           r {};
    r.fn           = &no_callback;
    r.trap_address = trap;
    REQUIRE(bp::publish(r).has_value());

    // What a thread can meet while the hook is enabled or disabled under it: the trap in
    // memory and counted, the hook not armed. Held here for as long as the test likes.
    r.trap_writes.fetch_add(1);
    poke(trap, k_int3);

    std::atomic<int>  result {-1};
    std::atomic<bool> done {false};
    std::thread       worker {[&] {
        result.store(code.as<int()>()());
        done.store(true);
    }};
    // It does not get past the trap. Passed to the previous action, it would run on after
    // the trap byte, without the instruction.
    std::this_thread::sleep_for(std::chrono::milliseconds {50});
    CHECK_FALSE(done.load());

    // The disable completes: the instruction is back, then the count.
    poke(trap, code_at(k_carry, k_carry_at));
    r.trap_writes.fetch_add(1);
    if (!wait_for(done)) {
        stuck("a hook's own trap in flight",
              sampled_pc(worker.native_handle()),
              trap,
              code.address());
    }
    worker.join();
    // The instruction under the trap ran.
    CHECK(result.load() == 1);
    bp::retract(r);
}

#    if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("a stale trap on a CD | 03 layout is still resumed", "[breakpoint]") {
    // xor eax, eax; xor ecx, ecx; mov cl, 0xCD; add eax, ecx; ret. A hook on the add saw the
    // CD before it, so a trap reported there is its own stale one, not a two-byte int 3.
    constexpr std::array<std::uint8_t, 9>
                             k_cd_03 {0x31, 0xC0, 0x31, 0xC9, 0xB1, 0xCD, 0x03, 0xC1, 0xC3};
    constexpr std::size_t    k_add = 6;
    constexpr std::uintptr_t k_sp  = 0x8000;
    const auto               code  = shng::test::make_code(k_cd_03);
    REQUIRE(code.address() != 0);
    const std::uintptr_t at = code.address() + k_add;
    bp::record           r {};
    r.fn           = &no_callback;
    r.trap_address = at;
    // As create_with() sets it, and as an enable() and a disable() leave the count.
    r.in_two_byte_int3 = true;
    r.trap_writes      = 2;
    REQUIRE(bp::publish(r).has_value());
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
    bp::retract(r);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::resume);
}
#    endif

#    ifdef SHNG_ARCH_ARM32
TEST_CASE("an ARM32 trap is read in the state it was taken in", "[breakpoint]") {
    // sub sp, sp, #0x530: an A32 word whose low halfword is a T16 UDF. The hook's A32 trap,
    // whose halfwords are adds r4, #0xf8 and a b.n. T32 udf.w #0.
    constexpr auto k_words = words<3>({0xE24D'DE53U, 0xE7F5'34F8U, 0xA000'F7F0U});
    auto           code    = shng::test::make_code(k_words);
    REQUIRE(code.address() != 0);
    const std::uintptr_t a = code.address();
    CHECK_FALSE(bp::is_trap(a));
    CHECK(bp::is_trap(a | 1U));
    CHECK(bp::is_trap(a + 4));
    CHECK_FALSE(bp::is_trap((a + 4) | 1U));
    CHECK(bp::is_trap((a + 8) | 1U));
    CHECK(bp::trap_code((a + 8) | 1U) == a + 8);
}
#    endif

TEST_CASE("peek copies up to the first byte it cannot read", "[breakpoint]") {
    const std::size_t page = shng::os::info().page_size;
    const auto mem = shng::os::allocate(2 * page, shng::os::access::read | shng::os::access::write);
    REQUIRE(mem.has_value());
    const shng::test::code_buffer         pages {*mem, 2 * page};
    constexpr std::array<std::uint8_t, 3> k_tail {0xA1, 0xB2, 0xC3};
    const std::uintptr_t                  from = *mem + page - k_tail.size();
    std::memcpy(reinterpret_cast<void *>(from), k_tail.data(), k_tail.size());
#    ifdef SHNG_OS_WINDOWS
    DWORD old = 0;
    REQUIRE(VirtualProtect(reinterpret_cast<void *>(*mem + page), page, PAGE_NOACCESS, &old) != 0);
#    else
    REQUIRE(::mprotect(reinterpret_cast<void *>(*mem + page), page, PROT_NONE) == 0);
#    endif
    std::array<std::uint8_t, 8> out {};

    SECTION("as the handler reads") {
        CHECK(bp::peek(from, out) == k_tail.size());
        CHECK(std::equal(k_tail.begin(), k_tail.end(), out.begin()));
        CHECK(bp::peek(from + 1, std::span {out}.first(1)) == 1);
        CHECK(bp::peek(*mem + page, out) == 0);
    }
#    ifndef SHNG_OS_WINDOWS
    SECTION("through a pipe") {
        // What Linux falls back to when process_vm_readv is not allowed, and FreeBSD uses.
        // Empty would mean the probe could not tell, and the caller would read directly.
        CHECK(posix::pipe_peek(from, out) == std::optional<std::size_t> {k_tail.size()});
        CHECK(std::equal(k_tail.begin(), k_tail.end(), out.begin()));
        CHECK(posix::pipe_peek(*mem + page, out) == std::optional<std::size_t> {0});
    }
#    endif
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("a trap address that cannot be read is passed on", "[breakpoint]") {
    // What the handler sees when the page under a trap was unmapped or made inaccessible after
    // the trap, or is execute-only.
    constexpr std::uintptr_t k_sp = 0x8000;
    const std::size_t        page = shng::os::info().page_size;
    const auto               mem  = shng::os::allocate(page, shng::os::access::none);
    REQUIRE(mem.has_value());
    const shng::test::code_buffer pages {*mem, page};
    const std::uintptr_t          at = *mem + 1;
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    bp::record r {};
    r.fn           = &no_callback;
    r.trap_address = bp::trap_code(at);
    REQUIRE(bp::publish(r).has_value());
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);
    bp::retract(r);
    CHECK(bp::resolve(at, k_sp).what == bp::verdict::pass);

    // An armed hook there is run: the registry decides before anything is read.
    bp::record armed {};
    armed.fn           = &no_callback;
    armed.trap_address = bp::trap_code(at);
    REQUIRE(bp::publish(armed).has_value());
    armed.armed.store(true);
    const bp::resolution hit = bp::resolve(at, k_sp);
    CHECK(hit.what == bp::verdict::run);
    CHECK(hit.rec == &armed);
    if (hit.rec != nullptr) {
        bp::release(*hit.rec);
    }
    armed.armed.store(false);
    bp::retract(armed);
}

#    ifndef SHNG_OS_WINDOWS
namespace {
    /// How the child `pid` of fork() ended, once it has: its exit status, 128 plus the signal
    /// that ended it, or -1 if that cannot be told.
    auto child_status(pid_t pid) -> int {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                return -1;
            }
        }
        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            return 128 + WTERMSIG(status);
        }
        return -1;
    }

    /// A record whose callback forks; the child exits 0 iff it is inside that callback.
    struct forking_hook {
        bp::record         rec {};
        std::atomic<pid_t> child {0};
        std::atomic<bool>  forked {false};
        unsigned           alarm_s {10U * static_cast<unsigned>(shng::test::time_scale())};
    };

    void SHNG_MID_CC fork_in_callback(shng::context & /*ctx*/, void *user) {
        auto       &self = *static_cast<forking_hook *>(user);
        const pid_t pid  = fork();
        if (pid == 0) {
            alarm(self.alarm_s);
            const auto t = bp::own_thread();
            _exit(bp::inside_own_callback(self.rec) && t.has_value() && !t->fresh ? 0 : 1);
        }
        self.child.store(pid);
        self.forked.store(true);
    }
} // namespace

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("a fork child can retract a record another thread was counted in", "[breakpoint]") {
    const auto code = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    bp::record r {};
    r.fn           = &no_callback;
    r.trap_address = code.address();
    REQUIRE(bp::publish(r).has_value());
    r.armed.store(true);

    // A handler between acquire() and release() when the process forks.
    std::atomic<bool>   counted {false};
    std::atomic<bool>   finish {false};
    std::thread         b {[&] -> void {
        const bp::found f = bp::acquire(r.trap_address);
        counted.store(true);
        while (!finish.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        if (f.rec != nullptr) {
            bp::release(*f.rec);
        }
    }};
    const bool          held    = wait_for(counted);
    const std::uint32_t active  = r.active.load();
    const unsigned      alarm_s = 10U * static_cast<unsigned>(shng::test::time_scale());
    const pid_t         pid     = held ? fork() : -1;
    if (pid == 0) {
        alarm(alarm_s);
        bp::retract(r);
        bp::wait_idle(r);
        _exit(0);
    }
    finish.store(true);
    b.join();
    r.armed.store(false);
    bp::retract(r);
    REQUIRE(held);
    REQUIRE(active == 1);
    REQUIRE(pid > 0);
    CHECK(child_status(pid) == 0);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("a fork child inside a callback still sees itself in it", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    const auto target = shng::test::make_code(k_target);
    const auto slot   = shng::test::make_code(k_slot);
    REQUIRE(target.address() != 0);
    REQUIRE(slot.address() != 0);
    forking_hook h;
    h.rec.fn           = &fork_in_callback;
    h.rec.user         = &h;
    h.rec.trap_address = target.address();
    // Past the slot's spin: the thread leaves by itself, and no code is written while the
    // fork shares its page with the child.
    h.rec.slot_entry = slot.address() + k_slot_size;
    REQUIRE(bp::publish(h.rec).has_value());
    // As enable() does.
    h.rec.trap_writes.fetch_add(1);
    h.rec.armed.store(true);
    poke(target.address(), k_int3);
    std::atomic<int> result {0};
    std::thread      t {[&] -> void { result.store(target.as<int()>()()); }};
    const bool       forked = wait_for(h.forked);
    t.join();
    poke(target.address(), code_at(k_target, 0));
    h.rec.armed.store(false);
    h.rec.trap_writes.fetch_add(1);
    bp::retract(h.rec);
    bp::wait_idle(h.rec);
    REQUIRE(forked);
    CHECK(result.load() == 9);
    REQUIRE(h.child.load() > 0);
    CHECK(child_status(h.child.load()) == 0);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("a fork child keeps the freeze lock only if the forking thread held it", "[breakpoint]") {
    // The fork handlers are registered by the first publish.
    const auto code = shng::test::make_code(k_target);
    REQUIRE(code.address() != 0);
    bp::record r {};
    r.fn           = &no_callback;
    r.trap_address = code.address();
    REQUIRE(bp::publish(r).has_value());
    bp::retract(r);

    const unsigned alarm_s = 10U * static_cast<unsigned>(shng::test::time_scale());
    pid_t          pid     = -1;
    SECTION("held by another thread") {
        std::atomic<bool> held {false};
        std::atomic<bool> finish {false};
        std::thread       owner {[&] -> void {
            freeze_lock_acquire();
            held.store(true);
            while (!finish.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
            }
            freeze_lock_release();
        }};
        const bool        taken = wait_for(held);
        pid                     = taken ? fork() : -1;
        if (pid == 0) {
            alarm(alarm_s);
            _exit(freeze_lock_try_acquire(0) ? 0 : 1);
        }
        finish.store(true);
        owner.join();
        REQUIRE(taken);
    }
    SECTION("held by the forking thread") {
        freeze_lock_acquire();
        pid = fork();
        if (pid == 0) {
            alarm(alarm_s);
            // Recursive only for the owner.
            _exit(freeze_lock_try_acquire(0) ? 0 : 1);
        }
        freeze_lock_release();
    }
    REQUIRE(pid > 0);
    CHECK(child_status(pid) == 0);
}
#    endif

#endif
