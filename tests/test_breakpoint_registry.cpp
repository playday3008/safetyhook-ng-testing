#include <safetyhook-ng/config.hpp>

#if defined(SHNG_OS_LINUX) && (defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64))

#    include <csignal>
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <atomic>
#    include <chrono>
#    include <memory>
#    include <pthread.h>
#    include <sys/syscall.h>
#    include <thread>
#    include <unistd.h>

#    include <catch2/catch_test_macros.hpp>

#    include <safetyhook-ng/context.hpp>
#    include <safetyhook-ng/detail/breakpoint.hpp>
#    include <safetyhook-ng/mid_hook.hpp>
#    include <safetyhook-ng/options.hpp>
#    include <safetyhook-ng/policy/threads.hpp>

#    include "engine/breakpoint_registry.hpp"
#    include "os/posix/breakpoint_signal.hpp"
#    include "support/code_buffer.hpp"

namespace {
    using namespace shng::detail;

    auto own_tid() -> std::uint32_t {
        return static_cast<std::uint32_t>(syscall(SYS_gettid));
    }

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

    /// settle() with `timeout_ms` to answer in. The record's slot matters only to a thread
    /// that is in it.
    auto settle(const bp::record    &r,
                std::uint32_t        timeout_ms,
                const bp::slot_exit &slot   = {},
                int                  offset = 0) -> bool {
        return settle(r, slot, offset, shng::options {.freeze_timeout_ms = timeout_ms});
    }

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

    /// Waits for `done`, for a long time: a loaded machine must not fail the test, and a
    /// thread that never gets there must not hang it.
    auto wait_for(const std::atomic<bool> &done) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
        while (!done.load()) {
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        return true;
    }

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
    constexpr std::size_t  k_carry_at = 1;
    constexpr std::uint8_t k_int3     = 0xCC;

    void SHNG_MID_CC no_callback(shng::context & /*ctx*/, void * /*user*/) {}

    void poke(std::uintptr_t address, std::uint8_t byte) {
        *reinterpret_cast<volatile std::uint8_t *>(address) = byte;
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

        /// Waits in the callback, with every signal blocked as in the handler's tail, so a
        /// probe sent meanwhile is taken straight from the handler's return.
        static void SHNG_MID_CC callback(shng::context & /*ctx*/, void *user) {
            auto    &self = *static_cast<trapped_thread *>(user);
            sigset_t all;
            sigfillset(&all);
            pthread_sigmask(SIG_BLOCK, &all, nullptr);
            self.tid.store(own_tid());
            self.in_callback.store(true);
            while (!self.leave_callback.load()) {
            }
        }

        /// As disable() and the first half of reset() do: afterwards the thread is in the
        /// slot or on its way there.
        void retire() {
            poke(target.address(), k_target[0]);
            rec.armed.store(false);
            rec.trap_writes.fetch_add(1);
            leave_callback.store(true);
            bp::retract(rec);
            bp::wait_idle(rec);
        }

        /// What freeing the slot amounts to for a thread still in it: `jmp $` becomes a jump
        /// to the next instruction, and the thread returns 9.
        void free_slot() const { poke(slot.address() + 1, 0x00); }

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

TEST_CASE("settle refuses a record with an untracked thread", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record r {};
    CHECK(settle(r, 1));
    r.untracked.store(true);
    CHECK_FALSE(settle(r, 1000));
}

TEST_CASE("settle never waits for the calling thread", "[breakpoint]") {
    REQUIRE(bp::ensure_handler().has_value());
    bp::record                r {};
    const all_signals_blocked blocked;
    bp::begin_exit(r);
    const auto start = std::chrono::steady_clock::now();
    CHECK(settle(r, 2000));
    CHECK(elapsed_ms(start) < 1000);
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

    // A probe to a thread that marked nothing does nothing to it.
    while (bystander_tid.load() == 0) {
        std::this_thread::yield();
    }
    CHECK(bp::send_exit_probe(bystander_tid.load()) == bp::probe_result::sent);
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
    poke(trap, k_carry[k_carry_at]);
    r.trap_writes.fetch_add(1);
    CHECK(wait_for(done));
    worker.join();
    // The instruction under the trap ran.
    CHECK(result.load() == 1);
    bp::retract(r);
}

#endif
