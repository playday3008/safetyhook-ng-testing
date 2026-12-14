#include "os/windows/breakpoint_dr.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <atomic>
#include <expected>
#include <optional>
#include <span>

#include <windows.h>

#include <shng/config.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/windows/thread.hpp"
#include "policy/windows/suspend_all.hpp"

namespace shng::detail::bp {
    namespace {
        /// DR0-DR3.
        constexpr unsigned k_slots = 4;

        using reg = decltype(CONTEXT::Dr7);

        /// Dr6: B0-B3, which debug register raised the exception; BS, a trap flag step.
        constexpr reg k_dr6_hits        = 0xF;
        constexpr reg k_dr6_single_step = 0x4000;
        /// EFlags.RF.
        constexpr DWORD k_resume_flag = 0x10000;

        /// Dr7 L`n`: enabled for this thread. The global enable bits G0-G3 are not used: the
        /// system may override them (SetThreadContext's documentation).
        constexpr auto local_enable(unsigned n) -> reg {
            return reg {1} << (2 * n);
        }

        /// Dr7 L`n` and G`n`.
        constexpr auto enable_bits(unsigned n) -> reg {
            return reg {3} << (2 * n);
        }

        /// Dr7 R/W`n` and LEN`n`; zero is an execute breakpoint of length 1.
        constexpr auto condition_bits(unsigned n) -> reg {
            return reg {0xF} << (16 + (4 * n));
        }

        /// Addresses each debug register remembers after it is freed.
        constexpr std::size_t k_retired = 8;

        /// One debug register as the library uses it, the same on every thread.
        struct dr_slot {
            /// The address armed in it, 0 while it is free.
            std::atomic<std::uintptr_t> address {0};
            /// The last k_retired addresses it was armed for and has been freed from: a thread
            /// that the freeing could not reach, or whose saved context brings the register
            /// back, still has one of them, and its hit is the library's.
            std::array<std::atomic<std::uintptr_t>, k_retired> retired {};
            /// Where the next freed address goes in `retired`, modulo k_retired.
            std::atomic<std::size_t> retired_next {0};
        };

        static_assert(std::atomic<std::uintptr_t>::is_always_lock_free);

        /// Written only while the freeze lock is held and every other thread is suspended (by
        /// the helper thread of arm, refresh and disarm); read by the handler.
        constinit std::array<dr_slot, k_slots> g_slots {};

        auto dr_of(CONTEXT &ctx, unsigned n) -> reg & {
            switch (n) {
                case 0:
                    return ctx.Dr0;
                case 1:
                    return ctx.Dr1;
                case 2:
                    return ctx.Dr2;
                default:
                    return ctx.Dr3;
            }
        }

        auto dr_of(const CONTEXT &ctx, unsigned n) -> reg {
            // Reads only; the overload above does not write.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
            return dr_of(const_cast<CONTEXT &>(ctx), n);
        }

        auto has_debug_registers(const CONTEXT &ctx) -> bool {
            return (ctx.ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS;
        }

        /// Whether `ctx` has slot `n` set for `address`, as the library arms it.
        auto armed_for(const CONTEXT &ctx, unsigned n, std::uintptr_t address) -> bool {
            return dr_of(ctx, n) == address && (ctx.Dr7 & local_enable(n)) != 0 &&
                   (ctx.Dr7 & condition_bits(n)) == 0;
        }

        /// Whether `address` in slot `n` is the library's: what the slot is armed for now, or
        /// one of the addresses it was freed from.
        auto is_ours(unsigned n, std::uintptr_t address) -> bool {
            if (address == 0) {
                return false;
            }
            const dr_slot &slot = g_slots.at(n);
            return slot.address.load() == address ||
                   std::ranges::any_of(slot.retired, [address](const auto &r) -> bool {
                       return r.load() == address;
                   });
        }

        /// Whether slot `n` of `ctx` is in use by somebody other than the library: enabled at a
        /// nonzero address that is not the library's in that slot. A register enabled at 0
        /// cannot fire in a user process, so it is nobody's.
        auto foreign_use(const CONTEXT &ctx, unsigned n) -> bool {
            return (ctx.Dr7 & enable_bits(n)) != 0 && dr_of(ctx, n) != 0 &&
                   !is_ours(n, dr_of(ctx, n));
        }

        auto ip_of(const CONTEXT &ctx) -> std::uintptr_t {
#ifdef SHNG_ARCH_X64
            return ctx.Rip;
#else
            return ctx.Eip;
#endif
        }

        /// Whether `address` is the library's in any slot.
        auto is_ours_anywhere(std::uintptr_t address) -> bool {
            for (unsigned n = 0; n < k_slots; ++n) {
                if (is_ours(n, address)) {
                    return true;
                }
            }
            return false;
        }

        /// A thread whose debug registers a freeze wrote while it stood at `address`, so that a
        /// single step it dispatches there may carry the registers the freeze wrote instead of
        /// the ones that fired.
        struct rewrite {
            /// 0 while the entry is free.
            std::atomic<std::uint32_t>  thread {0};
            std::atomic<std::uintptr_t> address {0};
        };

        /// An entry (T, A) exists only if a freeze wrote T's debug registers while T's captured
        /// IP was A, A has been the library's ever since, and T has dispatched no single step
        /// since. A later freeze keeps it wherever it finds T: T may be past the building of
        /// the exception context that freeze rewrote, on its way to the handler. A freeze frees
        /// it once T is gone or A is no longer the library's, and the handler frees it on the
        /// next single step T dispatches, whatever that step turns out to be. Written by a
        /// freeze, except that the handler frees the entry of its own thread.
        constinit std::array<rewrite, k_max_threads> g_rewrites {};
        /// One past the highest entry in use, which bounds the handler's scan.
        constinit std::atomic<std::size_t> g_rewrites_end {0};

        /// Frees every entry whose thread is not among the live `threads`, or whose address is
        /// no longer the library's.
        void note_rewrites_begin(std::span<const frozen_thread> threads) {
            const std::size_t end      = g_rewrites_end.load();
            std::size_t       kept_end = 0;
            for (std::size_t i = 0; i < end; ++i) {
                rewrite            &r  = g_rewrites.at(i);
                const std::uint32_t id = r.thread.load();
                if (id == 0) {
                    continue;
                }
                const std::uintptr_t address = r.address.load();
                const auto t = std::ranges::find_if(threads, [id](const frozen_thread &f) -> bool {
                    return f.id == id;
                });
                if (t != threads.end() && t->live && is_ours_anywhere(address)) {
                    kept_end = i + 1;
                } else {
                    r.thread.store(0);
                }
            }
            g_rewrites_end.store(kept_end);
        }

        /// Whether thread `id` has an entry.
        auto has_rewrite(std::uint32_t id) -> bool {
            const std::size_t end = g_rewrites_end.load();
            for (std::size_t i = 0; i < end; ++i) {
                if (g_rewrites.at(i).thread.load() == id) {
                    return true;
                }
            }
            return false;
        }

        /// Whether the table holds the entries it has and one more for every live thread in
        /// `threads` without one that may get one in a job for `address`: a thread standing at
        /// an address of the library's, or at `address`.
        auto rewrites_fit(std::span<const frozen_thread> threads, std::uintptr_t address) -> bool {
            const std::size_t end    = g_rewrites_end.load();
            std::size_t       needed = 0;
            for (std::size_t i = 0; i < end; ++i) {
                if (g_rewrites.at(i).thread.load() != 0) {
                    ++needed;
                }
            }
            for (const frozen_thread &t : threads) {
                const std::uintptr_t ip = ip_of(t.ctx);
                if (t.live && (ip == address || is_ours_anywhere(ip)) && !has_rewrite(t.id)) {
                    ++needed;
                }
            }
            return needed <= g_rewrites.size();
        }

        /// Records that a freeze wrote the debug registers of `t`, if it stands at an address
        /// of the library's, replacing the entry it has.
        void note_rewrite(const frozen_thread &t) {
            const std::uintptr_t at = ip_of(t.ctx);
            if (!is_ours_anywhere(at)) {
                return;
            }
            const std::size_t end   = g_rewrites_end.load();
            std::size_t       spare = end;
            for (std::size_t i = 0; i < end; ++i) {
                rewrite &r = g_rewrites.at(i);
                if (r.thread.load() == t.id) {
                    r.address.store(at);
                    return;
                }
                if (spare == end && r.thread.load() == 0) {
                    spare = i;
                }
            }
            if (spare == end) {
                // rewrites_fit() leaves room for every thread that gets here.
                g_rewrites_end.store(end + 1);
            }
            rewrite &r = g_rewrites.at(spare);
            r.address.store(at);
            r.thread.store(t.id);
        }

        /// Frees the entry of `thread`, if it has one, and returns whether it was for
        /// `address`.
        auto take_rewrite(std::uint32_t thread, std::uintptr_t address) -> bool {
            const std::size_t end = g_rewrites_end.load();
            for (std::size_t i = 0; i < end; ++i) {
                rewrite &r = g_rewrites.at(i);
                if (r.thread.load() != thread) {
                    continue;
                }
                const std::uintptr_t held     = r.address.load();
                std::uint32_t        expected = thread;
                return r.thread.compare_exchange_strong(expected, 0) && held == address;
            }
            return false;
        }

        /// Frees slot `n` from `address`, which it remembers first, so that no hit of a thread
        /// that still has it goes unrecognised in between.
        void retire(unsigned n, std::uintptr_t address) {
            dr_slot &slot = g_slots.at(n);
            // Already remembered: taking another entry would evict another owner's address.
            if (std::ranges::none_of(slot.retired, [address](const auto &r) -> bool {
                    return r.load() == address;
                })) {
                const std::size_t at = slot.retired_next.fetch_add(1) % k_retired;
                slot.retired.at(at).store(address);
            }
            slot.address.store(0);
        }

        /// Slot `n` of `ctx` set for `address`, or cleared for 0.
        void put(CONTEXT &ctx, unsigned n, std::uintptr_t address) {
            dr_of(ctx, n) = static_cast<reg>(address);
            ctx.Dr7 &= ~(enable_bits(n) | condition_bits(n));
            if (address != 0) {
                ctx.Dr7 |= local_enable(n);
            }
        }

        /// The slot armed for `address`, if any.
        auto slot_of(std::uintptr_t address) -> std::optional<unsigned> {
            for (unsigned n = 0; n < k_slots; ++n) {
                if (g_slots.at(n).address.load() == address) {
                    return n;
                }
            }
            return std::nullopt;
        }

        enum class written : std::uint8_t { done, gone, failed };

        /// Writes slot `n` of suspended thread `t` for `address` (0 clears it), starting from
        /// the debug registers captured in `t.ctx`, which stay as they were, and reads them back.
        /// `failed` leaves the error in `os_code`: the thread's own, or ERROR_NOT_SUPPORTED if
        /// the system took the registers but they did not stick.
        auto write(const frozen_thread &t,
                   unsigned             n,
                   std::uintptr_t       address,
                   std::uint32_t       &os_code) -> written {
            CONTEXT ctx      = t.ctx;
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            put(ctx, n, address);
            if (SetThreadContext(t.handle, &ctx) == 0) {
                os_code = GetLastError();
                return thread_ended(t.handle) ? written::gone : written::failed;
            }
            note_rewrite(t);
            CONTEXT back {};
            back.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(t.handle, &back) == 0) {
                os_code = GetLastError();
                return thread_ended(t.handle) ? written::gone : written::failed;
            }
            const bool stuck = address != 0 ? armed_for(back, n, address)
                                            : (back.Dr7 & enable_bits(n)) == 0;
            if (!stuck) {
                os_code = ERROR_NOT_SUPPORTED;
                return written::failed;
            }
            return written::done;
        }

        /// Whether arm_threads() writes thread `t`, which it does to every live thread that
        /// does not have slot `n` set for `address` yet.
        auto needs_arming(const frozen_thread &t, unsigned n, std::uintptr_t address) -> bool {
            return t.live && !armed_for(t.ctx, n, address);
        }

        /// Puts the debug registers of the threads arm_threads() wrote, or tried to, before it
        /// failed back as they were captured.
        void undo(std::span<const frozen_thread> threads, unsigned n, std::uintptr_t address) {
            for (const frozen_thread &t : threads) {
                if (needs_arming(t, n, address)) {
                    CONTEXT ctx      = t.ctx;
                    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (SetThreadContext(t.handle, &ctx) != 0) {
                        note_rewrite(t);
                    }
                }
            }
        }

        /// Arms slot `n` for `address` on every frozen thread that does not have it yet. On a
        /// failure, or when the slot is somebody else's on one of them, puts back every thread
        /// this call armed and fails.
        auto arm_threads(std::span<frozen_thread> threads, unsigned n, std::uintptr_t address)
            -> std::expected<void, error> {
            for (std::size_t i = 0; frozen_thread &t : threads) {
                if (needs_arming(t, n, address)) {
                    if (foreign_use(t.ctx, n)) {
                        undo(threads.first(i), n, address);
                        return make_error(errc::not_enough_space, address);
                    }
                    std::uint32_t os_code = 0;
                    switch (write(t, n, address, os_code)) {
                        case written::done:
                            break;
                        case written::gone:
                            t.live = false;
                            break;
                        case written::failed:
                            // This thread too: a write whose read-back did not match may have
                            // been taken in part.
                            undo(threads.first(i + 1), n, address);
                            return make_error(errc::not_supported, address, os_code);
                    }
                }
                ++i;
            }
            return {};
        }

        enum class job_kind : std::uint8_t { arm, refresh, disarm };

        /// What the helper thread does, and what it found.
        struct job {
            job_kind                   kind {};
            std::uintptr_t             address {};
            const options             *opts {};
            std::expected<void, error> result;
        };

        auto arm(std::uintptr_t address, std::span<frozen_thread> threads)
            -> std::expected<void, error> {
            unsigned used = 0;
            for (unsigned n = 0; n < k_slots; ++n) {
                if (g_slots.at(n).address.load() != 0) {
                    used |= 1U << n;
                }
            }
            for (const frozen_thread &t : threads) {
                for (unsigned n = 0; t.live && n < k_slots; ++n) {
                    if (foreign_use(t.ctx, n)) {
                        used |= 1U << n;
                    }
                }
            }
            unsigned n = 0;
            while (n < k_slots && (used & (1U << n)) != 0) {
                ++n;
            }
            if (n == k_slots) {
                return make_error(errc::not_enough_space, address);
            }
            dr_slot &slot = g_slots.at(n);
            slot.address.store(address);
            auto r = arm_threads(threads, n, address);
            if (!r) {
                // Every thread is as it was, so nothing of this address is left anywhere.
                slot.address.store(0);
            }
            return r;
        }

        auto refresh(std::uintptr_t address, std::span<frozen_thread> threads)
            -> std::expected<void, error> {
            const std::optional<unsigned> n = slot_of(address);
            if (!n) {
                return {};
            }
            return arm_threads(threads, *n, address);
        }

        void disarm(std::uintptr_t address, std::span<frozen_thread> threads) {
            const std::optional<unsigned> n = slot_of(address);
            if (!n) {
                return;
            }
            for (const frozen_thread &t : threads) {
                if (t.live && dr_of(t.ctx, *n) == address && (t.ctx.Dr7 & enable_bits(*n)) != 0) {
                    std::uint32_t ignored = 0;
                    static_cast<void>(write(t, *n, 0, ignored));
                }
            }
            retire(*n, address);
        }

        auto run_job(job &j) -> std::expected<void, error> {
            return win_suspend_all_visit(
                // Both flags carry the architecture bit, which the check takes for a repeat.
                // NOLINTNEXTLINE(misc-redundant-expression)
                CONTEXT_DEBUG_REGISTERS | CONTEXT_CONTROL,
                [&j](std::span<frozen_thread> threads) -> std::expected<void, error> {
                    note_rewrites_begin(threads);
                    if (!rewrites_fit(threads, j.address)) {
                        return make_error(errc::not_enough_space, j.address);
                    }
                    switch (j.kind) {
                        case job_kind::arm:
                            return arm(j.address, threads);
                        case job_kind::refresh:
                            return refresh(j.address, threads);
                        case job_kind::disarm:
                            disarm(j.address, threads);
                            return {};
                    }
                    return {};
                },
                *j.opts,
                threads::enumerator::nt_get_next_thread);
        }

        auto WINAPI helper_main(void *param) -> DWORD {
            auto &j  = *static_cast<job *>(param);
            j.result = run_job(j);
            return 0;
        }

        /// Runs `j` on a new thread and waits for it. The calling thread is then one of the
        /// threads the job finds suspended: a thread cannot reliably set its own debug registers,
        /// and this way every thread, the caller included, is armed from one frozen listing.
        auto on_helper(job &j) -> std::expected<void, error> {
            HANDLE thread = CreateThread(nullptr, 0, &helper_main, &j, 0, nullptr);
            if (thread == nullptr) {
                return make_error(errc::thread_freeze_failed, j.address, GetLastError());
            }
            WaitForSingleObject(thread, INFINITE);
            CloseHandle(thread);
            return j.result;
        }
    } // namespace

    auto is_own_dr_hit(std::uintptr_t address, const CONTEXT &ctx, std::uint32_t thread) -> bool {
        // A rewritten context is the first single step its thread dispatches after the freeze,
        // so this step uses the thread's entry up whatever it turns out to be.
        const bool rewritten_here = take_rewrite(thread, address);
        if ((ctx.Dr6 & k_dr6_single_step) != 0 || !has_debug_registers(ctx)) {
            return false;
        }
        for (unsigned n = 0; n < k_slots; ++n) {
            if ((ctx.Dr6 & (reg {1} << n)) == 0 || dr_of(ctx, n) != address) {
                continue;
            }
            if (is_ours(n, address)) {
                return true;
            }
        }
        // No register's B bit accounts for the hit when a freeze armed or disarmed a slot on
        // this thread while the exception was on its way: Dr0-Dr3, Dr6 and Dr7 are then as the
        // freeze left them, which can be a cleared register with its B bit, or its enable bit,
        // still set, or the library's register put back with Dr6 cleared. Then the address
        // says whose it is if a freeze wrote this thread while it stood there, unless a register
        // enabled in Dr7 at a nonzero address vetoes it: one whose B bit is set in Dr6 (somebody
        // else's hit, or a stale bit: the library's own hit at this address is taken above), or
        // one that holds this address without it being the library's in that slot. A register
        // enabled at 0 cannot fire and vetoes nothing. A trap flag step on a thread without an
        // enabled debug register arrives with Dr6 clear as well; only the freeze tells the two
        // apart.
        for (unsigned n = 0; n < k_slots; ++n) {
            if ((ctx.Dr7 & enable_bits(n)) != 0 && dr_of(ctx, n) != 0 &&
                ((ctx.Dr6 & (reg {1} << n)) != 0 ||
                 (dr_of(ctx, n) == address && !is_ours(n, address)))) {
                return false;
            }
        }
        return rewritten_here && is_ours_anywhere(address);
    }

    void sync_debug_registers(CONTEXT &ctx) {
        if (!has_debug_registers(ctx)) {
            return;
        }
        for (unsigned n = 0; n < k_slots; ++n) {
            if (foreign_use(ctx, n)) {
                // Somebody else's: left as it is.
                continue;
            }
            const std::uintptr_t address = g_slots.at(n).address.load();
            if (address != 0) {
                put(ctx, n, address);
            } else if ((ctx.Dr7 & enable_bits(n)) != 0) {
                // Enabled and not foreign: at 0, or at an address the slot was freed from.
                put(ctx, n, 0);
            }
        }
    }

    void clear_dr_hits(CONTEXT &ctx) {
        ctx.Dr6 &= ~k_dr6_hits;
    }

    void set_resume_flag(CONTEXT &ctx) {
        ctx.EFlags |= k_resume_flag;
    }

    // The declarations are shared with Linux, which writes the record.
    // NOLINTNEXTLINE(misc-const-correctness)
    auto hw_arm(record &r, const options &o) -> std::expected<void, error> {
        job j {.kind = job_kind::arm, .address = r.trap_address, .opts = &o, .result = {}};
        return on_helper(j);
    }

    // NOLINTNEXTLINE(misc-const-correctness)
    auto hw_disarm(record &r, const options &o) -> std::expected<void, error> {
        job  j {.kind = job_kind::disarm, .address = r.trap_address, .opts = &o, .result = {}};
        auto result = on_helper(j);
        if (!result) {
            // No freeze: the slot is freed all the same, and remembers the address. A thread
            // that still has it takes its next hit as a left-over one, which runs the
            // instruction unhooked and clears the register on that thread.
            if (const std::optional<unsigned> n = slot_of(r.trap_address)) {
                retire(*n, r.trap_address);
            }
        }
        return result;
    }

    // NOLINTNEXTLINE(misc-const-correctness)
    auto hw_refresh(record &r, const options &o) -> std::expected<void, error> {
        job j {.kind = job_kind::refresh, .address = r.trap_address, .opts = &o, .result = {}};
        return on_helper(j);
    }
} // namespace shng::detail::bp
