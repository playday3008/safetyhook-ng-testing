#include "engine/breakpoint_registry.hpp"

#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <thread>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/detail/breakpoint.hpp>
#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#ifdef SHNG_OS_WINDOWS
#    include <windows.h>
#else
#    include "policy/posix/signal_freeze.hpp"
#endif

namespace shng::detail::bp {
    namespace {
        /// One registry entry. `address` is what a handler scans for; `rec` is what it uses,
        /// and only while it holds `users`.
        struct entry {
            std::atomic<std::uintptr_t> address {0};
            std::atomic<record *>       rec {nullptr};
            /// Handlers between reading `rec` and counting themselves in the record.
            std::atomic<std::uint32_t> users {0};
            /// The address the entry last held, kept after retract() until the entry is
            /// published again: the evidence that a trap there is a stale one of ours.
            std::atomic<std::uintptr_t> last_address {0};
            /// When the entry was last retracted, in retractions; 0 if never. Written under
            /// the writer lock. publish() takes the free entry retracted longest ago, so a
            /// tombstone outlives as many later hooks as there are free entries.
            std::uint64_t retired_at {};
        };

        // The accesses below use the default sequentially consistent order. Two pairs need it:
        // a handler stores `users` and then loads `rec` while retract() stores `rec` and then
        // loads `users`, and at least one of the two must see the other's store. Everything
        // else rides along, since a trap costs a kernel round trip anyway.
        static_assert(std::atomic<std::uintptr_t>::is_always_lock_free);
        static_assert(std::atomic<record *>::is_always_lock_free);
        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);

        constinit std::array<entry, k_max_breakpoints> g_entries {};
        /// One past the highest entry ever published, so a handler scans only those.
        constinit std::atomic<std::size_t> g_bound {0};
        /// Retractions so far. Written under the writer lock.
        constinit std::uint64_t g_retractions {0};
        /// See publications(). Written under the writer lock.
        constinit std::atomic<std::uint32_t> g_publications {0};
        /// Serialises publish() and retract(). Never taken by a handler.
        constinit std::atomic_flag g_writer {};

        struct writer_lock {
            writer_lock() {
                while (g_writer.test_and_set(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
            }
            writer_lock(const writer_lock &)                     = delete;
            auto operator=(const writer_lock &) -> writer_lock & = delete;
            writer_lock(writer_lock &&)                          = delete;
            auto operator=(writer_lock &&) -> writer_lock &      = delete;
            ~writer_lock() { g_writer.clear(std::memory_order_release); }
        };

        /// The calling thread's id; never 0.
        auto thread_id() -> std::uint32_t {
#ifdef SHNG_OS_WINDOWS
            return static_cast<std::uint32_t>(GetCurrentThreadId());
#else
            return static_cast<std::uint32_t>(freeze::self());
#endif
        }

        /// One callback in progress, on the stack of the thread running it.
        struct frame {
            const record *rec {};
            const frame  *prev {};
        };

        /// What the registry tracks per thread that has taken a breakpoint trap. `tid` is
        /// claimed by that thread (0 when free) and kept, so the entry stays the thread's for
        /// later traps; `top`, the callbacks the thread is inside, innermost first, is touched
        /// only by it. Thread-local storage would do the same, but its dynamic models may
        /// allocate on first use, which a handler must not, and the static model cannot be
        /// loaded late on every libc.
        struct thread_state {
            std::atomic<std::uint32_t> tid {0};
            const frame               *top {};
            /// The record whose slot the thread last left the handler toward; see begin_exit().
            /// Only compared, never dereferenced, by anyone but the hook that owns the record.
            std::atomic<const record *> leaving {nullptr};
        };

        /// Threads that can be tracked at once. One beyond that runs its callback untracked:
        /// inside_own_callback() does not see it, and the slot of a hook it resumes into is
        /// leaked rather than freed.
        constexpr std::size_t k_max_threads = 1024;

        constinit std::array<thread_state, k_max_threads> g_threads {};

        /// The calling thread's entry, or null if it has none.
        auto own_state(std::uint32_t tid) -> thread_state * {
            for (std::size_t i = 0; i < k_max_threads; ++i) {
                // Index bounded by the modulo.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                thread_state &t = g_threads[(tid + i) % k_max_threads];
                if (t.tid.load() == tid) {
                    return &t;
                }
            }
            return nullptr;
        }

#ifdef SHNG_DETAIL_BP_HANDLER
        /// The record settle() is settling and its slot, for the probe handler. At most one:
        /// settle() holds the freeze lock while it is set. `slot` is written only while `rec`
        /// is null and read only after a non-null `rec`.
        struct settling {
            std::atomic<const record *> rec {nullptr};
            slot_exit                   slot {};
        };

        // Not const: settle() writes it.
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
        constinit settling g_settling {};
        /// Probe handlers that may be reading g_settling. A handler stores this and then loads
        /// `rec`; settle() stores `rec` and then loads this, so one of them sees the other.
        constinit std::atomic<std::uint32_t> g_probe_users {0};

        /// Claims an entry for the calling thread: a free one, else one whose thread is gone.
        auto claim_state(std::uint32_t tid) -> thread_state * {
            for (std::size_t i = 0; i < k_max_threads; ++i) {
                // Index bounded by the modulo.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                thread_state &t        = g_threads[(tid + i) % k_max_threads];
                std::uint32_t expected = 0;
                if (t.tid.compare_exchange_strong(expected, tid)) {
                    return &t;
                }
            }
            for (thread_state &t : g_threads) {
                std::uint32_t old = t.tid.load();
                if (old != 0 && thread_gone(old) && t.tid.compare_exchange_strong(old, tid)) {
                    // Whatever the dead thread left behind means nothing now.
                    t.top = nullptr;
                    t.leaving.store(nullptr);
                    return &t;
                }
            }
            return nullptr;
        }

        /// The calling thread's entry, claimed if it has none; null if the table is full of
        /// live threads.
        auto own_or_claim_state() -> thread_state * {
            const auto    tid = thread_id();
            thread_state *t   = own_state(tid);
            return t != nullptr ? t : claim_state(tid);
        }

        /// Marks the calling thread as inside the callback of a record for its lifetime.
        class callback_scope {
          public:
            explicit callback_scope(const record &r)
                : frame_ {.rec = &r, .prev = nullptr},
                  state_(own_or_claim_state()) {
                if (state_ != nullptr) {
                    // Back in the handler, so the thread has left whatever it last left for.
                    state_->leaving.store(nullptr);
                    frame_.prev = state_->top;
                    state_->top = &frame_;
                }
            }
            callback_scope(const callback_scope &)                     = delete;
            auto operator=(const callback_scope &) -> callback_scope & = delete;
            callback_scope(callback_scope &&)                          = delete;
            auto operator=(callback_scope &&) -> callback_scope &      = delete;
            ~callback_scope() {
                if (state_ != nullptr) {
                    state_->top = frame_.prev;
                }
            }

          private:
            frame         frame_;
            thread_state *state_ {};
        };
#endif
    } // namespace

    auto publish(record &r) -> std::expected<void, error> {
        const auto address = r.trap_address;
        if (address == 0) {
            return make_error(errc::invalid_argument);
        }
        const writer_lock lock;
        // Odd from here to the end of the function, whichever way it is left.
        const struct publishing {
            publishing() { g_publications.fetch_add(1); }
            publishing(const publishing &)                     = delete;
            auto operator=(const publishing &) -> publishing & = delete;
            publishing(publishing &&)                          = delete;
            auto operator=(publishing &&) -> publishing &      = delete;
            ~publishing() { g_publications.fetch_add(1); }
        } in_progress;
        entry      *free  = nullptr;
        std::size_t index = 0;
        for (std::size_t i = 0; i < k_max_breakpoints; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            entry &e = g_entries[i];
            if (e.rec.load() == nullptr) {
                if (free == nullptr || e.retired_at < free->retired_at) {
                    free  = &e;
                    index = i;
                }
            } else if (e.address.load() == address) {
                return make_error(errc::invalid_argument, address);
            }
        }
        if (free == nullptr) {
            return make_error(errc::not_enough_space, address);
        }
        // The record before the address: a handler that finds the address finds the record.
        // The tombstone goes last, so the entry's old address is known until the new one is.
        free->rec.store(&r);
        free->address.store(address);
        free->last_address.store(0);
        if (g_bound.load() <= index) {
            g_bound.store(index + 1);
        }
        return {};
    }

    void retract(record &r) {
        entry *found = nullptr;
        {
            const writer_lock lock;
            for (entry &e : g_entries) {
                if (e.rec.load() == &r) {
                    found = &e;
                    break;
                }
            }
            if (found == nullptr) {
                return;
            }
            // The tombstone first, so a handler never finds the address in neither place.
            found->last_address.store(r.trap_address);
            found->address.store(0);
            found->rec.store(nullptr);
            found->retired_at = ++g_retractions;
        }
        // A handler that loaded `rec` before the store above holds `users` until it has counted
        // itself in the record. The entry may be published again meanwhile; a handler still
        // holding `users` for the old address then drops the new record by its address.
        while (found->users.load() != 0) {
            std::this_thread::yield();
        }
    }

    void wait_idle(const record &r) {
        for (std::uint32_t spins = 0; r.active.load() != 0; ++spins) {
            if (spins < 64) {
                std::this_thread::yield();
            } else {
                std::this_thread::sleep_for(std::chrono::microseconds {200});
            }
        }
    }

#ifdef SHNG_DETAIL_BP_HANDLER
    namespace {
        /// Clears the mark of `t` if it is still `r`; if not, it changed meanwhile, which is
        /// as good.
        void clear_mark(thread_state &t, const record &r) {
            const record *expected = &r;
            t.leaving.compare_exchange_strong(expected, nullptr);
        }

        /// Probes every thread marked for `r` and waits for the marks to go. False at the
        /// deadline.
        auto ask_marked(const record &r, std::chrono::steady_clock::time_point deadline) -> bool {
            for (thread_state &t : g_threads) {
                // With `r` retracted and idle no thread can newly mark itself, so one pass
                // over the table sees every thread that did.
                if (t.leaving.load() != &r) {
                    continue;
                }
                const std::uint32_t tid = t.tid.load();
                if (tid == 0) {
                    clear_mark(t, r);
                    continue;
                }
                bool sent = false;
                for (std::uint32_t spins = 0; t.leaving.load() == &r; ++spins) {
                    if (!sent) {
                        const probe_result p = send_exit_probe(tid);
                        if (p == probe_result::gone) {
                            clear_mark(t, r);
                            break;
                        }
                        sent = p == probe_result::sent;
                    } else if (spins % 64 == 0 && thread_gone(tid)) {
                        // It died with the probe pending.
                        clear_mark(t, r);
                        break;
                    }
                    if (std::chrono::steady_clock::now() >= deadline) {
                        return false;
                    }
                    if (spins < 64) {
                        std::this_thread::yield();
                    } else {
                        std::this_thread::sleep_for(std::chrono::microseconds {200});
                    }
                }
            }
            return true;
        }
    } // namespace
#endif

    auto settle(const record                     &r,
                [[maybe_unused]] const slot_exit &slot,
                [[maybe_unused]] int              signal_offset,
                [[maybe_unused]] const options   &o) -> bool {
        if (r.untracked.load()) {
            return false;
        }
#ifdef SHNG_DETAIL_BP_HANDLER
        const std::uint32_t self   = thread_id();
        bool                marked = false;
        for (thread_state &t : g_threads) {
            if (t.leaving.load() != &r) {
                continue;
            }
            if (t.tid.load() == self) {
                // The caller is here, not on its way out of a handler.
                clear_mark(t, r);
            } else {
                marked = true;
            }
        }
        if (!marked) {
            return true;
        }
        // One settling record and one probe signal at a time, and no freeze meanwhile, which
        // would find its only free signal taken.
        if (!freeze_lock_try_acquire(o.lock_timeout_ms)) {
            return false;
        }
        bool settled = open_probe(signal_offset);
        if (settled) {
            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds {o.freeze_timeout_ms};
            // The slot before the record: a probe handler that finds the record finds its slot.
            g_settling.slot = slot;
            g_settling.rec.store(&r);
            settled = ask_marked(r, deadline);
            // No probe handler acts on `r` or reads `slot` after this: one that loaded the
            // record before the store is still counted, and is waited for.
            g_settling.rec.store(nullptr);
            while (g_probe_users.load() != 0) {
                std::this_thread::yield();
            }
            // Only now the signal: every probe was queued above, so discarding what is
            // pending leaves none that could reach whatever takes the signal next.
            close_probe();
        }
        freeze_lock_release();
        return settled;
#else
        return true;
#endif
    }

    auto inside_own_callback(const record &r) -> bool {
        const thread_state *state = own_state(thread_id());
        if (state == nullptr) {
            return false;
        }
        for (const frame *f = state->top; f != nullptr; f = f->prev) {
            if (f->rec == &r) {
                return true;
            }
        }
        return false;
    }

    auto publications() -> std::uint32_t {
        return g_publications.load();
    }

    auto acquire(std::uintptr_t trap_address) -> found {
        const auto bound   = g_bound.load();
        bool       retired = false;
        for (std::size_t i = 0; i < bound; ++i) {
            // Index bounded by g_bound, which never exceeds the capacity.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            entry &e = g_entries[i];
            if (e.address.load() != trap_address) {
                retired = retired || e.last_address.load() == trap_address;
                continue;
            }
            e.users.fetch_add(1);
            // Holding `users` keeps retract() of whatever record is loaded now from returning,
            // so the record is alive until the count below is in place.
            record *r = e.rec.load();
            if (r != nullptr && r->trap_address == trap_address) {
                if (r->armed.load()) {
                    r->active.fetch_add(1);
                    e.users.fetch_sub(1);
                    return {.state = lookup::dispatch, .rec = r};
                }
                const std::uint32_t writes = r->trap_writes.load();
                e.users.fetch_sub(1);
                return {.state = lookup::unarmed, .rec = nullptr, .trap_writes = writes};
            }
            e.users.fetch_sub(1);
            // Retracted between the two loads; its tombstone is in place by now.
            retired = retired || e.last_address.load() == trap_address;
        }
        return {.state = retired ? lookup::retired : lookup::unknown, .rec = nullptr};
    }

    void release(record &r) {
        r.active.fetch_sub(1);
    }

#ifdef SHNG_DETAIL_BP_HANDLER
    void answer_probe(std::uintptr_t ip, function_ref<void(std::uintptr_t)> move) {
        g_probe_users.fetch_add(1);
        const record *r = g_settling.rec.load();
        thread_state *t = r != nullptr ? own_state(thread_id()) : nullptr;
        // Running at all shows the thread has signals unblocked, so it has returned from the
        // handler it marked itself in, and `ip` is where it is.
        if (t != nullptr && t->leaving.load() == r) {
            const slot_exit &slot = g_settling.slot;
            bool             out  = ip < slot.begin || ip >= slot.end;
            for (const threads::ip_map &m : slot.maps) {
                if (out) {
                    break;
                }
                if (m.from == ip) {
                    move(m.to);
                    out = true;
                }
            }
            // Only once the context is out of the slot: the thread keeps every signal blocked
            // until it resumes there, so nothing else could move it.
            if (out) {
                clear_mark(*t, *r);
            }
        }
        g_probe_users.fetch_sub(1);
    }

    void begin_exit(record &r) {
        if (thread_state *t = own_or_claim_state(); t != nullptr) {
            t->leaving.store(&r);
        } else {
            r.untracked.store(true);
        }
    }

    // The record is the handler's to use, as acquire() hands it out; this path only reads it.
    // NOLINTNEXTLINE(misc-const-correctness)
    void dispatch(record &r, native_context &native) {
        context ctx {};
        load(native, ctx, r.slot_entry);
        {
            const callback_scope scope {r};
            r.fn(ctx, r.user);
        }
#    ifdef SHNG_ARCH_X64
        if (const auto slot = ctx.trampoline_rsp;
            slot != reinterpret_cast<std::uintptr_t>(&ctx.rip)) {
            // As the mid-hook stub's `mov rsp, S; ret`.
            ctx.rip = *reinterpret_cast<const std::uintptr_t *>(slot);
            set_sp(native, slot + sizeof(std::uintptr_t));
        }
#    elifdef SHNG_ARCH_X86
        if (const auto slot = ctx.trampoline_esp;
            slot != reinterpret_cast<std::uintptr_t>(&ctx.eip)) {
            ctx.eip = *reinterpret_cast<const std::uintptr_t *>(slot);
            set_sp(native, slot + sizeof(std::uintptr_t));
        }
#    endif
        store(ctx, native);
    }
#else
    auto ensure_handler() -> std::expected<void, error> {
        return make_error(errc::not_supported);
    }
#endif
} // namespace shng::detail::bp
