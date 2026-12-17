#include "engine/breakpoint_registry.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <optional>
#include <span>
#include <thread>

#include <shng/config.hpp>
#include <shng/context.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

#ifdef SHNG_OS_WINDOWS
#    include <windows.h>
#    ifdef SHNG_DETAIL_BP_HANDLER
#        include "os/windows/teb.hpp"
#    endif
#else
#    include <cerrno>

#    include <pthread.h>

#    ifdef SHNG_OS_LINUX
#        include "os/linux/raw_syscall.hpp"
#    endif
#    include "os/posix/pid.hpp"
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
        };

        /// The address of a removed software hook, kept until k_max_tombstones later removals
        /// have overwritten it.
        struct tombstone {
            std::atomic<std::uintptr_t> address {0};
            /// The hook's record::in_two_byte_int3. Written while `address` is 0, so a reader
            /// that loads the same `address` before and after it has this hook's.
            std::atomic<bool> in_two_byte_int3 {false};
        };

        // The accesses below use the default sequentially consistent order. Two pairs need it:
        // a handler stores `users` and then loads `rec` while retract() stores `rec` and then
        // loads `users`, and at least one of the two must see the other's store. Everything
        // else rides along, since a trap costs a kernel round trip anyway.
        static_assert(std::atomic<std::uintptr_t>::is_always_lock_free);
        static_assert(std::atomic<record *>::is_always_lock_free);
        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
        static_assert(std::atomic<bool>::is_always_lock_free);

        constinit std::array<entry, k_max_breakpoints> g_entries {};
        /// A ring written at g_retractions.
        constinit std::array<tombstone, k_max_tombstones> g_tombstones {};
        /// One past the highest entry ever published, so a handler scans only those.
        constinit std::atomic<std::size_t> g_bound {0};
        /// Tombstones written so far; the next one goes to slot `g_retractions %
        /// k_max_tombstones`. Written under the writer lock, after the slot.
        constinit std::atomic<std::size_t> g_retractions {0};
        /// See publications(). Written under the writer lock.
        constinit std::atomic<std::uint32_t> g_publications {0};
        /// Serialises publish() and retract(), and is held across fork() (taken by the forking
        /// thread in the atfork prepare handler). Never taken by a handler.
        constinit std::atomic_flag g_writer {};

        void lock_writer() {
            while (g_writer.test_and_set(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
        }

        void unlock_writer() {
            g_writer.clear(std::memory_order_release);
        }

        struct writer_lock {
            writer_lock() { lock_writer(); }
            writer_lock(const writer_lock &)                     = delete;
            auto operator=(const writer_lock &) -> writer_lock & = delete;
            writer_lock(writer_lock &&)                          = delete;
            auto operator=(writer_lock &&) -> writer_lock &      = delete;
            ~writer_lock() { unlock_writer(); }
        };

        /// The calling thread's id; never 0.
        auto thread_id() -> std::uint32_t {
#if defined(SHNG_OS_WINDOWS) && defined(SHNG_DETAIL_BP_HANDLER)
            // Not GetCurrentThreadId, which the handler would trap on if it were hooked.
            return teb::thread_id();
#elifdef SHNG_OS_WINDOWS
            return static_cast<std::uint32_t>(GetCurrentThreadId());
#elifdef SHNG_OS_LINUX
            // Not libc's syscall(), which the handler would trap on if it were hooked.
            return linux_sys::gettid();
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
#ifdef SHNG_DETAIL_BP_HANDLER
            /// The last stale trap the thread was sent back to retry, the stack pointer of the
            /// frame that took it, and the state of the hook (or the registry) it was judged
            /// in; see retry_stale(). Used only by the thread itself.
            std::atomic<std::uintptr_t> stale_at {0};
            std::atomic<std::uintptr_t> stale_sp {0};
            std::atomic<std::uint32_t>  stale_publications {0};
            std::atomic<std::uint32_t>  stale_writes {0};
#endif
#ifdef SHNG_DETAIL_BP_RETURN_TRAPS
            /// The return and branch traps of that slot, copied from the record, and where
            /// each continues; see return_destination(). Used only by the thread itself.
            struct exit_trap {
                std::atomic<std::uintptr_t> at {0};
                std::atomic<std::uintptr_t> to {0};
            };
            std::array<exit_trap, 2> exits {};
#endif
        };

        constinit std::array<thread_state, k_max_threads> g_threads {};

        /// Clears everything `t` holds for its thread but `tid`.
        void forget(thread_state &t) {
            t.top = nullptr;
            t.leaving.store(nullptr);
#ifdef SHNG_DETAIL_BP_HANDLER
            t.stale_at.store(0);
            t.stale_sp.store(0);
            t.stale_publications.store(0);
            t.stale_writes.store(0);
#endif
#ifdef SHNG_DETAIL_BP_RETURN_TRAPS
            for (auto &x : t.exits) {
                x.at.store(0);
                x.to.store(0);
            }
#endif
        }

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

#if defined(SHNG_DETAIL_BP_HANDLER) && !defined(SHNG_OS_WINDOWS)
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
#endif

#ifdef SHNG_DETAIL_BP_HANDLER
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
                    forget(t);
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
#    ifndef SHNG_OS_WINDOWS
                    // Back in the handler, so the thread has left whatever it last left for.
                    // Not so on Windows, where code that is not the handler's runs between its
                    // return and the thread's resumption, and may trap in turn.
                    state_->leaving.store(nullptr);
#    endif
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

#ifndef SHNG_OS_WINDOWS
        /// Whether the atfork handlers are registered: k_fork_handlers_none, then the pid of
        /// the process one of whose threads is registering them, then k_fork_handlers_done for
        /// good. A child of fork() that inherits its parent's pid here takes it as none: the
        /// registering thread is not in the child. Not under g_writer: pthread_atfork takes
        /// libc's own atfork lock, which musl holds while it runs the prepare handlers, one of
        /// which takes g_writer.
        constexpr pid_t              k_fork_handlers_none = 0;
        constexpr pid_t              k_fork_handlers_done = -1;
        constinit std::atomic<pid_t> g_fork_handlers {k_fork_handlers_none};
        /// The id in the parent of the thread that forks, which holds g_writer across fork().
        // Written by the prepare handler under g_writer, read by the child handler.
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
        constinit std::uint32_t g_forking_tid {};

        void before_fork() {
            lock_writer();
            g_forking_tid = thread_id();
        }

        void after_fork_parent() {
            unlock_writer();
        }

        /// How many callbacks of `r` the thread of `t` is inside.
        auto frames_of(const thread_state &t, const record &r) -> std::uint32_t {
            std::uint32_t n = 0;
            for (const frame *f = t.top; f != nullptr; f = f->prev) {
                if (f->rec == &r) {
                    ++n;
                }
            }
            return n;
        }

        /// In the child of fork(), whose one thread is the one that forked: leaves the registry
        /// as that thread left it, with every other thread gone. No handler runs in the child,
        /// and the thread's callbacks are all a record is counted for: inside the handler it
        /// runs code that can fork only in a callback, except for a signal handler that
        /// interrupts it between acquire() and the callback or between the callback and
        /// release(), whose count is not kept. Async-signal-safe: the child of a multithreaded
        /// process may call nothing else.
        void after_fork_child() {
            // Running at all, the handlers are registered, whatever the child inherited.
            g_fork_handlers.store(k_fork_handlers_done, std::memory_order_release);
            thread_state *self = own_state(g_forking_tid);
            bool          full = true;
            for (thread_state &t : g_threads) {
                if (&t == self) {
                    continue;
                }
                if (t.tid.load() == 0) {
                    full = false;
                }
                t.tid.store(0);
                forget(t);
            }
            if (self != nullptr) {
                self->tid.store(thread_id());
            }
            // Without an entry the thread is in no callback if one was free at the fork: none is
            // ever freed but here, so one was free whenever it entered a callback, and it would
            // hold it. With every entry taken it may be in an untracked callback, which no
            // count tells apart, so the counts are left alone. The exception is a child that
            // kept the counts that way: it has free entries from here on, so a second fork from
            // the same untracked callback zeroes the counts while the thread is still inside.
            const bool known = self != nullptr || !full;
            for (entry &e : g_entries) {
                e.users.store(0);
                if (record *r = e.rec.load(); r != nullptr && known) {
                    r->active.store(self != nullptr ? frames_of(*self, *r) : 0);
                }
            }
#    ifdef SHNG_DETAIL_BP_HANDLER
            g_probe_users.store(0);
            g_settling.rec.store(nullptr);
            handler_after_fork_child();
#    endif
            unlock_writer();
        }

        /// Registers the atfork handlers once, without g_writer held. Fails with the error of
        /// pthread_atfork, after which a later call tries again.
        auto ensure_fork_handlers() -> std::expected<void, error> {
            for (;;) {
                pid_t state = g_fork_handlers.load(std::memory_order_acquire);
                if (state == k_fork_handlers_done) {
                    return {};
                }
                const pid_t self = posix::self_pid();
                if (state == self) {
                    std::this_thread::yield();
                    continue;
                }
                if (g_fork_handlers.compare_exchange_weak(state,
                                                          self,
                                                          std::memory_order_acquire,
                                                          std::memory_order_relaxed)) {
                    break;
                }
            }
            if (const int e = pthread_atfork(&before_fork, &after_fork_parent, &after_fork_child);
                e != 0) {
                g_fork_handlers.store(k_fork_handlers_none, std::memory_order_release);
                return make_error(e == ENOMEM ? errc::bad_allocation : errc::not_supported,
                                  0,
                                  static_cast<std::uint32_t>(e));
            }
            g_fork_handlers.store(k_fork_handlers_done, std::memory_order_release);
            return {};
        }
#endif
    } // namespace

    auto publish(record &r) -> std::expected<void, error> {
        const auto address = r.trap_address;
        if (address == 0) {
            return make_error(errc::invalid_argument);
        }
#ifndef SHNG_OS_WINDOWS
        if (auto registered = ensure_fork_handlers(); !registered) {
            return registered;
        }
        if (auto registered = freeze::ensure_fork_handler(); !registered) {
            return registered;
        }
#endif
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
                if (free == nullptr) {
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
        free->rec.store(&r);
        free->address.store(address);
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
            // The tombstone first, so a handler never finds the address in neither place. A
            // hardware breakpoint wrote nothing, so a trap there later is not a stale one of
            // its; the perf handler knows its own traps without the registry.
            if (r.kind == breakpoint_kind::software) {
                const std::size_t n = g_retractions.load();
                // Index reduced modulo the capacity.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                tombstone &t = g_tombstones[n % k_max_tombstones];
                t.address.store(0);
                t.in_two_byte_int3.store(r.in_two_byte_int3.load());
                t.address.store(r.trap_address);
                g_retractions.store(n + 1);
            }
            found->address.store(0);
            found->rec.store(nullptr);
        }
        // A handler that loaded `rec` before the store above holds `users` until it has counted
        // itself in the record. The entry may be published again meanwhile; a handler still
        // holding `users` for the old address then drops the new record by its address.
        while (found->users.load() != 0) {
            std::this_thread::yield();
        }
    }

    auto published_in(std::uintptr_t lo, std::uintptr_t hi) -> std::uintptr_t {
        const auto bound = g_bound.load();
        for (std::size_t i = 0; i < bound; ++i) {
            // Index bounded by g_bound, which never exceeds the capacity.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::uintptr_t a = g_entries[i].address.load();
            if (a != 0 && a >= lo && a < hi) {
                return a;
            }
        }
        return 0;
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

#    ifndef SHNG_OS_WINDOWS
        /// Yields, then sleeps, between looks at another thread.
        void pause(std::uint32_t spins) {
            if (spins < 64) {
                std::this_thread::yield();
            } else {
                std::this_thread::sleep_for(std::chrono::microseconds {200});
            }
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
                    pause(spins);
                }
            }
            return true;
        }
#    endif
    } // namespace

#    ifndef SHNG_OS_WINDOWS
    auto settle_marked(const record &r, const slot_exit &slot, int signal_offset, const options &o)
        -> bool {
        // One settling record and one probe signal at a time, under the freeze lock, and no
        // freeze meanwhile, which would find its only free signal taken.
        if (!open_probe(signal_offset)) {
            return false;
        }
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds {o.freeze_timeout_ms};
        // The slot before the record: a probe handler that finds the record finds its slot.
        g_settling.slot = slot;
        g_settling.rec.store(&r);
        const bool settled = ask_marked(r, deadline);
        // No probe handler acts on `r` or reads `slot` after this: one that loaded the
        // record before the store is still counted, and is waited for.
        g_settling.rec.store(nullptr);
        while (g_probe_users.load() != 0) {
            std::this_thread::yield();
        }
        // Only now the signal: every probe was queued above, so discarding what is
        // pending leaves none that could reach whatever takes the signal next.
        close_probe();
        return settled;
    }
#    endif
#endif

    auto settle(const record                     &r,
                [[maybe_unused]] const slot_exit &slot,
                [[maybe_unused]] int              signal_offset,
                [[maybe_unused]] const options   &o) -> bool {
        if (r.untracked.load()) {
            return false;
        }
#ifdef SHNG_DETAIL_BP_HANDLER
        bool marked = false;
        // Written on POSIX only.
        // NOLINTNEXTLINE(misc-const-correctness)
        for (thread_state &t : g_threads) {
            if (t.leaving.load() != &r) {
                continue;
            }
#    ifndef SHNG_OS_WINDOWS
            if (t.tid.load() == thread_id()) {
                // The caller is here, not on its way out of a handler. On Windows it can be
                // both, called by code the system runs on that way, which settle_marked()
                // tells apart.
                clear_mark(t, r);
                continue;
            }
#    endif
            marked = true;
        }
        if (!marked) {
            return true;
        }
        // One settle at a time, and none during a freeze.
        if (!freeze_lock_try_acquire(o.lock_timeout_ms)) {
            return false;
        }
        const bool settled = settle_marked(r, slot, signal_offset, o);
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

    auto acquire(std::uintptr_t trap_address, breakpoint_kind kind) -> found {
        const auto bound = g_bound.load();
        for (std::size_t i = 0; i < bound; ++i) {
            // Index bounded by g_bound, which never exceeds the capacity.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            entry &e = g_entries[i];
            if (e.address.load() != trap_address) {
                continue;
            }
            e.users.fetch_add(1);
            // Holding `users` keeps retract() of whatever record is loaded now from returning,
            // so the record is alive until the count below is in place.
            record *r = e.rec.load();
            if (r != nullptr && r->trap_address == trap_address) {
                if (r->kind != kind) {
                    e.users.fetch_sub(1);
                    continue;
                }
                if (r->armed.load()) {
                    r->active.fetch_add(1);
                    e.users.fetch_sub(1);
                    return {.state = lookup::dispatch, .rec = r};
                }
                const std::uint32_t writes   = r->trap_writes.load();
                const bool          two_byte = r->in_two_byte_int3.load();
                e.users.fetch_sub(1);
                return {
                    .state            = lookup::unarmed,
                    .rec              = nullptr,
                    .trap_writes      = writes,
                    .in_two_byte_int3 = two_byte,
                };
            }
            // Retracted between the two loads; its tombstone is in place by now.
            e.users.fetch_sub(1);
        }
        // No live record: the tombstones, newest first. A slot overwritten under the scan is a
        // miss. The count is loaded after the entries, so it covers every removal whose entry
        // the scan found empty.
        const std::size_t retractions = g_retractions.load();
        const std::size_t written     = std::min(retractions, k_max_tombstones);
        for (std::size_t i = 1; i <= written; ++i) {
            // Index reduced modulo the capacity.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const tombstone &t = g_tombstones[(retractions - i) % k_max_tombstones];
            if (t.address.load() != trap_address) {
                continue;
            }
            const bool two_byte = t.in_two_byte_int3.load();
            if (t.address.load() == trap_address) {
                return {.state = lookup::retired, .rec = nullptr, .in_two_byte_int3 = two_byte};
            }
        }
        return {.state = lookup::unknown, .rec = nullptr};
    }

    void release(record &r) {
        r.active.fetch_sub(1);
    }

#if defined(SHNG_DETAIL_BP_HANDLER) && !defined(SHNG_OS_WINDOWS)
    void answer_probe(std::uintptr_t ip, function_ref<void(std::uintptr_t)> move) {
        g_probe_users.fetch_add(1);
        const record *r    = g_settling.rec.load();
        thread_state *self = own_state(thread_id());
        thread_state *t    = r != nullptr ? self : nullptr;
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
#endif

#ifdef SHNG_DETAIL_BP_HANDLER
    auto own_thread() -> std::optional<tracked> {
        const auto          tid   = thread_id();
        const thread_state *t     = own_state(tid);
        const bool          fresh = t == nullptr;
        if (fresh) {
            t = claim_state(tid);
        }
        if (t == nullptr) {
            return std::nullopt;
        }
        return tracked {.index = static_cast<std::size_t>(t - g_threads.data()), .fresh = fresh};
    }

    auto marked_thread(std::size_t index, const record &r) -> std::uint32_t {
        // Index is below k_max_threads, as own_thread() hands it out.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        const thread_state &t = g_threads[index];
        return t.leaving.load() == &r ? t.tid.load() : 0;
    }

    void clear_mark(std::size_t index, const record &r) {
        // Index is below k_max_threads, as own_thread() hands it out.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        clear_mark(g_threads[index], r);
    }

    namespace {
        /// Whether a trap byte seen between the lookups `first` and `second`, neither of
        /// which found an armed hook, was certainly not written by a breakpoint hook;
        /// `before` and `after` are publications() around the two lookups. Anything short of
        /// certain is retried: the thread takes the trap again.
        auto foreign_trap(const found  &first,
                          const found  &second,
                          std::uint32_t before,
                          std::uint32_t after) -> bool {
            if (before != after || (before & 1U) != 0) {
                // A hook entered the registry meanwhile and may have written the trap.
                return false;
            }
            if (second.state == lookup::unarmed) {
                // The same hook both times, as none was published in between. Its trap was
                // not in memory at either lookup, and was not written and removed in between.
                return first.state == lookup::unarmed && first.trap_writes == second.trap_writes &&
                       (second.trap_writes & 1U) == 0;
            }
            // No hook at the address now. If there was none before the byte was read either,
            // none wrote it; one that was there then may have, before it was removed.
            return first.state != lookup::unarmed;
        }

        /// Whether a thread that took a trap at `code`, where a hook's trap was (`first`
        /// unarmed or retired) and is no longer, should run the restored instruction again.
        /// Once per state and frame: an instruction that faults by itself (ARM32: one the CPU
        /// does not implement) would otherwise be retried for ever. The state is publications()
        /// and, for an unarmed hook, its trap_writes; each is even while nothing is being published
        /// and the trap is neither in memory nor about to be, and they tell apart every record
        /// that has been at the address (the hook's counters alone do not: a new hook's start
        /// from zero). `before` is publications() from before the lookup that found `first`:
        /// the lookup describes a state only if no publication began or ended around it, as a
        /// hook published meanwhile at the address may have been missed by it. The thread
        /// records the address, `sp` and the state when it is sent back; the same thread
        /// faulting there again with the same `sp` in the same state means the instruction
        /// itself faulted, and it is passed on. A refault resumes the frame that took the trap
        /// with its stack pointer unchanged, while a trap taken in a nested signal frame has
        /// another, so the frames are retried apart. While the state is changing, and for a
        /// thread with no tracking entry, the trap is retried as before.
        auto retry_stale(std::uintptr_t code,
                         std::uintptr_t sp,
                         const found   &first,
                         std::uint32_t  before) -> bool {
            const std::uint32_t published = publications();
            // A retired hook has no count of its own; an odd value stands for it, which no
            // even trap_writes equals.
            const std::uint32_t writes = first.state == lookup::retired ? ~std::uint32_t {0}
                                                                        : first.trap_writes;
            if (published != before || (published & 1U) != 0 ||
                (first.state != lookup::retired && (writes & 1U) != 0)) {
                return true;
            }
            thread_state *t = own_or_claim_state();
            if (t == nullptr) {
                return true;
            }
            if (t->stale_at.load() == code && t->stale_sp.load() == sp &&
                t->stale_publications.load() == published && t->stale_writes.load() == writes) {
                return false;
            }
            t->stale_at.store(code);
            t->stale_sp.store(sp);
            t->stale_publications.store(published);
            t->stale_writes.store(writes);
            return true;
        }
    } // namespace

    auto resolve(std::uintptr_t trap_address, std::uintptr_t trapped_sp) -> resolution {
        const std::uintptr_t code = trap_code(trap_address);
#    ifdef SHNG_DETAIL_BP_RETURN_TRAPS
        if (const std::uintptr_t to = return_destination(code); to != 0) {
            return {.what = verdict::leave, .to = to};
        }
#    endif
        const std::uint32_t before = publications();
        const found         first  = acquire(code);
        if (first.state == lookup::dispatch) {
            return {.what = verdict::run, .rec = first.rec};
        }
#    ifdef SHNG_DETAIL_BP_RETURN_TRAPS
        // An untracked thread's way out of a slot, which only the trap itself tells. No hook
        // is armed on a slot's trap, so the dispatch above never reads memory.
        if (const std::uintptr_t to = return_literal(code); to != 0) {
            return {.what = verdict::leave, .to = to};
        }
#    endif
        // The instruction at `code`, and on x86 the byte before it when that is on the same
        // page, for the two-byte INT 3.
        const std::size_t           lead = (code & (k_min_page - 1)) != 0 ? 1 : 0;
        std::array<std::uint8_t, 5> window {};
        const std::size_t           got = peek(code - lead, std::span {window}.first(lead + 4));
        if (got <= lead) {
            // Unmapped since the trap, inaccessible or execute-only; or, on Windows, an
            // address a breakpoint exception raised by software carries. No thread can resume
            // there and run the instruction either.
            return {.what = verdict::pass};
        }
        const std::span<const std::uint8_t> at {std::span {window}.subspan(lead, got - lead)};
#    if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        if (is_two_byte_int3(std::span {window}.first(lead + 1)) && !first.in_two_byte_int3) {
            // Reported as a trap at its second byte, which may be where a hook's trap was. No
            // hook there saw this layout when it was planned, so it is not a stale trap, which
            // would be resumed in the middle of the instruction.
            return {.what = verdict::pass};
        }
#    endif
        if (!is_trap(trap_address, at)) {
            // Never a hook's address: some other trap that only looks like a breakpoint from
            // what the OS reports. Otherwise stale: the hook was disabled or removed after this
            // thread trapped, and the instruction is back; it runs again, unless it is what
            // faulted.
            if (first.state == lookup::unknown) {
                return {.what = verdict::pass};
            }
            const bool retry = retry_stale(code, trapped_sp, first, before);
            return {.what = retry ? verdict::resume : verdict::pass};
        }
        // A trap byte no armed hook owned at the first lookup. It may belong to a hook armed
        // since, which the second lookup finds, because a hook is armed before its trap is
        // written.
        const found second = acquire(code);
        if (second.state == lookup::dispatch) {
            return {.what = verdict::run, .rec = second.rec};
        }
        // Foreign: a trap nobody here wrote, which includes the program's own trap
        // instruction under a hook that is not armed, and one written over such a hook's
        // address. Otherwise the trap of a hook that is being enabled, disabled or created as
        // this runs, or may be: taken again, by then it is dispatched, gone, or told apart.
        const bool foreign = foreign_trap(first, second, before, publications());
        return {.what = foreign ? verdict::pass : verdict::resume};
    }

#    ifdef SHNG_DETAIL_BP_RETURN_TRAPS
    namespace {
        /// Copies the traps of the slot of `r` into the calling thread's entry `t`.
        void keep_exits(thread_state &t, const record &r) {
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            t.exits[0].to.store(r.resume);
            t.exits[0].at.store(r.return_trap);
            t.exits[1].to.store(r.branch_target);
            t.exits[1].at.store(r.branch_trap);
            // NOLINTEND(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
    } // namespace

    auto keep_exit_traps(const record &r) -> bool {
        thread_state *t = own_or_claim_state();
        if (t == nullptr) {
            return false;
        }
        keep_exits(*t, r);
        return true;
    }

    auto return_destination(std::uintptr_t trap) -> std::uintptr_t {
        if (thread_state *t = own_state(thread_id()); t != nullptr) {
            for (const auto &x : t->exits) {
                if (x.at.load() == trap) {
                    const std::uintptr_t to = x.to.load();
                    // A pass through a slot leaves by one exit, and begin_exit() refills both
                    // for the next; kept, they could redirect a foreign trap written later
                    // where the freed slot was.
                    for (auto &y : t->exits) {
                        y.at.store(0);
                        y.to.store(0);
                    }
                    return to;
                }
            }
        }
        return 0;
    }
#    endif

    void begin_exit(record &r) {
        if (thread_state *t = own_or_claim_state(); t != nullptr) {
#    ifdef SHNG_DETAIL_BP_RETURN_TRAPS
            keep_exits(*t, r);
#    endif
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
