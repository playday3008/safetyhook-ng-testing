#include "os/windows/breakpoint_veh.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <chrono>
#include <expected>
#include <new>
#include <optional>
#include <thread>

#include <windows.h>

#include <shng/config.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/windows/teb.hpp"
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
#    include "os/windows/breakpoint_dr.hpp"
#endif

namespace shng::detail::bp {
    namespace {
#ifdef SHNG_DETAIL_BP_LANDINGS
        /// What a landing keeps for its thread; see breakpoint_veh.hpp.
        struct landing_data {
            std::uintptr_t            dest {};
            std::atomic<std::uint8_t> in_tail {0};
        };

        static_assert(std::atomic<std::uint8_t>::is_always_lock_free);
        // The landing's code writes the flag as a plain byte.
        static_assert(sizeof(std::atomic<std::uint8_t>) == 1);

        /// `mov byte ptr [in_tail], 0` (C6 05 disp32 00), `jmp [dest]` (FF 25 disp32), padding.
        /// The displacements are absolute on x86 and relative to the next instruction on x64,
        /// which is why the data lives in the same allocation as the code.
        constexpr std::size_t k_landing_size = 16;
        constexpr std::size_t k_clear_size   = 7;
        constexpr std::size_t k_jump_size    = 6;
        constexpr std::size_t k_code_bytes   = k_max_threads * k_landing_size;
        constexpr std::size_t k_data_bytes   = k_max_threads * sizeof(landing_data);

        /// The landings: k_code_bytes of code, then k_max_threads landing_data. Allocated by
        /// the first ensure_handler() and never freed, since a thread may be in one at any
        /// time.
        constinit std::atomic<std::uint8_t *> g_landings {nullptr};
#endif

        enum class install_state : std::uint8_t { none, installing, installed };

        constinit std::atomic<install_state> g_state {install_state::none};
        /// What AddVectoredExceptionHandler returned. Written while g_state is `installing`,
        /// and by teardown().
        constinit std::atomic<void *> g_handler {nullptr};
        /// Whether teardown() is registered with atexit. Written while g_state is
        /// `installing`.
        constinit bool g_teardown_registered {false};

        static_assert(std::atomic<install_state>::is_always_lock_free);

#ifdef SHNG_DETAIL_BP_LANDINGS
        constexpr DWORD k_thread_access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                          THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION |
                                          SYNCHRONIZE;

        auto ip_of(const CONTEXT &ctx) -> std::uintptr_t {
#    ifdef SHNG_ARCH_X64
            return ctx.Rip;
#    else
            return ctx.Eip;
#    endif
        }
#endif

        void set_ip(CONTEXT &ctx, std::uintptr_t ip) {
#ifdef SHNG_ARCH_X64
            ctx.Rip = ip;
#elifdef SHNG_ARCH_ARM64
            ctx.Pc = ip;
#else
            ctx.Eip = ip;
#endif
        }

#ifdef SHNG_DETAIL_BP_LANDINGS
        auto data_of(std::uint8_t *base, std::size_t index) -> landing_data * {
            // The data follows the code in one allocation, laid out by make_landings().
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return std::launder(reinterpret_cast<landing_data *>(base + k_code_bytes)) + index;
        }

        /// The address field of an instruction that refers to `target` and ends at `next`.
        auto operand(std::uintptr_t target, [[maybe_unused]] std::uintptr_t next) -> std::uint32_t {
#    ifdef SHNG_ARCH_X64
            return static_cast<std::uint32_t>(target - next);
#    else
            return static_cast<std::uint32_t>(target);
#    endif
        }

        /// Allocates and writes every landing. False, with the error in GetLastError(), if the
        /// memory cannot be had.
        auto make_landings() -> bool {
            auto *base = static_cast<std::uint8_t *>(VirtualAlloc(nullptr,
                                                                  k_code_bytes + k_data_bytes,
                                                                  MEM_RESERVE | MEM_COMMIT,
                                                                  PAGE_READWRITE));
            if (base == nullptr) {
                return false;
            }
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            for (std::size_t i = 0; i < k_max_threads; ++i) {
                const landing_data *data = ::new (base + k_code_bytes + (i * sizeof(landing_data)))
                    landing_data {};
                std::uint8_t *code = base + (i * k_landing_size);
                const auto    at   = reinterpret_cast<std::uintptr_t>(code);
                std::memset(code, 0xCC, k_landing_size);
                code[0] = 0xC6;
                code[1] = 0x05;
                std::uint32_t field =
                    operand(reinterpret_cast<std::uintptr_t>(&data->in_tail), at + k_clear_size);
                std::memcpy(code + 2, &field, sizeof(field));
                code[k_clear_size - 1] = 0x00;
                code[k_clear_size]     = 0xFF;
                code[k_clear_size + 1] = 0x25;
                field                  = operand(reinterpret_cast<std::uintptr_t>(&data->dest),
                                                 at + k_clear_size + k_jump_size);
                std::memcpy(code + k_clear_size + 2, &field, sizeof(field));
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            DWORD old = 0;
            if (VirtualProtect(base, k_code_bytes, PAGE_EXECUTE_READ, &old) == 0) {
                const DWORD code = GetLastError();
                VirtualFree(base, 0, MEM_RELEASE);
                SetLastError(code);
                return false;
            }
            FlushInstructionCache(GetCurrentProcess(), base, k_code_bytes);
            g_landings.store(base, std::memory_order_release);
            return true;
        }

        /// The calling thread's landing data, or null if the thread cannot be tracked. The
        /// landing of an entry the thread has just claimed is reset first: what is in it is a
        /// dead thread's.
        auto own_landing() -> std::optional<std::size_t> {
            const std::optional<tracked> self = own_thread();
            if (!self) {
                return std::nullopt;
            }
            if (self->fresh) {
                landing_data *data =
                    data_of(g_landings.load(std::memory_order_acquire), self->index);
                data->dest = 0;
                data->in_tail.store(0);
            }
            return self->index;
        }
#endif

        /// Runs the callback of the record acquire() handed out and leaves toward its slot.
        void run(record &r, CONTEXT &native) {
#ifdef SHNG_DETAIL_BP_LANDINGS
            // Before the callback claims the thread's tracking entry, so a new one is noticed.
            static_cast<void>(own_landing());
#endif
            dispatch(r, native);
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            if (r.kind == breakpoint_kind::hardware && ip_of(native) == r.trap_address) {
                // The callback left the thread on the target, where the debug register would
                // fire again: the instruction runs from its copy in the slot instead.
                set_ip(native, r.slot_entry);
            }
#endif
            depart(r, native);
            release(r);
        }

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
        /// A single-step exception: a hit of a hardware breakpoint hook's debug register, or
        /// somebody else's (a trap flag step, a debugger's debug register), which is passed on.
        /// The exception address of an execute breakpoint is the instruction's, which it has not
        /// run yet, and so is the context's instruction pointer.
        auto on_single_step(const EXCEPTION_POINTERS *ep) -> LONG {
            CONTEXT   &native = *ep->ContextRecord;
            const auto at = reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
            if (!is_own_dr_hit(at, native, teb::thread_id())) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            clear_dr_hits(native);
            const found f = acquire(at, breakpoint_kind::hardware);
            if (f.state == lookup::dispatch) {
                run(*f.rec, native);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            // Disarmed, or being disarmed, since the hit: the instruction runs unhooked. Where
            // the register is still set, RF keeps it from firing again at once, and
            // sync_debug_registers() clears it once it is freed.
            set_ip(native, at);
            set_resume_flag(native);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
#endif

        /// A breakpoint exception: a software breakpoint hook's trap, or somebody else's, which
        /// is passed on.
        ///
        /// A breakpoint hook's trap is known by its ExceptionAddress alone. For an `INT3` the
        /// system reports the address of the instruction itself there, on x86 and x64 alike,
        /// and the context's instruction pointer is the same address. For a breakpoint
        /// exception that software raised, the context's pointer may be the exception
        /// address or one less, depending on the system and on whether a debugger is attached,
        /// so it is not consulted. A debugger sees the exception before any handler, and the
        /// record it lets through is the same.
        auto on_breakpoint(const EXCEPTION_POINTERS *ep) -> LONG {
            const auto trap =
                reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
#ifdef SHNG_DETAIL_BP_RETURN_TRAPS
            // A slot's own way out, which no hook's record is needed for.
            if (const std::uintptr_t to = trap != 0 ? return_destination(trap) : 0; to != 0) {
                set_ip(*ep->ContextRecord, to);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
#endif
            const resolution what = trap != 0 ? resolve(trap, get_sp(*ep->ContextRecord))
                                              : resolution {};
            switch (what.what) {
                case verdict::run:
                    run(*what.rec, *ep->ContextRecord);
                    break;
                case verdict::resume:
                    set_ip(*ep->ContextRecord, trap);
                    break;
                case verdict::pass:
                    // Untouched, for the vectored handlers after this one, the frame-based
                    // handlers and the debugger's second chance.
                    return EXCEPTION_CONTINUE_SEARCH;
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        /// The process-wide trap handler. It takes no lock and touches no heap (what the
        /// callback does is the callback's business).
        auto CALLBACK on_exception(EXCEPTION_POINTERS *ep) -> LONG {
            const DWORD code        = ep->ExceptionRecord->ExceptionCode;
            LONG        disposition = EXCEPTION_CONTINUE_SEARCH;
            if (code == EXCEPTION_BREAKPOINT
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
                || code == EXCEPTION_SINGLE_STEP
#endif
            ) {
                // The trapped code must not see what the calls below do to its last error.
                // Read and written in place: GetLastError and SetLastError may be hooked
                // themselves.
                const DWORD saved_error = teb::last_error();
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
                disposition = code == EXCEPTION_SINGLE_STEP ? on_single_step(ep)
                                                            : on_breakpoint(ep);
#else
                disposition = on_breakpoint(ep);
#endif
                teb::set_last_error(saved_error);
            }
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            // Every exception, passed on or not: whatever continues it continues with these
            // debug registers.
            sync_debug_registers(*ep->ContextRecord);
#endif
            return disposition;
        }

        /// Runs from this module's atexit table when the DLL holding the library is unloaded,
        /// where a handler left behind would point into freed code.
        void teardown() {
            if (void *handler = g_handler.exchange(nullptr); handler != nullptr) {
                RemoveVectoredExceptionHandler(handler);
            }
        }

        /// Whether this code is part of the process's executable, which is never unloaded.
        auto in_executable() -> bool {
            HMODULE self = nullptr;
            if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                       GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   reinterpret_cast<LPCWSTR>(&teardown),
                                   &self) == 0) {
                return false;
            }
            return self == GetModuleHandleW(nullptr);
        }

        /// The steps of ensure_handler() that can fail, with the error in GetLastError().
        auto install() -> bool {
#ifdef SHNG_DETAIL_BP_LANDINGS
            if (g_landings.load(std::memory_order_acquire) == nullptr && !make_landings()) {
                return false;
            }
#endif
            // In an executable the handler stays for good: its atexit functions run while
            // other threads still run, and may still trap.
            if (!g_teardown_registered && !in_executable()) {
                if (std::atexit(&teardown) != 0) {
                    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                    return false;
                }
                g_teardown_registered = true;
            }
            void *handler = AddVectoredExceptionHandler(1, &on_exception);
            g_handler.store(handler);
            return handler != nullptr;
        }

        /// Whether the thread behind `thread`, opened by the id a thread of this process had,
        /// belongs to another process, which has been given the id since. Thread ids are
        /// unique across the system, not the process. False if the system does not say.
        auto foreign(HANDLE thread) -> bool {
            const DWORD owner = GetProcessIdOfThread(thread);
            return owner != 0 && owner != GetCurrentProcessId();
        }

        /// Whether the thread of this process that `thread` was opened for is no more.
        auto has_exited(HANDLE thread) -> bool {
            return foreign(thread) || WaitForSingleObject(thread, 0) == WAIT_OBJECT_0;
        }

#ifdef SHNG_DETAIL_BP_LANDINGS
        /// Whether the suspended thread `thread`, which owns tracking entry `index` and whose
        /// context is `ctx`, will not execute in `slot` again, moving it out if it is there.
        /// Decided from where the thread is and nothing else.
        auto has_left(std::size_t      index,
                      const record    &r,
                      const slot_exit &slot,
                      HANDLE           thread,
                      CONTEXT         &ctx) -> bool {
            if (marked_thread(index, r) == 0) {
                // It has taken another hook's trap since, which it did outside this slot.
                return true;
            }
            const landing_view landing = landing_of(index);
            if (landing.in_tail->load() != 0) {
                // Between the handler and its landing: where its context is says nothing.
                return false;
            }
            std::uintptr_t ip = ip_of(ctx);
            if (ip == landing.jump) {
                // Landed, and its next instruction takes it to the destination: as good as
                // there, with the same registers.
                ip = *landing.dest;
            }
            if (ip < slot.begin || ip >= slot.end) {
                return true;
            }
            for (const threads::ip_map &m : slot.maps) {
                if (m.from == ip) {
                    set_ip(ctx, m.to);
                    return SetThreadContext(thread, &ctx) != 0;
                }
            }
            // In the slot where no map leads out; it moves on by itself.
            return false;
        }

        /// has_left() for thread `tid`, suspended for the look. A thread that does not exist
        /// any more has left.
        auto examine(std::size_t index, std::uint32_t tid, const record &r, const slot_exit &slot)
            -> bool {
            HANDLE thread = OpenThread(k_thread_access, FALSE, tid);
            if (thread == nullptr) {
                return GetLastError() == ERROR_INVALID_PARAMETER;
            }
            bool left = false;
            if (foreign(thread)) {
                // Not ours to stop.
                left = true;
            } else if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
                left = has_exited(thread);
            } else {
                CONTEXT ctx {};
                ctx.ContextFlags = CONTEXT_CONTROL;
                // SuspendThread only requests the suspension; GetThreadContext returns once
                // the thread has stopped, with its user-mode state.
                if (GetThreadContext(thread, &ctx) != 0) {
                    left = has_left(index, r, slot, thread, ctx);
                } else {
                    left = has_exited(thread);
                }
                ResumeThread(thread);
            }
            CloseHandle(thread);
            return left;
        }
#endif
    } // namespace

#ifdef SHNG_DETAIL_BP_LANDINGS
    auto landing_of(std::size_t index) -> landing_view {
        std::uint8_t *base  = g_landings.load(std::memory_order_acquire);
        landing_data *data  = data_of(base, index);
        const auto    entry = reinterpret_cast<std::uintptr_t>(base) + (index * k_landing_size);
        return {
            .entry   = entry,
            .jump    = entry + k_clear_size,
            .in_tail = &data->in_tail,
            .dest    = &data->dest,
        };
    }

    void depart(record &r, native_context &native) {
        const std::optional<std::size_t> index = own_landing();
        if (!index) {
            r.untracked.store(true);
            return;
        }
        const landing_view landing = landing_of(*index);
        if (landing.in_tail->load() != 0) {
            // An outer handler of this thread has returned and the thread has not landed
            // yet: the landing holds that destination, and the thread's mark that record.
            r.untracked.store(true);
            return;
        }
        // The mark first: whoever still looks at this thread for the record it was marked
        // for before sees that it has moved on, not a landing that is being rewritten.
        begin_exit(r);
        *landing.dest = ip_of(native);
        landing.in_tail->store(1);
        set_ip(native, landing.entry);
    }

    // Suspends one marked thread at a time, under the freeze lock, and holds no lock and
    // calls nothing but the system while it is suspended.
    auto settle_marked(const record    &r,
                       const slot_exit &slot,
                       int /*signal_offset*/,
                       const options &o) -> bool {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds {o.freeze_timeout_ms};
        // With `r` retracted and idle no thread can newly mark itself, so one pass over the
        // tracking entries sees every thread that did.
        for (std::size_t index = 0; index < k_max_threads; ++index) {
            for (std::uint32_t spins = 0;; ++spins) {
                const std::uint32_t tid = marked_thread(index, r);
                if (tid == 0) {
                    break;
                }
                if (tid == teb::thread_id()) {
                    // The caller is here, not in the slot. But if code the system ran on its
                    // way back from the handler made this call, it is still to land there.
                    if (landing_of(index).in_tail->load() != 0) {
                        return false;
                    }
                    clear_mark(index, r);
                    break;
                }
                if (examine(index, tid, r, slot)) {
                    clear_mark(index, r);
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
#else
    void depart(record &r, native_context & /*native*/) {
        // No landing: the thread resumes at its destination directly, and settle() could
        // never tell whether it is still to get there, so the slot is never freed. The
        // slot's traps are still the thread's to take.
        static_cast<void>(keep_exit_traps(r));
        r.untracked.store(true);
    }

    auto settle_marked(const record & /*r*/,
                       const slot_exit & /*slot*/,
                       int /*signal_offset*/,
                       const options & /*o*/) -> bool {
        return false;
    }
#endif

    auto thread_gone(std::uint32_t tid) -> bool {
        HANDLE thread = OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
        if (thread == nullptr) {
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        const bool gone = has_exited(thread);
        CloseHandle(thread);
        return gone;
    }

    auto ensure_handler() -> std::expected<void, error> {
        for (;;) {
            install_state s = g_state.load(std::memory_order_acquire);
            if (s == install_state::installed) {
                return {};
            }
            if (s == install_state::installing) {
                SwitchToThread();
                continue;
            }
            if (g_state.compare_exchange_weak(s,
                                              install_state::installing,
                                              std::memory_order_acquire,
                                              std::memory_order_relaxed)) {
                break;
            }
        }
        if (!install()) {
            const auto code = static_cast<std::uint32_t>(GetLastError());
            g_state.store(install_state::none, std::memory_order_release);
            return make_error(errc::not_supported, 0, code);
        }
        g_state.store(install_state::installed, std::memory_order_release);
        return {};
    }
} // namespace shng::detail::bp
