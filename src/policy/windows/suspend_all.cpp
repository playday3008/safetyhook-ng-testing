#include "policy/windows/suspend_all.hpp"

#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>
#include <span>

#include <windows.h>
#include <tlhelp32.h>

#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::detail {
    namespace {
        using nt_status = LONG;
        using nt_get_next_thread_fn =
            nt_status(NTAPI *)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

        constinit std::atomic<void *> g_nt_get_next_thread {nullptr};

        constexpr nt_status k_status_no_more_entries = static_cast<nt_status>(0x8000001AU);

        constexpr DWORD k_access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                   THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;

        constexpr std::size_t k_initial_capacity = 128;

        auto get_next_thread_ptr() -> nt_get_next_thread_fn {
            void *p = g_nt_get_next_thread.load(std::memory_order_acquire);
            if (p == nullptr) {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                if (ntdll != nullptr) {
                    p = reinterpret_cast<void *>(GetProcAddress(ntdll, "NtGetNextThread"));
                    g_nt_get_next_thread.store(p, std::memory_order_release);
                }
            }
            return reinterpret_cast<nt_get_next_thread_fn>(p);
        }

        /// Holds the freeze lock if it could be taken within options::lock_timeout_ms.
        class freeze_guard {
          public:
            explicit freeze_guard(std::uint32_t timeout_ms)
                : owned_(freeze_lock_try_acquire(timeout_ms)) {}
            freeze_guard(const freeze_guard &)                     = delete;
            auto operator=(const freeze_guard &) -> freeze_guard & = delete;
            freeze_guard(freeze_guard &&)                          = delete;
            auto operator=(freeze_guard &&) -> freeze_guard &      = delete;
            ~freeze_guard() {
                if (owned_) {
                    freeze_lock_release();
                }
            }

            [[nodiscard]] auto owned() const -> bool { return owned_; }

          private:
            bool owned_;
        };

        auto ip_of(const CONTEXT &ctx) -> std::uintptr_t {
#ifdef SHNG_ARCH_X64
            return ctx.Rip;
#elifdef SHNG_ARCH_X86
            return ctx.Eip;
#elifdef SHNG_ARCH_ARM64
            return ctx.Pc;
#else
#    error "safetyhook-ng: no instruction pointer in CONTEXT for this architecture"
#endif
        }

        void set_ip(CONTEXT &ctx, std::uintptr_t ip) {
#ifdef SHNG_ARCH_X64
            ctx.Rip = ip;
#elifdef SHNG_ARCH_X86
            ctx.Eip = static_cast<DWORD>(ip);
#elifdef SHNG_ARCH_ARM64
            ctx.Pc = ip;
#else
#    error "safetyhook-ng: no instruction pointer in CONTEXT for this architecture"
#endif
        }

        auto has_exited(HANDLE h) -> bool {
            return WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
        }

        enum class outcome : std::uint8_t { kept, skipped, failed };

        /// Threads this call suspended, with their contexts, in storage allocated while nothing
        /// is suspended.
        ///
        /// With `lock_heap`, the process heap lock, which CreateToolhelp32Snapshot takes, is
        /// held from before the first suspend until after the last resume, so no suspended
        /// thread can be holding it. It is never held while this set allocates or frees: the
        /// CRT takes its own lock before the process heap lock, so doing so could deadlock
        /// against a running thread inside malloc.
        class thread_set {
          public:
            using entry = frozen_thread;

            explicit thread_set(bool lock_heap) : heap_(lock_heap ? GetProcessHeap() : nullptr) {}
            thread_set(const thread_set &)                     = delete;
            auto operator=(const thread_set &) -> thread_set & = delete;
            thread_set(thread_set &&)                          = delete;
            auto operator=(thread_set &&) -> thread_set &      = delete;
            ~thread_set() {
                resume_all();
                release();
            }

            /// Replaces the storage with room for `capacity` threads. Only call with nothing
            /// suspended.
            auto reserve(std::size_t capacity) -> bool {
                release();
                items_ = static_cast<entry *>(
                    current_heap().allocate(capacity * sizeof(entry), alignof(entry)));
                if (items_ == nullptr) {
                    return false;
                }
                capacity_ = capacity;
                return true;
            }

            [[nodiscard]] auto full() const -> bool { return count_ == capacity_; }

            [[nodiscard]] auto contains(DWORD id) const -> bool {
                for (std::size_t i = 0; i < count_; ++i) {
                    if (items_[i].id == id) {
                        return true;
                    }
                }
                return false;
            }

            /// Suspends `h` and keeps it on success. A thread that has already exited is
            /// skipped; any other failure is reported. On anything but `kept` the caller still
            /// owns `h`.
            auto suspend(HANDLE h, DWORD id) -> outcome {
                if (heap_ != nullptr && !heap_locked_) {
                    heap_locked_ = HeapLock(heap_) != 0;
                }
                if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                    return has_exited(h) ? outcome::skipped : outcome::failed;
                }
                entry &e = items_[count_++];
                e.handle = h;
                e.id     = id;
                e.live   = true;
                return outcome::kept;
            }

            void resume_all() {
                for (const entry &e : items()) {
                    ResumeThread(e.handle);
                    CloseHandle(e.handle);
                }
                count_ = 0;
                if (heap_locked_) {
                    HeapUnlock(heap_);
                    heap_locked_ = false;
                }
            }

            [[nodiscard]] auto items() -> std::span<entry> { return {items_, count_}; }

          private:
            void release() {
                if (items_ != nullptr) {
                    current_heap().deallocate(items_, capacity_ * sizeof(entry), alignof(entry));
                }
                items_    = nullptr;
                capacity_ = 0;
            }

            entry      *items_ {};
            std::size_t count_ {};
            std::size_t capacity_ {};
            HANDLE      heap_;
            bool        heap_locked_ {};
        };

        struct pass_result {
            std::size_t   added {};
            bool          full {};
            bool          failed {};
            std::uint32_t os_code {};
        };

        void fail(pass_result &r, std::uint32_t os_code) {
            r.failed  = true;
            r.os_code = os_code;
        }

        /// Suspends `h` (thread `id`) unless it is this thread, already held or does not fit.
        /// Returns true if `set` now owns `h`.
        auto offer(thread_set &set, HANDLE h, DWORD id, DWORD self, pass_result &r) -> bool {
            if (id == self || set.contains(id)) {
                return false;
            }
            if (set.full()) {
                r.full = true;
                return false;
            }
            switch (set.suspend(h, id)) {
                case outcome::kept:
                    ++r.added;
                    return true;
                case outcome::skipped:
                    return false;
                case outcome::failed:
                    break;
            }
            fail(r, GetLastError());
            return false;
        }

        auto pass_nt(thread_set &set, nt_get_next_thread_fn next_thread, DWORD self)
            -> pass_result {
            pass_result r;
            HANDLE      cur   = nullptr;
            bool        owned = false;
            while (!r.failed && !r.full) {
                HANDLE     next   = nullptr;
                const auto status = next_thread(GetCurrentProcess(), cur, k_access, 0, 0, &next);
                if (cur != nullptr && !owned) {
                    CloseHandle(cur);
                }
                cur   = nullptr;
                owned = false;
                if (status == k_status_no_more_entries) {
                    return r;
                }
                if (status < 0) {
                    fail(r, static_cast<std::uint32_t>(status));
                    return r;
                }
                cur            = next;
                const DWORD id = GetThreadId(next);
                if (id == 0) {
                    if (!has_exited(next)) {
                        fail(r, GetLastError());
                    }
                    continue;
                }
                owned = offer(set, next, id, self, r);
            }
            if (cur != nullptr && !owned) {
                CloseHandle(cur);
            }
            return r;
        }

        auto pass_toolhelp(thread_set &set, DWORD self) -> pass_result {
            pass_result r;
            auto *const snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap == INVALID_HANDLE_VALUE) {
                fail(r, GetLastError());
                return r;
            }
            const DWORD   pid = GetCurrentProcessId();
            THREADENTRY32 te {};
            te.dwSize = sizeof(te);
            for (BOOL more = Thread32First(snap, &te); more != 0 && !r.failed && !r.full;
                 more      = Thread32Next(snap, &te)) {
                if (te.th32OwnerProcessID != pid || te.th32ThreadID == self ||
                    set.contains(te.th32ThreadID)) {
                    continue;
                }
                HANDLE h = OpenThread(k_access, FALSE, te.th32ThreadID);
                if (h == nullptr) {
                    // The snapshot is older than the thread list: a thread that has exited
                    // since is gone, not an error.
                    const DWORD code = GetLastError();
                    if (code != ERROR_INVALID_PARAMETER) {
                        fail(r, code);
                    }
                    continue;
                }
                if (!offer(set, h, te.th32ThreadID, self, r)) {
                    CloseHandle(h);
                }
            }
            CloseHandle(snap);
            return r;
        }

        /// Waits for every suspended thread to stop and records the parts of its context that
        /// `context_flags` selects. A thread terminated while suspended is marked dead; any
        /// other failure is returned.
        auto capture(thread_set &set, DWORD context_flags) -> std::uint32_t {
            for (auto &t : set.items()) {
                t.ctx.ContextFlags = context_flags;
                // SuspendThread only requests the suspension; GetThreadContext returns once the
                // thread has actually stopped.
                if (GetThreadContext(t.handle, &t.ctx) != 0) {
                    continue;
                }
                const DWORD code = GetLastError();
                if (!has_exited(t.handle)) {
                    return code == 0 ? ERROR_GEN_FAILURE : code;
                }
                t.live = false;
            }
            return 0;
        }
    } // namespace

    // Validation, enumeration passes, the frozen visit and the thaw share one thread_set, so the
    // steps stay in one body.
    // NOLINTBEGIN(readability-function-cognitive-complexity)
    auto
        win_suspend_all_visit(DWORD context_flags,
                              function_ref<std::expected<void, error>(std::span<frozen_thread>)> fn,
                              const options                                                     &o,
                              threads::enumerator e) -> std::expected<void, error> {
        os::info();
        nt_get_next_thread_fn next_thread = nullptr;
        if (e == threads::enumerator::nt_get_next_thread) {
            next_thread = get_next_thread_ptr();
            if (next_thread == nullptr) {
                return make_error(errc::thread_freeze_failed);
            }
        }

        const freeze_guard guard {o.lock_timeout_ms};
        if (!guard.owned()) {
            return make_error(errc::thread_freeze_failed);
        }
        const DWORD     self     = GetCurrentThreadId();
        const ULONGLONG deadline = GetTickCount64() + o.freeze_timeout_ms;
        thread_set      set {next_thread == nullptr};
        std::size_t     capacity = k_initial_capacity;

        // Enumerate until a pass suspends nothing new: a thread created by a thread that was
        // still running during the previous pass is caught by the next one. If the storage
        // fills up, everything is resumed before it grows, so nothing allocates while a thread
        // is suspended.
        for (;;) {
            if (!set.reserve(capacity)) {
                return make_error(errc::bad_allocation);
            }
            bool full = false;
            for (;;) {
                const auto r = next_thread != nullptr ? pass_nt(set, next_thread, self)
                                                      : pass_toolhelp(set, self);
                if (r.failed) {
                    set.resume_all();
                    return make_error(errc::thread_freeze_failed, 0, r.os_code);
                }
                if (r.full) {
                    full = true;
                    break;
                }
                if (r.added == 0) {
                    break;
                }
                if (GetTickCount64() > deadline) {
                    set.resume_all();
                    return make_error(errc::thread_freeze_failed);
                }
            }
            if (!full) {
                break;
            }
            set.resume_all();
            if (GetTickCount64() > deadline) {
                return make_error(errc::thread_freeze_failed);
            }
            capacity *= 2;
        }

        if (const std::uint32_t code = capture(set, context_flags); code != 0) {
            set.resume_all();
            return make_error(errc::thread_freeze_failed, 0, code);
        }

        auto result = fn(set.items());
        set.resume_all();
        return result;
    }
    // NOLINTEND(readability-function-cognitive-complexity)

    auto win_suspend_all_run(std::span<const threads::ip_map>           maps,
                             function_ref<std::expected<void, error>()> fn,
                             const options                             &o,
                             threads::enumerator e) -> std::expected<void, error> {
        return win_suspend_all_visit(
            CONTEXT_CONTROL,
            [&](std::span<frozen_thread> frozen) -> std::expected<void, error> {
                auto result = fn();
                if (!result) {
                    return result;
                }
                for (auto &t : frozen) {
                    if (!t.live) {
                        continue;
                    }
                    const auto ip = ip_of(t.ctx);
                    for (const threads::ip_map &m : maps) {
                        if (m.from == ip) {
                            set_ip(t.ctx, m.to);
                            // The patch is already written, so a failure here has no undo.
                            SetThreadContext(t.handle, &t.ctx);
                            break;
                        }
                    }
                }
                return result;
            },
            o,
            e);
    }
} // namespace shng::detail
