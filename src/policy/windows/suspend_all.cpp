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
        using nt_status = long;
        using nt_get_next_thread_fn =
            nt_status(NTAPI *)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

        constinit std::atomic<void *> g_nt_get_next_thread {nullptr};

        constexpr DWORD k_access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                   THREAD_QUERY_LIMITED_INFORMATION;

        constexpr std::size_t k_initial_capacity = 256;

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

        class freeze_guard {
          public:
            freeze_guard() { freeze_lock_acquire(); }
            freeze_guard(const freeze_guard &)                     = delete;
            auto operator=(const freeze_guard &) -> freeze_guard & = delete;
            ~freeze_guard() { freeze_lock_release(); }
        };

        auto ip_of(const CONTEXT &ctx) -> std::uintptr_t {
#if defined(SHNG_ARCH_X64)
            return ctx.Rip;
#else
            return ctx.Eip;
#endif
        }

        void set_ip(CONTEXT &ctx, std::uintptr_t ip) {
#if defined(SHNG_ARCH_X64)
            ctx.Rip = ip;
#else
            ctx.Eip = static_cast<DWORD>(ip);
#endif
        }

        /// Threads this call suspended, in storage allocated while nothing is suspended.
        ///
        /// With `lock_heap`, the process heap lock, which CreateToolhelp32Snapshot takes, is
        /// held from before the first suspend until after the last resume, so no suspended
        /// thread can be holding it. It is never held while this set allocates or frees: the
        /// CRT takes its own lock before the process heap lock, so doing so could deadlock
        /// against a running thread inside malloc.
        class thread_set {
          public:
            explicit thread_set(bool lock_heap) : heap_(lock_heap ? GetProcessHeap() : nullptr) {}
            thread_set(const thread_set &)                     = delete;
            auto operator=(const thread_set &) -> thread_set & = delete;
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
                for (const entry &e : items()) {
                    if (e.id == id) {
                        return true;
                    }
                }
                return false;
            }

            /// Suspends `h` and keeps it. Returns false, leaving `h` to the caller, if the thread
            /// cannot be suspended.
            auto suspend(HANDLE h, DWORD id) -> bool {
                if (heap_ != nullptr && !heap_locked_) {
                    heap_locked_ = HeapLock(heap_) != 0;
                }
                if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                    return false;
                }
                items_[count_++] = {.handle = h, .id = id};
                return true;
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

            struct entry {
                HANDLE handle;
                DWORD  id;
            };

            [[nodiscard]] auto items() const -> std::span<const entry> { return {items_, count_}; }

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

        /// Suspends `h` (thread `id`) unless it is this thread, already held or does not fit.
        /// Returns true if `set` now owns `h`.
        auto offer(thread_set &set, HANDLE h, DWORD id, DWORD self, pass_result &r) -> bool {
            if (id == 0 || id == self || set.contains(id)) {
                return false;
            }
            if (set.full()) {
                r.full = true;
                return false;
            }
            if (!set.suspend(h, id)) {
                return false;
            }
            ++r.added;
            return true;
        }

        auto pass_nt(thread_set &set, nt_get_next_thread_fn next_thread, DWORD self)
            -> pass_result {
            pass_result r;
            HANDLE      cur   = nullptr;
            bool        owned = false;
            for (;;) {
                HANDLE     next   = nullptr;
                const auto status = next_thread(GetCurrentProcess(), cur, k_access, 0, 0, &next);
                if (cur != nullptr && !owned) {
                    CloseHandle(cur);
                }
                if (status < 0) {
                    break;
                }
                cur   = next;
                owned = offer(set, next, GetThreadId(next), self, r);
            }
            return r;
        }

        auto pass_toolhelp(thread_set &set, DWORD self) -> pass_result {
            pass_result  r;
            const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap == INVALID_HANDLE_VALUE) {
                r.failed  = true;
                r.os_code = GetLastError();
                return r;
            }
            const DWORD   pid = GetCurrentProcessId();
            THREADENTRY32 te {};
            te.dwSize = sizeof(te);
            for (BOOL more = Thread32First(snap, &te); more != 0; more = Thread32Next(snap, &te)) {
                if (te.th32OwnerProcessID != pid || te.th32ThreadID == self ||
                    set.contains(te.th32ThreadID)) {
                    continue;
                }
                if (set.full()) {
                    r.full = true;
                    break;
                }
                HANDLE h = OpenThread(k_access, FALSE, te.th32ThreadID);
                if (h == nullptr) {
                    continue;
                }
                if (!offer(set, h, te.th32ThreadID, self, r)) {
                    CloseHandle(h);
                }
            }
            CloseHandle(snap);
            return r;
        }
    } // namespace

    auto win_suspend_all_run(std::span<const threads::ip_map>           maps,
                             function_ref<std::expected<void, error>()> fn,
                             const options                             &o,
                             threads::enumerator e) -> std::expected<void, error> {
        os::info();
        nt_get_next_thread_fn next_thread = nullptr;
        if (e == threads::enumerator::nt_get_next_thread) {
            next_thread = get_next_thread_ptr();
            if (next_thread == nullptr) {
                return make_error(errc::thread_freeze_failed);
            }
        }

        freeze_guard    guard;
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

        // SuspendThread only requests the suspension; GetThreadContext returns once the thread
        // has actually stopped.
        for (const auto &t : set.items()) {
            CONTEXT ctx {};
            ctx.ContextFlags = CONTEXT_CONTROL;
            GetThreadContext(t.handle, &ctx);
        }

        auto result = fn();
        if (result) {
            for (const auto &t : set.items()) {
                CONTEXT ctx {};
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(t.handle, &ctx) == 0) {
                    continue;
                }
                const auto ip = ip_of(ctx);
                for (const threads::ip_map &m : maps) {
                    if (m.from == ip) {
                        set_ip(ctx, m.to);
                        SetThreadContext(t.handle, &ctx);
                        break;
                    }
                }
            }
        }
        set.resume_all();
        return result;
    }
} // namespace shng::detail
