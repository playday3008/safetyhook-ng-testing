#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include <algorithm>
#include <array>
#include <atomic>
#include <expected>
#include <intrin.h>
#include <memory>
#include <new>
#include <ranges>
#include <span>

#include <windows.h>

#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::detail {
    namespace {
        using protect_fn = auto (*)(std::uintptr_t, std::size_t, os::access)
            -> std::expected<memory::restore_token, error>;
        using restore_fn = void (*)(const memory::restore_token &);
    } // namespace

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    namespace {
        using nt_status   = LONG;
        using nt_yield_fn = nt_status(NTAPI *)();
        using rtl_qpc_fn  = BOOLEAN(NTAPI *)(LARGE_INTEGER *);
        using nt_get_next_thread_fn =
            nt_status(NTAPI *)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

        constexpr nt_status k_status_no_more_entries = static_cast<nt_status>(0x8000001AU);

        constexpr DWORD k_thread_access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                          THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION |
                                          SYNCHRONIZE;

        /// Most threads the sweep can hold on stolen-instruction boundaries at once.
        constexpr std::size_t k_max_held = 64;

        /// One trapped page.
        struct page {
            std::uintptr_t        base;
            memory::restore_token token;
            /// Still non-executable. Only the installing thread changes it.
            bool trapped;
        };

        /// A thread the sweep keeps suspended because it stands where the patch goes.
        struct held_thread {
            CONTEXT ctx;
            HANDLE  handle;
        };

        /// One trap in progress. It owns copies of everything the handler reads, so a thread
        /// still inside the handler when the installer gives up waiting for it can never read
        /// freed memory: the installer leaks the section instead.
        struct section {
            std::span<const threads::ip_map> maps;
            std::span<page>                  pages;
            std::uintptr_t                   page_mask {};
            restore_fn                       restore {};
            DWORD                            installer {};
            section                         *prev {};
            /// Performance counter just before the first page was trapped.
            LONGLONG trapped_at {};
            /// Set once `fn` has returned and the pages are restored.
            std::atomic<bool> done {false};
            /// Whether `fn` succeeded; written before `done`.
            bool ok {};
            /// Threads holding a pointer to this section in the handler.
            std::atomic<std::uint32_t> users {0};
            /// Threads that have found this section, ever.
            std::atomic<std::uint32_t> arrivals {0};
        };

        /// Innermost trap in progress; nested traps by the installing thread link through prev.
        constinit std::atomic<section *> g_top {nullptr};
        /// Threads walking g_top in the handler before they have registered as users.
        constinit std::atomic<std::uint32_t> g_walkers {0};
        /// The handler, registered by the first trap and removed only by teardown(). Guarded by
        /// the freeze lock.
        constinit void *g_handler {nullptr};
        /// Whether teardown() is registered with atexit. Guarded by the freeze lock.
        constinit bool g_teardown_registered {false};
        /// Set by teardown(); every later trap runs as win_suspend_all instead.
        constinit std::atomic<bool> g_torn_down {false};
#    ifdef SHNG_ARCH_X86
        /// 1 if DEP is on for this process, 0 if off, -1 until checked.
        constinit std::atomic<int> g_dep {-1};
#    endif

        constinit std::atomic<void *> g_nt_yield {nullptr};
        constinit std::atomic<void *> g_rtl_qpc {nullptr};
        constinit std::atomic<void *> g_nt_get_next_thread {nullptr};

        /// Longest time, in performance counter ticks, from trapping a section's pages to a
        /// thread finding the section in the handler, over every trap so far. It bounds how long
        /// this system takes to dispatch a fault.
        constinit std::atomic<LONGLONG> g_max_delay {0};

        constexpr unsigned k_spins_per_yield = 64;

        /// A finished trap stays visible to the handler for k_grace_factor times the longest
        /// dispatch delay seen, clamped to [k_min_grace_us, k_max_grace_us], after the last
        /// thread arrived. The floor covers the first traps of a process, before a delay has
        /// been seen; wine was measured dispatching faults in over 400 us.
        constexpr LONGLONG k_grace_factor = 4;
        constexpr LONGLONG k_min_grace_us = 1000;
        constexpr LONGLONG k_max_grace_us = 10'000;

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

        /// `count` objects of T from the library heap, freed on destruction unless leaked.
        template<class T>
        class heap_array {
          public:
            explicit heap_array(std::size_t count)
                : data_(count == 0 ? nullptr
                                   : static_cast<T *>(
                                         current_heap().allocate(count * sizeof(T), alignof(T)))),
                  count_(data_ != nullptr ? count : 0) {}
            heap_array(const heap_array &)                     = delete;
            auto operator=(const heap_array &) -> heap_array & = delete;
            heap_array(heap_array &&)                          = delete;
            auto operator=(heap_array &&) -> heap_array &      = delete;
            ~heap_array() {
                if (data_ != nullptr) {
                    current_heap().deallocate(data_, count_ * sizeof(T), alignof(T));
                }
            }

            [[nodiscard]] auto data() const -> T * { return data_; }
            [[nodiscard]] auto size() const -> std::size_t { return count_; }
            /// Gives up ownership; the memory is never freed.
            void leak() { data_ = nullptr; }

          private:
            T          *data_;
            std::size_t count_;
        };

        /// Thread id straight from the TEB, so the handler calls no code outside ntdll and this
        /// module, either of which may sit on a trapped page.
        auto current_thread_id() -> DWORD {
#    ifdef SHNG_ARCH_X64
            return static_cast<DWORD>(__readgsqword(0x48));
#    else
            return static_cast<DWORD>(__readfsdword(0x24));
#    endif
        }

        auto resolve(std::atomic<void *> &slot, const char *name) -> void * {
            void *p = slot.load(std::memory_order_acquire);
            if (p == nullptr) {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                if (ntdll != nullptr) {
                    p = reinterpret_cast<void *>(GetProcAddress(ntdll, name));
                    slot.store(p, std::memory_order_release);
                }
            }
            return p;
        }

        /// Performance counter through ntdll, so the handler runs no code outside ntdll and this
        /// module. 0 if unavailable.
        auto handler_ticks() -> LONGLONG {
            const auto    qpc = reinterpret_cast<rtl_qpc_fn>(g_rtl_qpc.load());
            LARGE_INTEGER now {};
            if (qpc == nullptr || qpc(&now) == 0) {
                return 0;
            }
            return now.QuadPart;
        }

        auto ticks_now() -> LONGLONG {
            LARGE_INTEGER t {};
            QueryPerformanceCounter(&t);
            return t.QuadPart;
        }

        auto ticks_per_second() -> LONGLONG {
            LARGE_INTEGER f {};
            QueryPerformanceFrequency(&f);
            return f.QuadPart;
        }

        /// Records how long the calling thread's fault took to reach the handler, at most.
        void note_delay(const section &s, LONGLONG now) {
            if (now == 0) {
                return;
            }
            const LONGLONG delay = now - s.trapped_at;
            LONGLONG       seen  = g_max_delay.load();
            while (delay > seen && !g_max_delay.compare_exchange_weak(seen, delay)) {
            }
        }

        auto find_page(const section &s, std::uintptr_t address) -> page * {
            const std::uintptr_t base = address & s.page_mask;
            const auto           it   = std::ranges::lower_bound(s.pages, base, {}, &page::base);
            return it != s.pages.end() && it->base == base ? &*it : nullptr;
        }

        auto ip_of(const CONTEXT &ctx) -> std::uintptr_t {
#    ifdef SHNG_ARCH_X64
            return ctx.Rip;
#    else
            return ctx.Eip;
#    endif
        }

        void set_ip(CONTEXT &ctx, std::uintptr_t ip) {
#    ifdef SHNG_ARCH_X64
            ctx.Rip = ip;
#    else
            ctx.Eip = static_cast<DWORD>(ip);
#    endif
        }

        /// Moves `ctx` through `maps`; true if it moved.
        auto remap(CONTEXT &ctx, std::span<const threads::ip_map> maps) -> bool {
            const auto ip = ip_of(ctx);
            for (const threads::ip_map &m : maps) {
                if (m.from == ip) {
                    set_ip(ctx, m.to);
                    return true;
                }
            }
            return false;
        }

        auto is_from(std::span<const threads::ip_map> maps, std::uintptr_t ip) -> bool {
            return std::ranges::any_of(maps, [&](const threads::ip_map &m) -> bool {
                return m.from == ip;
            });
        }

        /// A thread that faulted on a trapped page can reach the handler only after its trap is
        /// over. Its page is executable again by then, so the fault is retried instead of being
        /// passed on as a crash.
        auto retry_if_executable(const EXCEPTION_RECORD &rec) -> LONG {
            constexpr ULONG_PTR k_execute_fault = 8;
            if (rec.ExceptionInformation[0] != k_execute_fault) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            MEMORY_BASIC_INFORMATION mbi {};
            if (VirtualQuery(reinterpret_cast<const void *>(rec.ExceptionInformation[1]),
                             &mbi,
                             sizeof(mbi)) == 0 ||
                mbi.State != MEM_COMMIT) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            constexpr DWORD k_executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                           PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
            const bool      executable   = (mbi.Protect & k_executable) != 0 &&
                                           (mbi.Protect & PAGE_GUARD) == 0;
            return executable ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
        }

        auto NTAPI on_exception(EXCEPTION_POINTERS *ep) -> LONG {
            const EXCEPTION_RECORD *rec = ep->ExceptionRecord;
            if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || rec->NumberParameters < 2) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            const auto address = static_cast<std::uintptr_t>(rec->ExceptionInformation[1]);

            // Registering in g_walkers before reading g_top keeps the section alive: the
            // installer unlinks it and then waits for g_walkers to drain.
            g_walkers.fetch_add(1);
            section *s = g_top.load();
            page    *p = nullptr;
            for (; s != nullptr; s = s->prev) {
                p = find_page(*s, address);
                if (p != nullptr) {
                    break;
                }
            }
            if (s == nullptr) {
                g_walkers.fetch_sub(1);
                return retry_if_executable(*rec);
            }
            s->users.fetch_add(1);
            s->arrivals.fetch_add(1);
            note_delay(*s, handler_ticks());
            g_walkers.fetch_sub(1);

            if (current_thread_id() == s->installer) {
                // The installer runs code on a page it trapped: give the page back its
                // protection rather than wait for itself. A page already given back did not
                // cause this fault.
                const bool ours = p->trapped;
                if (ours) {
                    s->restore(p->token);
                    p->trapped = false;
                }
                s->users.fetch_sub(1, std::memory_order_release);
                return ours ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
            }

            // No timeout of its own: released early, the thread would run on from its old
            // instruction pointer once the patch is written. The wait is bounded through the
            // installer, whose every step until `done` is bounded by the freeze timeout, and the
            // page stays non-executable until then.
            auto *const yield = reinterpret_cast<nt_yield_fn>(g_nt_yield.load());
            for (unsigned spins = 1; !s->done.load(std::memory_order_acquire); ++spins) {
                if (yield != nullptr && spins % k_spins_per_yield == 0) {
                    yield();
                } else {
                    YieldProcessor();
                }
            }
            if (s->ok) {
                remap(*ep->ContextRecord, s->maps);
            }
            s->users.fetch_sub(1, std::memory_order_release);
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        auto module_of(const void *address) -> void * {
            MEMORY_BASIC_INFORMATION mbi {};
            if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0) {
                return nullptr;
            }
            return mbi.AllocationBase;
        }

        /// Pages whose code the fault path or the memory policy runs. Trapping them would make
        /// the handler, or the restore it calls, fault inside itself.
        class exclusions {
          public:
            explicit exclusions(const std::array<void *, 3> &modules) : modules_(modules) {}

            [[nodiscard]] auto contains(std::uintptr_t page_base) const -> bool {
                MEMORY_BASIC_INFORMATION mbi {};
                if (VirtualQuery(reinterpret_cast<const void *>(page_base), &mbi, sizeof(mbi)) ==
                        0 ||
                    mbi.State != MEM_COMMIT) {
                    return true;
                }
                return std::ranges::find(modules_, mbi.AllocationBase) != modules_.end();
            }

          private:
            std::array<void *, 3> modules_;
        };

        /// Base of every page holding a `from` or `to` address, sorted, without duplicates or
        /// excluded pages.
        auto collect_pages(std::span<const threads::ip_map> maps,
                           std::uintptr_t                   mask,
                           const exclusions                &ex,
                           page                            *out) -> std::span<page> {
            std::size_t n = 0;
            for (const threads::ip_map &m : maps) {
                for (const std::uintptr_t a : {m.from, m.to}) {
                    std::construct_at(out + n++,
                                      page {.base = a & mask, .token = {}, .trapped = false});
                }
            }
            const std::span<page> all {out, n};
            std::ranges::sort(all, {}, &page::base);
            const std::span<page> distinct = all.first(static_cast<std::size_t>(
                std::ranges::unique(all, {}, &page::base).begin() - all.begin()));
            const auto excluded = std::ranges::remove_if(distinct, [&](const page &p) -> bool {
                return ex.contains(p.base);
            });
            return distinct.first(static_cast<std::size_t>(excluded.begin() - distinct.begin()));
        }

        void restore_pages(section &s) {
            for (page &p : std::views::reverse(s.pages)) {
                if (p.trapped) {
                    s.restore(p.token);
                    p.trapped = false;
                }
            }
        }

        auto has_exited(HANDLE h) -> bool {
            return WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
        }

        /// Threads the sweep holds suspended, in storage allocated before anything is trapped.
        class held_set {
          public:
            explicit held_set(std::span<held_thread> storage) : items_(storage) {}
            held_set(const held_set &)                     = delete;
            auto operator=(const held_set &) -> held_set & = delete;
            held_set(held_set &&)                          = delete;
            auto operator=(held_set &&) -> held_set &      = delete;
            ~held_set() { release(false); }

            [[nodiscard]] auto full() const -> bool { return count_ == items_.size(); }

            void add(HANDLE h, const CONTEXT &ctx) {
                // Callers check full() first.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                held_thread &t = items_[count_++];
                t.ctx          = ctx;
                t.handle       = h;
            }

            /// Resumes every held thread, first moving it through `maps` if `remap_ip`.
            void release(bool remap_ip, std::span<const threads::ip_map> maps = {}) {
                for (held_thread &t : items_.first(count_)) {
                    if (remap_ip && remap(t.ctx, maps)) {
                        SetThreadContext(t.handle, &t.ctx);
                    }
                    ResumeThread(t.handle);
                    CloseHandle(t.handle);
                }
                count_ = 0;
            }

          private:
            std::span<held_thread> items_;
            std::size_t            count_ {};
        };

        /// What the sweep does with thread `h`: holds it suspended if it stands on a `from`
        /// address, resumes it otherwise. Returns 0 or the error for a live thread it could not
        /// inspect, or ERROR_TOO_MANY_THREADS if the held set is full.
        auto inspect(HANDLE h, const section &s, held_set &held, bool &kept) -> std::uint32_t {
            kept = false;
            if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                return has_exited(h) ? 0 : GetLastError();
            }
            CONTEXT ctx {};
            ctx.ContextFlags = CONTEXT_CONTROL;
            // GetThreadContext also waits until the suspension has taken effect.
            if (GetThreadContext(h, &ctx) == 0) {
                const DWORD code = GetLastError();
                ResumeThread(h);
                return has_exited(h) ? 0 : code;
            }
            if (!is_from(s.maps, ip_of(ctx))) {
                ResumeThread(h);
                return 0;
            }
            if (held.full()) {
                ResumeThread(h);
                return ERROR_TOO_MANY_THREADS;
            }
            held.add(h, ctx);
            kept = true;
            return 0;
        }

        /// Finds every thread descheduled on a stolen-instruction boundary, which no fault would
        /// ever reveal, and holds it. Every other thread is suspended only for the moment it is
        /// inspected: one still running into the trapped pages faults and waits in the handler.
        /// A thread created during the sweep starts outside the patched bytes. Returns 0, or the
        /// error that has to fail the trap.
        auto sweep(const section        &s,
                   held_set             &held,
                   nt_get_next_thread_fn next_thread,
                   LONGLONG              deadline) -> std::uint32_t {
            const DWORD   self  = GetCurrentThreadId();
            HANDLE        cur   = nullptr;
            bool          owned = false;
            std::uint32_t code  = 0;
            while (code == 0) {
                HANDLE     next = nullptr;
                const auto status =
                    next_thread(GetCurrentProcess(), cur, k_thread_access, 0, 0, &next);
                if (cur != nullptr && !owned) {
                    CloseHandle(cur);
                }
                cur   = nullptr;
                owned = false;
                if (status == k_status_no_more_entries) {
                    break;
                }
                if (status < 0) {
                    code = static_cast<std::uint32_t>(status);
                    break;
                }
                cur = next;
                if (ticks_now() >= deadline) {
                    code = ERROR_TIMEOUT;
                    break;
                }
                const DWORD id = GetThreadId(next);
                if (id == self) {
                    continue;
                }
                if (id == 0) {
                    code = has_exited(next) ? 0 : GetLastError();
                    continue;
                }
                code = inspect(next, s, held, owned);
            }
            if (cur != nullptr && !owned) {
                CloseHandle(cur);
            }
            return code;
        }

        /// How long a finished section stays linked after the last arrival, in performance
        /// counter ticks.
        auto grace_ticks() -> LONGLONG {
            const LONGLONG freq = ticks_per_second();
            const LONGLONG lo   = freq * k_min_grace_us / 1'000'000;
            const LONGLONG hi   = freq * k_max_grace_us / 1'000'000;
            return std::clamp(g_max_delay.load() * k_grace_factor, lo, hi);
        }

        /// Keeps a finished section linked until no thread has found it for `grace` and none is
        /// still inside it, or until `deadline`. A fault is dispatched some time after
        /// it happens (under wine the fault path even waits on the lock NtProtectVirtualMemory
        /// holds), so a thread that faulted just before the pages were restored is still
        /// remapped by the trap it faulted in. The grace follows the dispatch delays this
        /// process has shown, so it stays short where faults are dispatched quickly.
        void linger(const section &s, LONGLONG grace, LONGLONG deadline) {
            std::uint32_t seen  = s.arrivals.load();
            LONGLONG      quiet = ticks_now();
            for (;;) {
                const std::uint32_t now_seen = s.arrivals.load();
                const LONGLONG      now      = ticks_now();
                if (now >= deadline) {
                    return;
                }
                if (now_seen != seen || s.users.load() != 0) {
                    seen  = now_seen;
                    quiet = now;
                } else if (now - quiet >= grace) {
                    return;
                }
                YieldProcessor();
            }
        }

        /// Waits until no thread can still read `s`, or until `deadline`. Returns false on
        /// timeout, in which case the caller must leak the section.
        auto drain(const section &s, LONGLONG deadline) -> bool {
            while (g_walkers.load() != 0 || s.users.load(std::memory_order_acquire) != 0) {
                if (ticks_now() >= deadline) {
                    return false;
                }
                YieldProcessor();
            }
            return true;
        }

        /// Runs from this module's atexit table: at process exit, or at DLL_PROCESS_DETACH when
        /// the module holding the library is unloaded, where a handler left behind would point
        /// into freed code. It does not take the freeze lock, since at process exit the other
        /// threads are already gone and one of them may have died holding it.
        void teardown() {
            g_torn_down.store(true);
            if (g_handler != nullptr) {
                RemoveVectoredExceptionHandler(g_handler);
                g_handler = nullptr;
            }
        }

        /// Removing the handler when a trap ends would turn a late arrival (see
        /// retry_if_executable) into an unhandled fault, so it stays registered until teardown.
        /// teardown is registered first, so the handler can never outlive this module.
        auto ensure_handler() -> bool {
            if (g_handler != nullptr) {
                return true;
            }
            if (!g_teardown_registered) {
                if (std::atexit(&teardown) != 0) {
                    return false;
                }
                g_teardown_registered = true;
            }
            g_handler = AddVectoredExceptionHandler(1, &on_exception);
            return g_handler != nullptr;
        }

        /// Whether a page without execute access really cannot run code. Always true on x64. A
        /// 32-bit process may run without DEP, where PAGE_READWRITE still executes and a trap
        /// would catch nothing. Checked once.
        auto dep_enforced() -> bool {
#    ifdef SHNG_ARCH_X86
            int v = g_dep.load(std::memory_order_acquire);
            if (v < 0) {
                using get_dep_fn          = BOOL(WINAPI *)(HANDLE, LPDWORD, PBOOL);
                constexpr DWORD k_enabled = 0x1; // PROCESS_DEP_ENABLE
                HMODULE         kernel32  = GetModuleHandleW(L"kernel32.dll");
                get_dep_fn      get_dep   = nullptr;
                if (kernel32 != nullptr) {
                    get_dep = reinterpret_cast<get_dep_fn>(
                        GetProcAddress(kernel32, "GetProcessDEPPolicy"));
                }
                DWORD      flags     = 0;
                BOOL       permanent = FALSE;
                const bool on        = get_dep != nullptr &&
                                       get_dep(GetCurrentProcess(), &flags, &permanent) != 0 &&
                                       (flags & k_enabled) != 0;
                v                    = on ? 1 : 0;
                g_dep.store(v, std::memory_order_release);
            }
            return v == 1;
#    else
            return true;
#    endif
        }
    } // namespace

    auto win_trap_run(std::span<const threads::ip_map>           maps,
                      function_ref<std::expected<void, error>()> fn,
                      const options                             &o,
                      protect_fn                                 protect,
                      restore_fn restore) -> std::expected<void, error> {
        if (g_torn_down.load() || !dep_enforced()) {
            return win_suspend_all_run(maps, fn, o, threads::enumerator::nt_get_next_thread);
        }
        const std::size_t page_size = os::info().page_size;
        const auto        mask      = ~static_cast<std::uintptr_t>(page_size - 1);
        resolve(g_nt_yield, "NtYieldExecution");
        resolve(g_rtl_qpc, "RtlQueryPerformanceCounter");
        const auto next_thread = reinterpret_cast<nt_get_next_thread_fn>(
            resolve(g_nt_get_next_thread, "NtGetNextThread"));
        if (next_thread == nullptr) {
            return make_error(errc::thread_freeze_failed);
        }
        const exclusions ex {{GetModuleHandleW(L"ntdll.dll"),
                              module_of(reinterpret_cast<const void *>(&on_exception)),
                              module_of(reinterpret_cast<const void *>(restore))}};
        // A thread running through patched bytes on a page that cannot be trapped would never
        // fault, so such a write freezes every thread instead. The patched bytes are at `from`
        // when hooking and at `to` when unhooking, so both are checked.
        if (std::ranges::any_of(maps, [&](const threads::ip_map &m) -> bool {
                return ex.contains(m.from & mask) || ex.contains(m.to & mask);
            })) {
            return win_suspend_all_run(maps, fn, o, threads::enumerator::nt_get_next_thread);
        }

        const freeze_guard guard {o.lock_timeout_ms};
        if (!guard.owned()) {
            return make_error(errc::thread_freeze_failed);
        }

        // Everything the trap needs, allocated before anything is trapped or held.
        heap_array<section>           sec {1};
        heap_array<page>              page_mem {maps.size() * 2};
        heap_array<threads::ip_map>   map_mem {maps.size()};
        const heap_array<held_thread> held_mem {k_max_held};
        if (sec.data() == nullptr || held_mem.data() == nullptr ||
            (!maps.empty() && (page_mem.data() == nullptr || map_mem.data() == nullptr))) {
            return make_error(errc::bad_allocation);
        }
        std::ranges::copy(maps, map_mem.data());
        const std::span<page> pages = collect_pages(maps, mask, ex, page_mem.data());
        if (pages.empty()) {
            return fn();
        }
        if (!ensure_handler()) {
            return make_error(errc::thread_freeze_failed, 0, GetLastError());
        }

        const LONGLONG start   = ticks_now();
        const LONGLONG timeout = ticks_per_second() * o.freeze_timeout_ms / 1000;
        section       &s       = *std::construct_at(sec.data());
        s.maps                 = {map_mem.data(), maps.size()};
        s.pages                = pages;
        s.page_mask            = mask;
        s.restore              = restore;
        s.installer            = GetCurrentThreadId();
        s.prev                 = g_top.load();
        s.trapped_at           = start;
        g_top.store(&s);

        held_set                   held {{held_mem.data(), held_mem.size()}};
        std::expected<void, error> result {};
        for (page &p : pages) {
            auto tok = protect(p.base, page_size, os::access::read | os::access::write);
            if (!tok) {
                result = std::unexpected {tok.error()};
                break;
            }
            p.token   = *tok;
            p.trapped = true;
        }
        if (result) {
            if (const std::uint32_t code = sweep(s, held, next_thread, start + timeout);
                code != 0) {
                result = make_error(errc::thread_freeze_failed, 0, code);
            }
        }
        if (result) {
            result = fn();
        }
        s.ok = result.has_value();
        held.release(s.ok, s.maps);
        restore_pages(s);
        s.done.store(true, std::memory_order_release);

        // The patch, if any, is in place and every page is executable again, so from here on a
        // timeout only cuts the waiting short; it cannot fail the install. Each wait gets its
        // own budget, never shorter than the grace, so a short freeze timeout cannot shrink it.
        const LONGLONG grace  = grace_ticks();
        const LONGLONG budget = (std::max)(timeout, grace);
        linger(s, grace, ticks_now() + budget);
        g_top.store(s.prev);
        if (!drain(s, ticks_now() + budget)) {
            sec.leak();
            page_mem.leak();
            map_mem.leak();
        }
        return result;
    }
#elifdef SHNG_ARCH_ARM64
    // The fault handler and the sweep read x86 and x64 contexts and TEB fields, so on ARM64
    // the trap is win_suspend_all.
    auto win_trap_run(std::span<const threads::ip_map>           maps,
                      function_ref<std::expected<void, error>()> fn,
                      const options                             &o,
                      protect_fn /*protect*/,
                      restore_fn /*restore*/) -> std::expected<void, error> {
        return win_suspend_all_run(maps, fn, o, threads::enumerator::nt_get_next_thread);
    }
#else
#    error "safetyhook-ng: win_trap has no implementation for this architecture"
#endif
} // namespace shng::detail
