#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <atomic>
#include <expected>
#include <intrin.h>
#include <new>
#include <span>

#include <windows.h>

#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::detail {
    namespace {
        using nt_status   = long;
        using nt_yield_fn = nt_status(NTAPI *)();
        using protect_fn  = auto (*)(std::uintptr_t, std::size_t, os::access)
            -> std::expected<memory::restore_token, error>;
        using restore_fn = void (*)(const memory::restore_token &);

        /// One trapped page.
        struct page {
            std::uintptr_t        base;
            memory::restore_token token;
            /// Still non-executable. Only the installing thread changes it.
            bool trapped;
        };

        /// One trap in progress, on the installing thread's stack. Lives until every thread
        /// that found it in the handler has left.
        struct section {
            std::span<const threads::ip_map> maps;
            std::span<page>                  pages;
            std::uintptr_t                   page_mask {};
            restore_fn                       restore {};
            DWORD                            installer {};
            section                         *prev {};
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
        /// The handler, registered by the first trap and never removed. Guarded by the freeze
        /// lock.
        constinit void *g_handler {nullptr};

        constinit std::atomic<void *> g_nt_yield {nullptr};

        constexpr unsigned k_spins_per_yield = 64;

        /// How long a finished trap stays visible to the handler after the last thread arrived.
        constexpr LONGLONG k_grace_us = 200;

        class freeze_guard {
          public:
            freeze_guard() { freeze_lock_acquire(); }
            freeze_guard(const freeze_guard &)                     = delete;
            auto operator=(const freeze_guard &) -> freeze_guard & = delete;
            ~freeze_guard() { freeze_lock_release(); }
        };

        /// Thread id straight from the TEB, so the handler calls no code outside ntdll and this
        /// module, either of which may sit on a trapped page.
        auto current_thread_id() -> DWORD {
#if defined(SHNG_ARCH_X64)
            return static_cast<DWORD>(__readgsqword(0x48));
#else
            return static_cast<DWORD>(__readfsdword(0x24));
#endif
        }

        auto nt_yield_ptr() -> nt_yield_fn {
            void *p = g_nt_yield.load(std::memory_order_acquire);
            if (p == nullptr) {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                if (ntdll != nullptr) {
                    p = reinterpret_cast<void *>(GetProcAddress(ntdll, "NtYieldExecution"));
                    g_nt_yield.store(p, std::memory_order_release);
                }
            }
            return reinterpret_cast<nt_yield_fn>(p);
        }

        auto find_page(const section &s, std::uintptr_t address) -> page * {
            const std::uintptr_t base = address & s.page_mask;
            const auto           it =
                std::lower_bound(s.pages.begin(),
                                 s.pages.end(),
                                 base,
                                 [](const page &p, std::uintptr_t b) { return p.base < b; });
            return it != s.pages.end() && it->base == base ? &*it : nullptr;
        }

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

            const nt_yield_fn yield = reinterpret_cast<nt_yield_fn>(g_nt_yield.load());
            for (unsigned spins = 1; !s->done.load(std::memory_order_acquire); ++spins) {
                if (yield != nullptr && spins % k_spins_per_yield == 0) {
                    yield();
                } else {
                    YieldProcessor();
                }
            }
            if (s->ok) {
                CONTEXT   &ctx = *ep->ContextRecord;
                const auto ip  = ip_of(ctx);
                for (const threads::ip_map &m : s->maps) {
                    if (m.from == ip) {
                        set_ip(ctx, m.to);
                        break;
                    }
                }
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
        struct exclusions {
            std::array<void *, 3> modules {};

            [[nodiscard]] auto contains(std::uintptr_t page_base) const -> bool {
                MEMORY_BASIC_INFORMATION mbi {};
                if (VirtualQuery(reinterpret_cast<const void *>(page_base), &mbi, sizeof(mbi)) ==
                        0 ||
                    mbi.State != MEM_COMMIT) {
                    return true;
                }
                return std::ranges::find(modules, mbi.AllocationBase) != modules.end();
            }
        };

        /// Heap block holding the pages of one trap, freed only while no thread is frozen.
        class page_buffer {
          public:
            explicit page_buffer(std::size_t capacity)
                : pages_(static_cast<page *>(
                      current_heap().allocate(capacity * sizeof(page), alignof(page)))),
                  capacity_(pages_ != nullptr ? capacity : 0) {}
            page_buffer(const page_buffer &)                     = delete;
            auto operator=(const page_buffer &) -> page_buffer & = delete;
            ~page_buffer() {
                if (pages_ != nullptr) {
                    current_heap().deallocate(pages_, capacity_ * sizeof(page), alignof(page));
                }
            }

            [[nodiscard]] auto data() const -> page * { return pages_; }

          private:
            page       *pages_;
            std::size_t capacity_;
        };

        /// Base of every page holding a `from` or `to` address, sorted, without duplicates or
        /// excluded pages.
        auto collect_pages(std::span<const threads::ip_map> maps,
                           std::uintptr_t                   mask,
                           const exclusions                &ex,
                           page_buffer                     &buf) -> std::span<page> {
            page       *out = buf.data();
            std::size_t n   = 0;
            for (const threads::ip_map &m : maps) {
                for (const std::uintptr_t a : {m.from, m.to}) {
                    std::construct_at(out + n++,
                                      page {.base = a & mask, .token = {}, .trapped = false});
                }
            }
            std::sort(out, out + n, [](const page &a, const page &b) { return a.base < b.base; });
            const auto last = std::unique(out, out + n, [](const page &a, const page &b) {
                return a.base == b.base;
            });
            const auto kept =
                std::remove_if(out, last, [&](const page &p) { return ex.contains(p.base); });
            return {out, static_cast<std::size_t>(kept - out)};
        }

        void restore_pages(section &s) {
            for (std::size_t i = s.pages.size(); i-- > 0;) {
                page &p = s.pages[i];
                if (p.trapped) {
                    s.restore(p.token);
                    p.trapped = false;
                }
            }
        }

        /// Removing the handler when the last trap ends would turn a late arrival (see
        /// retry_if_executable) into an unhandled fault, so it stays registered.
        auto ensure_handler() -> bool {
            if (g_handler == nullptr) {
                g_handler = AddVectoredExceptionHandler(1, &on_exception);
            }
            return g_handler != nullptr;
        }

        auto ticks_now() -> LONGLONG {
            LARGE_INTEGER t {};
            QueryPerformanceCounter(&t);
            return t.QuadPart;
        }

        /// Waits until no thread has found `s` in the handler for k_grace_us, and, if
        /// `drained`, until none is still inside it.
        ///
        /// A fault is dispatched some time after it happens: under wine the fault path even waits
        /// on the lock NtProtectVirtualMemory holds. Before `fn`, this lets threads that faulted
        /// on the fresh traps reach the handler; otherwise the page could already be executable
        /// again, inside the memory policy's write, when their fault is looked at, and the system
        /// would retry it as spurious and let them run into the bytes being written. After `fn`,
        /// it keeps the finished section visible so late arrivals are remapped by the trap they
        /// faulted in.
        void settle(const section &s, bool drained) {
            LARGE_INTEGER freq {};
            QueryPerformanceFrequency(&freq);
            const LONGLONG grace = freq.QuadPart * k_grace_us / 1'000'000;
            std::uint32_t  seen  = s.arrivals.load();
            LONGLONG       quiet = ticks_now();
            for (;;) {
                const std::uint32_t now_seen = s.arrivals.load();
                const LONGLONG      now      = ticks_now();
                if (now_seen != seen || (drained && s.users.load() != 0)) {
                    seen  = now_seen;
                    quiet = now;
                } else if (now - quiet >= grace) {
                    return;
                }
                YieldProcessor();
            }
        }
    } // namespace

    auto win_trap_run(std::span<const threads::ip_map>           maps,
                      function_ref<std::expected<void, error>()> fn,
                      const options & /*o*/,
                      protect_fn protect,
                      restore_fn restore) -> std::expected<void, error> {
        const std::size_t page_size = os::info().page_size;
        const auto        mask      = ~static_cast<std::uintptr_t>(page_size - 1);
        nt_yield_ptr();
        const exclusions ex {.modules = {GetModuleHandleW(L"ntdll.dll"),
                                         module_of(reinterpret_cast<const void *>(&on_exception)),
                                         module_of(reinterpret_cast<const void *>(restore))}};

        freeze_guard guard;
        page_buffer  buf {maps.size() * 2};
        if (buf.data() == nullptr && !maps.empty()) {
            return make_error(errc::bad_allocation);
        }
        const std::span<page> pages = collect_pages(maps, mask, ex, buf);
        if (pages.empty()) {
            return fn();
        }
        if (!ensure_handler()) {
            return make_error(errc::thread_freeze_failed, 0, GetLastError());
        }

        section s;
        s.maps      = maps;
        s.pages     = pages;
        s.page_mask = mask;
        s.restore   = restore;
        s.installer = GetCurrentThreadId();
        s.prev      = g_top.load();
        g_top.store(&s);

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
            settle(s, false);
            result = fn();
        }
        s.ok = result.has_value();
        restore_pages(s);
        s.done.store(true, std::memory_order_release);
        settle(s, true);

        // Unlink, then wait out every thread that may still read the section.
        g_top.store(s.prev);
        while (g_walkers.load() != 0 || s.users.load(std::memory_order_acquire) != 0) {
            YieldProcessor();
        }
        return result;
    }
} // namespace shng::detail
