// Replacing the heap the library allocates from, with shng::set_heap.
//
// The library allocates little, and never in the hot path: the instruction decoder's working
// memory while a hook is created, a vmt_hook's copy of the vtable, a mid or breakpoint hook's copy
// of a capturing callback, and a few short-lived buffers. By default the library's own blocks come
// from aligned_alloc (_aligned_malloc on Windows) and the decoder uses the C heap; set_heap
// routes both through your functions. Install your own heap to account for that memory, to keep
// it inside an arena your program owns, or when the CRT heap must not be used (for example
// inside a process whose allocator you are hooking).
//
// The rules: call set_heap once, before creating any hook, e.g. first thing in main or from
// whatever initialises your module. The library enforces part of that: a second call fails with
// errc::invalid_argument, and so does any call after the library has used its heap (an inline,
// mid, call-site or breakpoint hook decodes code, a vmt_hook copies a vtable). A hook that does
// neither, such as a pointer_hook, does not trip the check; keep to the rule anyway, since which
// hooks touch the heap is not part of the API. The heap functions must be thread-safe and
// noexcept, and must return memory with at least the requested alignment.
#include <cstddef>
#include <cstdio>

#include <atomic>
#include <print>
#include <utility>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>
#include <shng/inline_hook.hpp>
#include <shng/vmt_hook.hpp>

namespace {
    /// A heap that counts calls and live bytes and hands the work to the heap that was current
    /// before it was installed (the library's default one).
    struct counting_heap {
        static inline shng::heap               fallback {};
        static inline std::atomic<std::size_t> allocations {0};
        static inline std::atomic<std::size_t> deallocations {0};
        static inline std::atomic<std::size_t> live_bytes {0};

        static auto allocate(std::size_t size, std::size_t alignment) noexcept -> void * {
            void *p = fallback.allocate(size, alignment);
            if (p != nullptr) {
                allocations.fetch_add(1);
                live_bytes.fetch_add(size);
            }
            return p;
        }

        static void deallocate(void *ptr, std::size_t size, std::size_t alignment) noexcept {
            deallocations.fetch_add(1);
            live_bytes.fetch_sub(size);
            fallback.deallocate(ptr, size, alignment);
        }
    };

    volatile int g_sink;

    // The hook target. noinline (noipa on GCC, which also stops cloning and identical code
    // folding) keeps it a real function, and the stores to g_sink give it a body long enough for
    // a patch on every architecture.
#ifdef _MSC_VER
    __declspec(noinline)
#elifdef __clang__
    [[gnu::noinline]]
#else
    [[gnu::noipa]]
#endif
    auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    // Calls go through a volatile pointer, so the compiler can neither inline add at the call
    // site nor fold the result to a constant.
    int (*volatile g_add)(int, int) = &add;

    shng::inline_hook<int(int, int)> g_hook;

    auto times_ten(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }

    // Any polymorphic object will do: the vmt_hook below only copies its vtable and is never
    // applied, so no call is redirected.
    struct widget {
        widget()                                   = default;
        widget(const widget &)                     = delete;
        auto operator=(const widget &) -> widget & = delete;
        widget(widget &&)                          = delete;
        auto operator=(widget &&) -> widget &      = delete;
        virtual ~widget()                          = default;
        virtual auto size() -> int { return 1; }
    };

    void print_error(const char *what, const shng::error &e) {
        std::println(stderr, "{}: {}", what, shng::to_string(e.code));
    }

    void print_counts(const char *when) {
        std::println("{:<28} {:>3} allocations, {:>3} deallocations, {:>5} bytes live",
                     when,
                     counting_heap::allocations.load(),
                     counting_heap::deallocations.load(),
                     counting_heap::live_bytes.load());
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    // Before set_heap, current_heap() is the default heap. Keep a copy to forward to.
    counting_heap::fallback = shng::current_heap();
    if (auto r = shng::set_heap(
            {.allocate = &counting_heap::allocate, .deallocate = &counting_heap::deallocate});
        !r) {
        print_error("set_heap", r.error());
        return 1;
    }
    // Only once per process: a second heap would have to free what the first one allocated.
    if (auto again = shng::set_heap(
            {.allocate = &counting_heap::allocate, .deallocate = &counting_heap::deallocate});
        again || again.error().code != shng::errc::invalid_argument) {
        std::println(stderr, "a second set_heap should fail with invalid_argument");
        return 1;
    }
    print_counts("after set_heap:");

    // Creating an inline hook decodes the target's first instructions; the decoder allocates
    // through the heap and frees everything before create returns.
    auto hook = shng::inline_hook<int(int, int)>::create(&add, &times_ten);
    if (!hook) {
        print_error("inline_hook", hook.error());
        return 1;
    }
    g_hook = std::move(*hook);
    print_counts("after inline_hook::create:");
    const bool hooked = g_add(2, 3) == 50;
    g_hook.reset();
    if (!hooked || g_add(2, 3) != 5) {
        std::println(stderr, "the inline hook did not divert add");
        return 1;
    }
    if (counting_heap::allocations.load() == 0 || counting_heap::live_bytes.load() != 0) {
        std::println(stderr, "expected the decoder to allocate and free through the heap");
        return 1;
    }

    // A vmt_hook keeps its vtable copy on the heap for as long as it lives.
    widget obj;
    {
        auto vmt = shng::vmt_hook<>::create(&obj);
        if (!vmt) {
            print_error("vmt_hook", vmt.error());
            return 1;
        }
        print_counts("while a vmt_hook lives:");
        if (counting_heap::live_bytes.load() == 0) {
            std::println(stderr, "expected the vtable copy to come from the heap");
            return 1;
        }
    }
    print_counts("after it is destroyed:");
    if (counting_heap::live_bytes.load() != 0 ||
        counting_heap::allocations.load() != counting_heap::deallocations.load()) {
        std::println(stderr, "expected every allocation to be freed");
        return 1;
    }

    std::println("every library allocation went through the counting heap");
    std::println("ok");
    return 0;
}
