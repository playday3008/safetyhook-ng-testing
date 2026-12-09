// Installs and removes several inline hooks at once with shng::batch.
//
// Enabling hooks one by one freezes the other threads once per hook, and between two enables
// the program runs with some hooks in place and others not. A batch writes every patch inside a
// single freeze, all or nothing: if any hook cannot be enabled, the ones already written are
// rolled back and none is left enabled. (The rollback is itself a write; a hook whose rollback
// write also fails keeps its patch and reports enabled() == true.) Use it when hooks only make
// sense together (an open/close pair, a set of functions sharing hooked state), or simply to
// install many hooks with one freeze.
//
// A batch takes inline hooks of any signature, as long as they share one policy pack.

#include <cstdint>

#include <expected>
#include <print>
#include <span>
#include <utility>

#include <shng/batch.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/default_policies.hpp>

#ifdef _MSC_VER
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// GCC's noinline still lets it propagate constants into and out of the function; noipa stops
// every interprocedural assumption, so the compiled body stays a real, separate function.
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    // The volatile stores give each target a body long enough for the patch on every
    // architecture and keep the bodies distinct, so the linker cannot fold them into one.
    volatile int g_sink;

    EXAMPLE_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    EXAMPLE_NOINLINE auto triple(int x) -> int {
        g_sink = x;
        g_sink = x + 1;
        return x * 3;
    }

    EXAMPLE_NOINLINE auto answer() -> int {
        g_sink = 40;
        g_sink = 41;
        return g_sink + 1;
    }

    // Calling through volatile pointers makes every call a real call the compiler cannot
    // resolve, inline or precompute.
    int (*volatile g_add)(int, int) = &add;
    int (*volatile g_triple)(int)   = &triple;
    int (*volatile g_answer)()      = &answer;

    // The default memory policy, except that it can be told to refuse writes to one function's
    // entry. It stands in for a real failure (a page that cannot be made writable) so the
    // rollback below can be shown.
    struct refusing_memory : shng::default_policies::memory {
        static inline std::uintptr_t refuse_from = 0;
        static inline std::uintptr_t refuse_to   = 0;
        static inline std::uintptr_t refused_at  = 0;

        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, shng::error> {
            if (address >= refuse_from && address < refuse_to) {
                refused_at = address;
                return shng::make_error(shng::errc::failed_to_write, address);
            }
            return shng::default_policies::memory::write(address, bytes);
        }

        // The patch can start a little past the function's address: on ARM64 after a BTI
        // landing pad, and on ARM32 bit 0 of a Thumb function's address is not part of it.
        static void refuse(std::uintptr_t target) {
            refuse_from = target & ~std::uintptr_t {1};
            refuse_to   = refuse_from + 8;
        }

        static void refuse_none() {
            refuse_from = 0;
            refuse_to   = 0;
        }
    };

    // Every hook in a batch uses the same policy pack.
    using policies = shng::with_memory<shng::default_policies, refusing_memory>;

    shng::inline_hook<int(int, int), policies> g_add_hook;
    shng::inline_hook<int(int), policies>      g_triple_hook;
    shng::inline_hook<int(), policies>         g_answer_hook;

    auto add_hooked(int a, int b) -> int {
        return g_add_hook.original()(a, b) * 10;
    }

    auto triple_hooked(int x) -> int {
        return g_triple_hook.original()(x) + 1000;
    }

    auto answer_hooked() -> int {
        return -g_answer_hook.original()();
    }

    // What the three targets return now, and whether that matches all hooked or all original.
    auto all_hooked() -> bool {
        return g_add(1, 2) == 30 && g_triple(5) == 1015 && g_answer() == -42;
    }

    auto all_original() -> bool {
        return g_add(1, 2) == 3 && g_triple(5) == 15 && g_answer() == 42;
    }

    void show(const char *when) {
        std::println("{:29} add(1, 2) = {}, triple(5) = {}, answer() = {}",
                     when,
                     g_add(1, 2),
                     g_triple(5),
                     g_answer());
    }

    auto fail(const char *what) -> int {
        std::println("FAILED: {}", what);
        return 1;
    }

    auto fail(const char *what, const shng::error &e) -> int {
        std::println("FAILED: {}: {}", what, shng::to_string(e.code));
        return 1;
    }
} // namespace

// std::println throws only on a format string error, which is caught at compile time, or when
// writing to stdout fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    // start_disabled creates each hook (trampoline and all) without writing its patch, so the
    // batch can write all of them later in one go.
    constexpr shng::options disabled {.start_disabled = true};

    auto add_hook    = decltype(g_add_hook)::create(&add, &add_hooked, disabled);
    auto triple_hook = decltype(g_triple_hook)::create(&triple, &triple_hooked, disabled);
    auto answer_hook = decltype(g_answer_hook)::create(&answer, &answer_hooked, disabled);
    if (!add_hook) {
        return fail("create add hook", add_hook.error());
    }
    if (!triple_hook) {
        return fail("create triple hook", triple_hook.error());
    }
    if (!answer_hook) {
        return fail("create answer hook", answer_hook.error());
    }
    // The destinations reach original() through these globals, so the hooks move there before
    // they are added to a batch.
    g_add_hook    = std::move(*add_hook);
    g_triple_hook = std::move(*triple_hook);
    g_answer_hook = std::move(*answer_hook);

    show("created, start_disabled:");
    if (!all_original()) {
        return fail("a start_disabled hook is already active");
    }

    // A batch refers to the hooks it is given, so they must not be moved, reset or destroyed
    // while it exists. The block ends the batch before the hooks are reset below.
    {
        shng::batch<policies> b;
        b.add(g_add_hook);
        b.add(g_triple_hook);
        b.add(g_answer_hook);

        if (auto r = b.enable(); !r) {
            return fail("batch enable", r.error());
        }
        show("batch enabled:");
        if (!all_hooked() || !g_add_hook.enabled() || !g_triple_hook.enabled() ||
            !g_answer_hook.enabled()) {
            return fail("not every hook is active after enable()");
        }

        if (auto r = b.disable(); !r) {
            return fail("batch disable", r.error());
        }
        show("batch disabled:");
        if (!all_original()) {
            return fail("a hook is still active after disable()");
        }

        // All or nothing, case 1: the batch checks every hook before it freezes anything. One
        // hook already enabled makes enable() fail with errc::already_enabled and the address of
        // that hook's target, and the other two stay disabled.
        if (auto r = g_triple_hook.enable(); !r) {
            return fail("enable triple alone", r.error());
        }
        const auto refused = b.enable();
        if (refused || refused.error().code != shng::errc::already_enabled ||
            refused.error().address != g_triple_hook.target()) {
            return fail("enable() with one hook already enabled did not report it");
        }
        std::println("enable() with triple already on: {}", shng::to_string(refused.error().code));
        if (g_add_hook.enabled() || g_answer_hook.enabled()) {
            return fail("a failed enable() left hooks enabled");
        }
        if (auto r = g_triple_hook.disable(); !r) {
            return fail("disable triple alone", r.error());
        }

        // All or nothing, case 2: a write fails part way. The hooks are written in the order
        // they were added; writing answer's patch fails after add's and triple's are in place,
        // and the batch writes their original bytes back inside the same freeze before
        // returning the error, which carries the address of the write that failed. No other
        // thread runs while the set is incomplete.
        refusing_memory::refuse(g_answer_hook.target());
        const auto rolled_back = b.enable();
        refusing_memory::refuse_none();
        if (rolled_back || rolled_back.error().code != shng::errc::failed_to_write ||
            rolled_back.error().address != refusing_memory::refused_at) {
            return fail("enable() with a failing write did not report it");
        }
        std::println("enable() with a failing write: {}",
                     shng::to_string(rolled_back.error().code));
        show("after the rolled-back enable:");
        if (!all_original() || g_add_hook.enabled() || g_triple_hook.enabled() ||
            g_answer_hook.enabled()) {
            return fail("the failed enable() was not rolled back");
        }

        // disable() is the mirror image: if removing answer's patch fails, the patches of add
        // and triple, already removed, are written again, and all three stay enabled.
        if (auto r = b.enable(); !r) {
            return fail("batch enable", r.error());
        }
        refusing_memory::refuse(g_answer_hook.target());
        const auto kept = b.disable();
        refusing_memory::refuse_none();
        if (kept || kept.error().code != shng::errc::failed_to_write) {
            return fail("disable() with a failing write did not report it");
        }
        std::println("disable() with a failing write: {}", shng::to_string(kept.error().code));
        show("after the rolled-back disable:");
        if (!all_hooked() || !g_add_hook.enabled() || !g_triple_hook.enabled() ||
            !g_answer_hook.enabled()) {
            return fail("the failed disable() was not rolled back");
        }
        if (auto r = b.disable(); !r) {
            return fail("batch disable", r.error());
        }
    }

    // Resetting a hook disables it (each with its own freeze) and frees its trampoline.
    g_add_hook.reset();
    g_triple_hook.reset();
    g_answer_hook.reset();
    std::println("OK");
    return 0;
}
