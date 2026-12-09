// Inline hooks: the starting point.
//
// An inline hook overwrites the first instructions of a function with a jump to your own
// function (the destination), so every caller, wherever it is, now runs your code. The
// instructions it overwrote are kept in a trampoline, which original() returns: calling it runs
// the unhooked function. Use an inline hook when you want to observe or change what a function
// does for all of its callers.
//
// This example shows:
//   - shng::hook, the shortest way to install one;
//   - calling the original from the destination, and creating the hook disabled so the
//     destination can reach original() before the patch goes live;
//   - disable() and enable() to switch the hook off and on without removing it;
//   - shng::inline_hook<Sig>::create, the long form;
//   - that a hook is an RAII object: reset() or destruction removes the patch, and moving it
//     transfers ownership.
#include <cstdio>

#include <expected>
#include <print>
#include <string_view>
#include <utility>

// The umbrella header includes every hook type; <shng/easy.hpp> alone would do here.
#include <shng.hpp>

// The target must stay a real function the program calls at run time, or there is nothing to
// patch. `noinline` keeps calls from being replaced by a copy of the body. GCC gets `noipa`,
// which also stops it from assuming, when it compiles a caller, which registers this particular
// function leaves alone (-fipa-ra): a destination is free to use any register a call may
// clobber.
#ifdef _MSC_VER
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    volatile int g_sink;

    // The function to hook. The volatile stores give it a body long enough for the jump on
    // every architecture, and make it unlike any other function, so the linker cannot fold it
    // together with an identical one.
    EXAMPLE_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    // The program calls add through this pointer. Reading a volatile pointer keeps the
    // optimizer from computing add(2, 3) at compile time, which would leave no call to redirect.
    int (*volatile g_add)(int, int) = &add;

    // A destination usually needs original(), so its hook lives where the destination can
    // reach it: here, a global.
    shng::inline_hook<int(int, int)> g_add_hook;

    // Runs instead of add while the hook is enabled: calls the real add, then changes the result.
    auto add_times_ten(int a, int b) -> int {
        return g_add_hook.original()(a, b) * 10;
    }

    // A destination may also replace the target outright and never call the original.
    auto multiply_instead(int a, int b) -> int {
        return a * b;
    }

    int g_failures = 0;

    void check(int got, int want, std::string_view what) {
        if (got != want) {
            std::println(stderr, "MISMATCH {}: got {}, want {}", what, got, want);
            ++g_failures;
        }
    }

    void check(bool ok, std::string_view what) {
        if (!ok) {
            std::println(stderr, "MISMATCH {}", what);
            ++g_failures;
        }
    }

    void check(const std::expected<void, shng::error> &r, std::string_view what) {
        if (!r) {
            std::println(stderr, "FAILED {}: {}", what, shng::to_string(r.error().code));
            ++g_failures;
        }
    }

    void quick_hook() {
        // shng::hook deduces the signature from the two function pointers and uses the default
        // policies. Like every fallible call in the library it returns std::expected; see
        // 02_error_handling for what an error carries.
        //
        // By default the hook is live as soon as it is created, but add_times_ten reads
        // original() from g_add_hook, which is still empty until the move below. Another thread
        // calling add in between would run the destination with a null original(). So the hook
        // is created disabled, stored where the destination looks for it, and only then enabled.
        auto h = shng::hook(&add, &add_times_ten, {.start_disabled = true});
        if (!h) {
            std::println(stderr, "hook failed: {}", shng::to_string(h.error().code));
            ++g_failures;
            return;
        }
        g_add_hook = std::move(*h);
        check(g_add(2, 3), 5, "add(2, 3) created disabled");
        check(g_add_hook.enable(), "first enable");
        std::println("hooked add with the {} form", shng::to_string(g_add_hook.form()));

        check(g_add(2, 3), 50, "hooked add(2, 3)");
        // original() bypasses the hook.
        check(g_add_hook.original()(2, 3), 5, "original()(2, 3)");
        std::println("add(2, 3) = {} while hooked", g_add(2, 3));

        // disable() puts the original bytes back but keeps the trampoline, so enable() can
        // patch again cheaply.
        check(g_add_hook.disable(), "disable");
        check(g_add(2, 3), 5, "add(2, 3) while disabled");
        check(g_add_hook.enable(), "enable");
        check(g_add(2, 3), 50, "add(2, 3) re-enabled");

        // reset() unhooks for good and leaves an empty hook object behind.
        g_add_hook.reset();
        check(!g_add_hook, "hook empty after reset");
        check(g_add(2, 3), 5, "add(2, 3) after reset");
        std::println("add(2, 3) = {} after reset", g_add(2, 3));
    }

    void scoped_hook() {
        {
            // The long form names the signature, which is how you pick a calling convention
            // (on x86) or other policies. multiply_instead never calls original(), so this hook
            // can go live right away.
            //
            // Options are passed as designated initializers of shng::options. Besides
            // start_disabled:
            //   freeze_timeout_ms  how long creating, enabling or disabling waits to suspend
            //                      the process's other threads, so none of them runs the
            //                      instructions while they are rewritten;
            //   lock_timeout_ms    how long it waits for another thread's install to finish;
            //   user_arena         your own memory for trampolines, with alloc::user;
            //   allow_scratch_clobber, scratch_register  architecture-specific escape hatches
            //                      documented in <shng/options.hpp>; the defaults are safe for
            //                      function entries.
            auto h = shng::inline_hook<int(int, int)>::create(&add, &multiply_instead);
            if (!h) {
                std::println(stderr, "create failed: {}", shng::to_string(h.error().code));
                ++g_failures;
                return;
            }
            check(g_add(2, 3), 6, "add(2, 3) replaced");

            // Hooks are move-only. Moving hands the patch to the new object; the old one is
            // left empty and its destructor does nothing.
            const auto owner = std::move(*h);
            check(!*h, "moved-from hook empty");
            check(owner.enabled(), "moved-to hook enabled");
            check(g_add(2, 3), 6, "add(2, 3) after the move");
            std::println("add(2, 3) = {} inside the scope", g_add(2, 3));
        }
        // `owner` went out of scope: its destructor removed the patch and freed the trampoline.
        check(g_add(2, 3), 5, "add(2, 3) after the scope");
        std::println("add(2, 3) = {} after the scope", g_add(2, 3));
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    quick_hook();
    scoped_hook();
    if (g_failures != 0) {
        std::println(stderr, "{} check(s) failed", g_failures);
        return 1;
    }
    std::println("ok");
    return 0;
}
