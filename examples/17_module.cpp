// Using the library as a C++20 module: `import shng;` instead of #include <shng.hpp>.
//
// Build with SHNG_BUILD_MODULE=ON and link safetyhook-ng::module (the *-clang-module presets do
// both). The module exports every public name: hooks, policies, options, errors, the os and
// alloc helpers. It cannot export macros, so the SHNG_OS_*, SHNG_ARCH_* and SHNG_MID_CC macros
// that per-platform code needs still come from <shng/config.hpp>, which defines nothing else
// and may be included next to the import.
#include <cstdio>

#include <print>
#include <utility>

#include <shng/config.hpp>

import shng;

namespace {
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

    // The memory policies differ per OS, so choosing one needs the macros from config.hpp.
#ifdef SHNG_OS_LINUX
    using memory_policy = shng::memory::linux_raw_syscall;
#elifdef SHNG_OS_FREEBSD
    using memory_policy = shng::memory::freebsd_raw_syscall;
#else
    using memory_policy = shng::memory::win_virtual;
#endif

    using pack   = shng::with_memory<shng::default_policies, memory_policy>;
    using hook_t = shng::inline_hook<int(int, int), pack>;

    hook_t g_hook;

    auto times_ten(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    auto hook = hook_t::create(&add, &times_ten);
    if (!hook) {
        std::println(stderr, "create failed: {}", shng::to_string(hook.error().code));
        return 1;
    }
    g_hook = std::move(*hook);
    std::println("hooked through the module, jump form: {}", shng::to_string(g_hook.form()));

    const int hooked = g_add(2, 3);
    g_hook.reset();
    const int restored = g_add(2, 3);
    std::println("add(2, 3): {} while hooked, {} after reset", hooked, restored);

    if (hooked != 50 || restored != 5) {
        std::println(stderr, "expected 50 and 5");
        return 1;
    }
    std::println("ok");
    return 0;
}
