// Uses the library only through `import shng;`: installs an inline hook, checks it diverts the
// call, then disables it.
#include <utility>

import shng;

namespace {
    volatile int g_sink;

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

    int (*volatile g_add)(int, int) = &add;

    shng::inline_hook<int(int, int)> g_hook;

    auto add_hooked(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }
} // namespace

auto main() -> int {
    auto hook = shng::hook(&add, &add_hooked);
    if (!hook) {
        return 1;
    }
    g_hook = std::move(*hook);
    if (g_add(2, 3) != 50) {
        return 2;
    }
    if (!g_hook.disable() || g_add(2, 3) != 5) {
        return 3;
    }
    return 0;
}
