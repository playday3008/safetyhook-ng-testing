// Linked against the shared library: installs one inline hook, one mid hook and one pointer hook
// through the exported entry points and checks each diverts the call.
#include <safetyhook-ng.hpp>
#include <utility>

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

#ifdef _MSC_VER
    __declspec(noinline)
#elifdef __clang__
    [[gnu::noinline]]
#else
    [[gnu::noipa]]
#endif
    auto sub(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a - b;
    }

    int (*volatile g_add)(int, int) = &add;
    int (*volatile g_sub)(int, int) = &sub;
    int (*g_slot)(int, int)         = &sub;

    shng::inline_hook<int(int, int)> g_hook;
    volatile int                     g_mid_calls;

    auto add_hooked(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }

    auto on_sub(shng::context & /*ctx*/) -> void {
        g_mid_calls = g_mid_calls + 1;
    }

    auto slot_hooked(int a, int b) -> int {
        return a * b;
    }
} // namespace

auto main() -> int {
    auto hook = shng::inline_hook<int(int, int)>::create(&add, &add_hooked);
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

    auto mid = shng::mid_hook<>::create(reinterpret_cast<void *>(&sub), &on_sub);
    if (!mid) {
        return 4;
    }
    if (g_sub(7, 3) != 4 || g_mid_calls != 1) {
        return 5;
    }
    *mid = shng::mid_hook<> {};
    if (g_sub(7, 3) != 4 || g_mid_calls != 1) {
        return 6;
    }

    auto ptr = shng::pointer_hook<int(int, int)>::create(&g_slot, &slot_hooked);
    if (!ptr || ptr->original() != &sub) {
        return 7;
    }
    if (g_slot(7, 3) != 21) {
        return 8;
    }
    if (!ptr->disable() || g_slot(7, 3) != 4) {
        return 9;
    }
    return 0;
}
