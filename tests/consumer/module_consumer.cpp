// Uses the library only through `import shng;`: installs an inline hook, checks it diverts the
// call, then disables it, and checks that the names a custom thread policy needs are exported.
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include <safetyhook-ng/config.hpp>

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

    /// Freezes nothing; written against the exported names only.
    struct direct_threads {
        template<shng::memory::memory_policy M>
        static auto run_frozen(std::span<const shng::threads::ip_map> /*maps*/,
                               shng::detail::function_ref<std::expected<void, shng::error>()> fn,
                               const shng::options & /*opts*/) -> std::expected<void, shng::error> {
            return fn();
        }
    };

    static_assert(shng::threads::thread_policy<direct_threads>);
    static_assert(std::is_nothrow_move_constructible_v<shng::call_site_hook<int(int, int)>>);
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    static_assert(sizeof(shng::x86::xmm) == 16);
#elifdef SHNG_ARCH_ARM64
    static_assert(sizeof(shng::arm64::qreg) == 16);
    static_assert(std::is_same_v<shng::context, shng::arm64::context>);
    static_assert(requires(shng::options o) { o.allow_scratch_clobber; });
#endif
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
    static_assert(shng::patch::patch_policy<shng::patch::abs_only>);
#endif

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
    void SHNG_MID_CC on_mid(shng::context & /*ctx*/, void * /*user*/) {}

    [[maybe_unused]] constexpr shng::mid_user_fn k_mid = &on_mid;
#endif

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
    if (shng::to_string(g_hook.form()) != std::string_view {"rel32"}) {
        return 4;
    }
    return 0;
}
