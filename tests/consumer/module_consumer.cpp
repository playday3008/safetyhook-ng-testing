// Uses the library only through `import shng;`: installs an inline hook, checks it diverts the
// call, then disables it, and checks that the names a custom thread policy needs are exported.
#include <cstdint>

#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include <shng/config.hpp>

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
#elifdef SHNG_ARCH_RV64
    static_assert(sizeof(shng::rv64::freg) == 8);
    static_assert(std::is_same_v<shng::context, shng::rv64::context>);
    static_assert(requires(shng::options o) { o.scratch_register; });
#elifdef SHNG_ARCH_ARM32
    static_assert(sizeof(shng::arm32::dreg) == 8);
    static_assert(std::is_same_v<shng::context, shng::arm32::context>);
#endif
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
    static_assert(shng::patch::patch_policy<shng::patch::abs_only>);
#endif

    void SHNG_MID_CC on_mid(shng::context & /*ctx*/, void * /*user*/) {}

    [[maybe_unused]] constexpr shng::mid_user_fn k_mid = &on_mid;

    void on_hit(shng::context & /*ctx*/) {}

    static_assert(std::is_same_v<decltype(shng::hook_breakpoint(nullptr, &on_hit)),
                                 std::expected<shng::breakpoint_hook<>, shng::error>>);
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
    static_assert(static_cast<int>(shng::breakpoint_kind::software) !=
                  static_cast<int>(shng::breakpoint_kind::hardware));
#endif

    // Never called: instantiates a software and, where there is one, a hardware breakpoint hook
    // through the module.
    [[maybe_unused]] auto instantiate_breakpoint(void *target) -> bool {
        auto sw = shng::breakpoint_hook<>::create(target, &on_hit);
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
        auto hw = shng::breakpoint_hook<>::create(target,
                                                  &on_mid,
                                                  nullptr,
                                                  {},
                                                  shng::breakpoint_kind::hardware);
        if (!hw) {
            return false;
        }
#endif
        auto ez = shng::hook_breakpoint(target, [](shng::context &) {});
        return sw.has_value() && ez.has_value();
    }

    auto add_hooked(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }

#ifdef SHNG_OS_FREEBSD
    using freebsd_policies = shng::with_threads<
        shng::with_memory<shng::default_policies, shng::memory::freebsd_raw_syscall>,
        shng::threads::freebsd_signal_stop<>>;
    static_assert(shng::memory::memory_policy<shng::memory::freebsd_procfs_mem>);
    static_assert(
        std::is_same_v<shng::threads::platform_default, shng::threads::freebsd_signal_stop<>>);

    // Never called: instantiates a hook and a GOT hook through the FreeBSD policies.
    [[maybe_unused]] auto instantiate_freebsd(std::uintptr_t module) -> bool {
        auto ih = shng::inline_hook<int(int, int), freebsd_policies>::create(&add, &add_hooked);
        auto gh =
            shng::got_hook<int(int, int), freebsd_policies>::create(module, "add", &add_hooked);
        return ih.has_value() && gh.has_value();
    }
#endif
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
