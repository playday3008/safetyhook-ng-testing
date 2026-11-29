// Built with -fno-exceptions -fno-rtti (MSVC: /EHs-c- /GR-). Only the umbrella header is
// included, and every hook template is instantiated with the default and a custom policy pack.
#include <safetyhook-ng.hpp>

namespace {
    using custom_policies = shng::with_threads<shng::default_policies, shng::threads::none>;

    class widget {
      public:
        widget()                                   = default;
        widget(const widget &)                     = delete;
        auto operator=(const widget &) -> widget & = delete;
        widget(widget &&)                          = delete;
        auto operator=(widget &&) -> widget &      = delete;
        virtual ~widget()                          = default;
        virtual auto value() -> int { return 1; }
    };

    auto hooked_value(widget * /*self*/) -> int {
        return 2;
    }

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

    shng::inline_hook<int(int, int), custom_policies> g_hook;

    auto add_hooked(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    auto mid_noop(shng::context & /*ctx*/) -> void {}
#endif

    // Never called: forces the typed vm_hook, pointer_hook and call_site_hook members and the
    // callable overloads to compile.
    [[maybe_unused]] auto instantiate_only(void *target, widget *object, int (**slot)(int, int))
        -> bool {
        auto vmt = shng::vmt_hook<custom_policies>::create(object);
        if (!vmt) {
            return false;
        }
        auto vm = vmt->hook_method(0, &hooked_value);
        auto ph = shng::pointer_hook<int(int, int), custom_policies>::create(slot, &add_hooked);
        if (ph && (ph->original() == nullptr || !ph->disable() || !ph->enable())) {
            return false;
        }
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        auto mh = shng::mid_hook<custom_policies>::create(target, &mid_noop);
        auto mc =
            shng::mid_hook<>::create(target, [object](shng::context &) -> void { (void)object; });
        auto cs = shng::call_site_hook<int(int, int), custom_policies>::create(target, &add_hooked);
        if (cs && (cs->original() == nullptr || !cs->disable() || !cs->enable())) {
            return false;
        }
        return vm.has_value() && mh.has_value() && mc.has_value() && ph.has_value() &&
               cs.has_value();
#else
        (void)target;
        return vm.has_value() && ph.has_value();
#endif
    }
} // namespace

template class shng::inline_hook<int(int, int)>;
template class shng::inline_hook<int(int, int), custom_policies>;
template class shng::vmt_hook<>;
template class shng::vmt_hook<custom_policies>;
template class shng::batch<>;
template class shng::batch<custom_policies>;
template class shng::pointer_hook<int(int, int)>;
template class shng::pointer_hook<int(int, int), custom_policies>;
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
template class shng::mid_hook<>;
template class shng::mid_hook<custom_policies>;
template class shng::call_site_hook<int(int, int)>;
template class shng::call_site_hook<int(int, int), custom_policies>;
#endif
#ifdef SHNG_OS_LINUX
template class shng::got_hook<int(int, int)>;
template class shng::got_hook<int(int, int), custom_policies>;
#endif

#ifdef SHNG_OS_WINDOWS
template class shng::iat_hook<int(int, int)>;
template class shng::iat_hook<int(int, int), custom_policies>;
template class shng::eat_hook<int(int, int)>;
template class shng::eat_hook<int(int, int), custom_policies>;
#endif

auto main() -> int {
    auto hook = shng::inline_hook<int(int, int), custom_policies>::create(&add, &add_hooked);
#ifdef SHNG_ARCH_ARM64
    // No ARM64 inline engine yet: the hook must fail cleanly and leave `add` working.
    if (hook || hook.error().code != shng::errc::unsupported_instruction || g_add(2, 3) != 5) {
        return 1;
    }
#else
    if (!hook) {
        return 1;
    }
    g_hook = std::move(*hook);
    if (g_add(2, 3) != 50) {
        return 2;
    }
    if (g_hook.original()(2, 3) != 5) {
        return 3;
    }
    if (!g_hook.disable() || g_add(2, 3) != 5) {
        return 4;
    }
#endif
    return 0;
}
