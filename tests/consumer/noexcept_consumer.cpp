// Built with -fno-exceptions -fno-rtti (MSVC: /EHs-c- /GR-). Only the umbrella header is
// included, and every hook template is instantiated with the default and a custom policy pack.
#include <cstdint>

#include <shng.hpp>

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

    [[maybe_unused]] int (*volatile g_add)(int, int) = &add;

    shng::inline_hook<int(int, int), custom_policies> g_hook;

    auto add_hooked(int a, int b) -> int {
        return g_hook.original()(a, b) * 10;
    }

    auto mid_noop(shng::context & /*ctx*/) -> void {}

    void SHNG_MID_CC mid_user_noop(shng::context & /*ctx*/, void * /*user*/) {}

    // Never called: forces the typed vm_hook, pointer_hook and call_site_hook members and the
    // callable overloads to compile.
    [[maybe_unused]] auto instantiate_only(void *target, widget *object, int (**slot)(int, int))
        -> bool {
        auto vmt = shng::vmt_hook<custom_policies>::create(object);
        if (!vmt) {
            return false;
        }
        auto const vm = vmt->hook_method(0, &hooked_value);
        auto ph = shng::pointer_hook<int(int, int), custom_policies>::create(slot, &add_hooked);
        if (ph && (ph->original() == nullptr || !ph->disable() || !ph->enable())) {
            return false;
        }
        auto cs = shng::call_site_hook<int(int, int), custom_policies>::create(target, &add_hooked);
        if (cs && (cs->original() == nullptr || !cs->disable() || !cs->enable())) {
            return false;
        }
        auto const mh = shng::mid_hook<custom_policies>::create(target, &mid_noop);
        auto const mc =
            shng::mid_hook<>::create(target, [object](shng::context &) -> void { (void)object; });
        auto const mu = shng::mid_hook<custom_policies>::create(target, &mid_user_noop, object);
        auto const bs = shng::breakpoint_hook<custom_policies>::create(target, &mid_noop);
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
        auto const bh = shng::breakpoint_hook<>::create(target,
                                                        &mid_user_noop,
                                                        object,
                                                        {},
                                                        shng::breakpoint_kind::hardware);
        if (!bh) {
            return false;
        }
#endif
        auto const be =
            shng::hook_breakpoint(target, [object](shng::context &) -> void { (void)object; });
#ifdef SHNG_ARCH_ARM64
        // The ARM64-only absolute form, which needs the scratch-register opt-in.
        auto ab = shng::inline_hook<int(int, int),
                                    shng::with_patch<custom_policies, shng::patch::abs_only>>::
            create(target, &add_hooked, shng::options {.allow_scratch_clobber = true});
        if (!ab) {
            return false;
        }
#elifdef SHNG_ARCH_RV64
        // The absolute form, which on RV64 goes through t1 at an entry and needs no opt-in.
        auto ab = shng::inline_hook<
            int(int, int),
            shng::with_patch<custom_policies, shng::patch::abs_only>>::create(target, &add_hooked);
        if (!ab) {
            return false;
        }
#elifdef SHNG_ARCH_ARM32
        // The absolute form is a clobber-free LDR pc literal and needs no opt-in. Bit 0 of the
        // target selects Thumb.
        auto ab = shng::inline_hook<
            int(int, int),
            shng::with_patch<custom_policies, shng::patch::abs_only>>::create(target, &add_hooked);
        if (!ab) {
            return false;
        }
        auto thumb = reinterpret_cast<void *>(reinterpret_cast<std::uintptr_t>(target) | 1U);
        auto mt    = shng::mid_hook<custom_policies>::create(thumb, &mid_noop);
        if (!mt) {
            return false;
        }
#endif
        return vm.has_value() && mh.has_value() && mc.has_value() && mu.has_value() &&
               ph.has_value() && cs.has_value() && bs.has_value() && be.has_value();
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
template class shng::call_site_hook<int(int, int)>;
template class shng::call_site_hook<int(int, int), custom_policies>;
template class shng::mid_hook<>;
template class shng::mid_hook<custom_policies>;
template class shng::breakpoint_hook<>;
template class shng::breakpoint_hook<custom_policies>;
#if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)
template class shng::got_hook<int(int, int)>;
template class shng::got_hook<int(int, int), custom_policies>;
#endif

#ifdef SHNG_OS_FREEBSD
using freebsd_raw_policies =
    shng::with_threads<shng::with_memory<shng::default_policies, shng::memory::freebsd_raw_syscall>,
                       shng::threads::freebsd_signal_stop<>>;
using freebsd_procfs_policies =
    shng::with_memory<shng::default_policies, shng::memory::freebsd_procfs_mem>;
template class shng::inline_hook<int(int, int), freebsd_raw_policies>;
template class shng::inline_hook<int(int, int), freebsd_procfs_policies>;
template class shng::mid_hook<freebsd_raw_policies>;
template class shng::got_hook<int(int, int), freebsd_procfs_policies>;
#endif

#ifdef SHNG_OS_WINDOWS
template class shng::iat_hook<int(int, int)>;
template class shng::iat_hook<int(int, int), custom_policies>;
template class shng::eat_hook<int(int, int)>;
template class shng::eat_hook<int(int, int), custom_policies>;
#endif

auto main() -> int {
    auto hook = shng::inline_hook<int(int, int), custom_policies>::create(&add, &add_hooked);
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
    return 0;
}
