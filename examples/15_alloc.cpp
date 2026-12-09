// Where trampolines go: the allocation policies alloc::nearby, alloc::pool and alloc::user.
//
// An inline hook overwrites the start of the target with a jump, and copies the instructions it
// overwrote into a trampoline that ends with a jump back. The short jump forms only reach so far:
//
//   x86       E9 rel32           whole 4 GiB address space (it wraps)
//   x64       E9 rel32           +/-2 GiB; the absolute FF 25 form reaches anywhere but takes
//                                14 bytes of the target instead of 5
//   ARM64     B imm26            +/-128 MiB; the absolute form clobbers x16 and needs an opt-in
//   RV64      AUIPC + JALR       +/-2 GiB (a mid hook without a scratch register: +/-1 MiB)
//   ARM32     B / B.W            +/-32 MiB (A32), +/-16 MiB (Thumb); absolute form is 8-10 bytes
//
// So the trampoline must usually lie near the target. The far forms all cost something: 14 bytes
// of the target on x64, a clobbered x16 and an explicit opt-in on ARM64, 20 to 26 bytes on RV64
// (which many prologues of compressed instructions do not have), and 8 to 10 instead of 4 on
// ARM32. The allocation policies
// decide where the near memory comes from:
//
//   alloc::nearby  the default: finds or maps 64 KiB chunks inside the reach the hook asks for.
//   alloc::pool    only uses chunks pinned up front by alloc::reserve_pool and never maps memory
//                  while hooking, e.g. to reserve room next to a module before its neighbourhood
//                  fills up, or to keep all hook memory in one known place.
//   alloc::user    carves trampolines out of memory you own (options::user_arena), e.g. a code
//                  cave or a region your loader set up.
#include <cstddef>
#include <cstdint>
#include <cstdio>

#include <print>
#include <utility>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/patch.hpp>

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

    auto target() -> std::uintptr_t {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return reinterpret_cast<std::uintptr_t>(&add);
    }

    /// Reach of the short (rel32) jump form from `at`; see the table at the top.
    auto reach_from([[maybe_unused]] std::uintptr_t at) -> std::uintptr_t {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_RV64)
        return std::uintptr_t {1} << 31U;
#elifdef SHNG_ARCH_ARM64
        return std::uintptr_t {128} << 20U;
#elifdef SHNG_ARCH_ARM32
        // Bit 0 of a function address is set for Thumb code.
        return (at & 1U) != 0 ? std::uintptr_t {16} << 20U : std::uintptr_t {32} << 20U;
#else
        return ~std::uintptr_t {0};
#endif
    }

    auto distance(std::uintptr_t a, std::uintptr_t b) -> std::uintptr_t {
        return a > b ? a - b : b - a;
    }

    void print_error(const char *what, const shng::error &e) {
        std::println(stderr, "{}: {}", what, shng::to_string(e.code));
    }

    template<class Hook>
    struct route {
        static inline Hook hook;

        static auto times_ten(int a, int b) -> int { return hook.original()(a, b) * 10; }
    };

    /// Hooks add with `Pack`, checks the hook works and that its trampoline (where original()
    /// points) lies in `expected`, and removes the hook.
    template<shng::policy_pack Pack>
    auto check_hook(const char             *name,
                    shng::alloc::near_range expected,
                    const shng::options    &opts = {}) -> bool {
        using hook_t = shng::inline_hook<int(int, int), Pack>;
        auto &hook   = route<hook_t>::hook;

        auto created = hook_t::create(&add, &route<hook_t>::times_ten, opts);
        if (!created) {
            print_error(name, created.error());
            return false;
        }
        hook = std::move(*created);

        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto trampoline = reinterpret_cast<std::uintptr_t>(hook.original());
        // reset() clears the hook's state, so read the form while the hook is installed.
        const shng::jump_form form     = hook.form();
        const bool            in_range = trampoline >= expected.lo && trampoline < expected.hi;
        const int             hooked   = g_add(2, 3);
        const int             original = hook.original()(2, 3);
        hook.reset();
        const int restored = g_add(2, 3);

        std::println("{}: {} jump, trampoline {:.1f} MiB from the target",
                     name,
                     shng::to_string(form),
                     static_cast<double>(distance(trampoline, target())) / (1024.0 * 1024.0));
        if (!in_range) {
            std::println(stderr,
                         "{}: trampoline at {:#x} is outside [{:#x}, {:#x})",
                         name,
                         trampoline,
                         expected.lo,
                         expected.hi);
            return false;
        }
        if (hooked != 50 || original != 5 || restored != 5) {
            std::println(stderr,
                         "{}: expected 50, 5, 5 but got {}, {}, {}",
                         name,
                         hooked,
                         original,
                         restored);
            return false;
        }
        return true;
    }

    /// alloc::nearby, the default. It needs no setup: the hook works out the range its jumps
    /// reach and nearby finds memory there. rel32_only keeps x64 and ARM32 from falling back to
    /// their absolute form, whose trampoline may lie anywhere, so the range check below holds.
    auto check_nearby() -> bool {
        using nearby_pack = shng::with_patch<shng::default_policies, shng::patch::rel32_only>;
        const auto reach  = shng::alloc::range_around(target(), target(), reach_from(target()));
        return check_hook<nearby_pack>("nearby", reach);
    }

    using pool_pack = shng::with_alloc<shng::default_policies, shng::alloc::pool>;

    /// alloc::pool: reserve first, then hook.
    auto check_pool() -> bool {
        using hook_t = shng::inline_hook<int(int, int), pool_pack>;

        // Nothing is reserved yet, and pool never maps memory on its own.
        if (auto early = hook_t::create(&add, &route<hook_t>::times_ten);
            early || early.error().code != shng::errc::no_memory_in_range) {
            std::println(stderr, "pool: expected no_memory_in_range before reserve_pool");
            return false;
        }
        std::println("pool: no_memory_in_range before reserve_pool, as expected");

        // To cover a whole module, pass its lowest and highest code address (in either order):
        // range_around returns the addresses within the given distance of both, so every
        // function in between can reach the pool. Here the span runs between two functions of
        // this program. Half the reach keeps all of the pool, trampolines included, comfortably
        // inside it.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto other = reinterpret_cast<std::uintptr_t>(&distance);
        const auto range = shng::alloc::range_around(target(), other, reach_from(target()) / 2);
        if (auto r = shng::alloc::reserve_pool(range, std::size_t {64} * 1024); !r) {
            print_error("reserve_pool", r.error());
            return false;
        }
        return check_hook<pool_pack>("pool", range);
    }

    /// Maps `size` bytes of read-write-execute memory within `reach` of `around`, probing outward
    /// in 64 KiB steps (the allocation granularity on Windows, whole pages elsewhere). Stands in
    /// for wherever your own memory comes from; alloc::nearby searches more cleverly.
    auto map_near(std::uintptr_t around, std::size_t size, std::uintptr_t reach) -> std::uintptr_t {
        constexpr std::uintptr_t step = std::uintptr_t {64} * 1024;
        constexpr auto           rwx  = shng::os::access::read | shng::os::access::write |
                                        shng::os::access::execute;
        const std::uintptr_t     base = around / step * step;
        const std::uintptr_t     top  = ~std::uintptr_t {0};
        for (std::uintptr_t d = step; d < reach - size - step; d += step) {
            if (d <= base) {
                if (auto p = shng::os::allocate_at(base - d, size, rwx)) {
                    return *p;
                }
            }
            if (d <= top - base - size) {
                if (auto p = shng::os::allocate_at(base + d, size, rwx)) {
                    return *p;
                }
            }
        }
        return 0;
    }

    using user_pack = shng::with_alloc<shng::default_policies, shng::alloc::user>;

    /// alloc::user: trampolines come from caller-owned memory registered as a shng::arena.
    auto check_user() -> bool {
        constexpr std::size_t size = shng::arena::max_size;
        const std::uintptr_t  mem  = map_near(target(), size, reach_from(target()) / 2);
        if (mem == 0) {
            std::println(stderr, "user: found no free memory near the target");
            return false;
        }

        bool ok = true;
        {
            // Here the memory is RWX, so the execute and write addresses are the same. A
            // W^X setup would map the same pages twice and pass both views.
            shng::arena arena {mem, mem, size};

            shng::options opts {};
            opts.user_arena = &arena;
            ok              = check_hook<user_pack>("user", {.lo = mem, .hi = mem + size}, opts);

            // The arena must outlive every hook allocated from it; leaving this scope
            // unregisters it, after the hook above is gone.
        }

        // Without an arena in the options there is nothing to allocate from.
        using hook_t = shng::inline_hook<int(int, int), user_pack>;
        if (auto none = hook_t::create(&add, &route<hook_t>::times_ten);
            none || none.error().code != shng::errc::invalid_argument) {
            std::println(stderr, "user: expected invalid_argument without options::user_arena");
            ok = false;
        }

        shng::os::free(mem, size);
        return ok;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    bool ok = check_nearby();
    ok      = check_pool() && ok;
    ok      = check_user() && ok;
    if (!ok) {
        std::println(stderr, "some allocation checks failed");
        return 1;
    }
    std::println("all allocation checks passed");
    return 0;
}
