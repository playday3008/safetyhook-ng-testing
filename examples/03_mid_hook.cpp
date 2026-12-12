// Mid hooks: run a callback at one instruction, with the registers in hand.
//
// shng::mid_hook diverts one instruction into a callback that receives a shng::context, the
// general-purpose and vector registers as they were at that instruction. Whatever the callback
// writes into the context is what the hooked code continues with, except the stack pointer,
// which is only there to be read. Use it to look at or change
// state inside code you do not want to replace as a whole: an argument before the function reads
// it, a value in a register halfway through a routine, a flag before a branch. To replace a whole
// function, an inline_hook is simpler.
//
// The hook below sits on the first instruction of an ordinary function, where the calling
// convention fixes where every argument is, so the example works the same with every compiler
// and optimisation level. An address in the middle of compiled code depends on the exact
// instructions the compiler emitted; real uses take such addresses from a disassembly of the
// binary they patch.
//
// It shows the three callback forms (a plain function, a function with a user pointer, and a
// capturing lambda) and a callback that changes an argument, and with it the result.

#include <cstdint>
#include <cstdio>
#include <cstring>

#include <print>

#include <shng.hpp>

#ifdef _MSC_VER
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// GCC's noipa also stops it from deriving facts about the body (a constant result, say) and using
// them at the call site.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    // The function to hook. It is not inlined, and its body is long enough on every architecture
    // for the jump the hook writes over its first instructions. The volatile local keeps the
    // compiler from reducing it to a single instruction.
    EXAMPLE_NOINLINE auto scale(int x) -> int {
        const volatile int v = x;
        int                r = v * 3;
        r += v / 7;
        return r + 1;
    }

    // Calls go through a volatile pointer, so the compiler cannot inline them or compute the
    // result at compile time: every call really enters scale.
    int (*volatile g_scale)(int) = &scale;

    auto expected_scale(int x) -> int {
        return (x * 3) + (x / 7) + 1;
    }

    // Where the first int argument is at a function's first instruction. An int occupies the low
    // 32 bits of a 64-bit register; it is written back sign-extended, which RV64 requires and the
    // other ABIs accept.
#if defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
    auto first_arg(const shng::context &ctx) -> int {
        return static_cast<int>(ctx.rcx);
    }
    void set_first_arg(shng::context &ctx, int value) {
        ctx.rcx = static_cast<std::uint64_t>(static_cast<std::int64_t>(value));
    }
#elifdef SHNG_ARCH_X64
    auto first_arg(const shng::context &ctx) -> int {
        return static_cast<int>(ctx.rdi);
    }
    void set_first_arg(shng::context &ctx, int value) {
        ctx.rdi = static_cast<std::uint64_t>(static_cast<std::int64_t>(value));
    }
#elifdef SHNG_ARCH_X86
    // cdecl passes arguments on the stack. ctx.esp is the stack pointer at the hooked
    // instruction (writing ctx.esp itself has no effect); at a function's first instruction
    // [esp] is the return address and the first argument is just above it. Writing that stack
    // slot changes the argument the function reads.
    auto first_arg_slot(const shng::context &ctx) -> void * {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return reinterpret_cast<void *>(ctx.esp + sizeof(std::uintptr_t));
    }
    auto first_arg(const shng::context &ctx) -> int {
        int value = 0;
        std::memcpy(&value, first_arg_slot(ctx), sizeof(value));
        return value;
    }
    // Non-const like the other architectures' helpers: it changes the hooked code's argument.
    // NOLINTNEXTLINE(misc-const-correctness)
    void set_first_arg(shng::context &ctx, int value) {
        std::memcpy(first_arg_slot(ctx), &value, sizeof(value));
    }
#elifdef SHNG_ARCH_ARM64
    auto first_arg(const shng::context &ctx) -> int {
        return static_cast<int>(ctx.x0);
    }
    void set_first_arg(shng::context &ctx, int value) {
        ctx.x0 = static_cast<std::uint64_t>(static_cast<std::int64_t>(value));
    }
#elifdef SHNG_ARCH_RV64
    auto first_arg(const shng::context &ctx) -> int {
        return static_cast<int>(ctx.a0);
    }
    void set_first_arg(shng::context &ctx, int value) {
        ctx.a0 = static_cast<std::uint64_t>(static_cast<std::int64_t>(value));
    }
#elifdef SHNG_ARCH_ARM32
    auto first_arg(const shng::context &ctx) -> int {
        return static_cast<int>(ctx.r0);
    }
    void set_first_arg(shng::context &ctx, int value) {
        ctx.r0 = static_cast<std::uint32_t>(value);
    }
#endif

    // The hook options. On RV64 a mid hook's patch is by default a direct jump that reaches only
    // +/-1 MiB, and free memory for its stub that close to code in an executable is often not
    // there. At a function's first instruction t1 (x6) holds nothing (the psABI lets every call,
    // a PLT stub's included, clobber it), so the hook may use it to jump +/-2 GiB. Every other
    // architecture ignores scratch_register.
    auto hook_options() -> shng::options {
        shng::options o;
#ifdef SHNG_ARCH_RV64
        o.scratch_register = 6;
#endif
        return o;
    }

    auto target() -> void * {
        // On ARM32 the address of a Thumb function has bit 0 set, which tells the library to
        // hook it as Thumb code.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return reinterpret_cast<void *>(g_scale);
    }

    auto check(const char *what, int got, int want) -> bool {
        if (got != want) {
            std::println(stderr, "MISMATCH {}: got {}, want {}", what, got, want);
            return false;
        }
        return true;
    }

    auto created(const auto &hook) -> bool {
        if (!hook) {
            std::println(stderr, "mid_hook::create failed: {}", shng::to_string(hook.error().code));
            return false;
        }
        return true;
    }

    // Form 1: a plain function, shng::mid_fn. It has no state of its own, so it reports through
    // a global.
    int g_seen_arg = 0;

    // A mid_fn takes the context by non-const reference even when it only reads it.
    // NOLINTNEXTLINE(misc-const-correctness)
    void remember_arg(shng::context &ctx) {
        g_seen_arg = first_arg(ctx);
    }

    auto plain_function() -> bool {
        const auto hook = shng::mid_hook<>::create(target(), &remember_arg, hook_options());
        if (!created(hook)) {
            return false;
        }
        const int result = g_scale(12);
        std::println("plain function: scale(12) = {}, the hook saw argument {}",
                     result,
                     g_seen_arg);
        // The callback only looked, so the function computes what it always does.
        bool ok = check("scale(12)", result, expected_scale(12));
        ok      = check("argument seen", g_seen_arg, 12) && ok;
        return ok;
    }

    // Form 2: a function with a user pointer, shng::mid_user_fn, given to create() next to the
    // function. SHNG_MID_CC pins the calling convention the hook's stub calls it with (cdecl on
    // x86, whatever /Gz or -mregparm make the default; nothing elsewhere).
    struct call_log {
        int calls = 0;
        int sum   = 0;
    };

    // NOLINTNEXTLINE(misc-const-correctness)
    void SHNG_MID_CC log_call(shng::context &ctx, void *user) {
        auto &log = *static_cast<call_log *>(user);
        ++log.calls;
        log.sum += first_arg(ctx);
    }

    auto user_pointer() -> bool {
        call_log   log;
        const auto hook = shng::mid_hook<>::create(target(), &log_call, &log, hook_options());
        if (!created(hook)) {
            return false;
        }
        bool ok = true;
        for (int i = 1; i <= 4; ++i) {
            ok = check("scale(i)", g_scale(i), expected_scale(i)) && ok;
        }
        std::println("user pointer: {} calls, arguments summing to {}", log.calls, log.sum);
        ok = check("calls", log.calls, 4) && ok;
        ok = check("sum of arguments", log.sum, 1 + 2 + 3 + 4) && ok;
        return ok;
    }

    // Form 3: any callable, such as a capturing lambda; the hook keeps its own copy for as long
    // as it lives. This one replaces a negative argument before the function reads it, which
    // changes what the function returns.
    auto capturing_lambda() -> bool {
        constexpr int fallback = 100;
        int           replaced = 0;
        auto          hook     = shng::mid_hook<>::create(
            target(),
            [&replaced](shng::context &ctx) -> void {
                if (first_arg(ctx) < 0) {
                    set_first_arg(ctx, fallback);
                    ++replaced;
                }
            },
            hook_options());
        if (!created(hook)) {
            return false;
        }
        const int hooked = g_scale(-5);
        const int kept   = g_scale(5);
        std::println("capturing lambda: scale(-5) = {}, scale(5) = {}", hooked, kept);
        bool ok = check("scale(-5), hooked", hooked, expected_scale(fallback));
        ok      = check("scale(5), hooked", kept, expected_scale(5)) && ok;
        ok      = check("arguments replaced", replaced, 1) && ok;

        // reset() (or destroying the hook) puts the original instructions back.
        hook->reset();
        const int unhooked = g_scale(-5);
        std::println("after reset: scale(-5) = {}", unhooked);
        ok = check("scale(-5), unhooked", unhooked, expected_scale(-5)) && ok;
        return ok;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    bool ok = plain_function();
    ok      = user_pointer() && ok;
    ok      = capturing_lambda() && ok;
    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
