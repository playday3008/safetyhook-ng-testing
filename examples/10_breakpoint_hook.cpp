// Breakpoint hooks: a mid-hook callback entered through a trap instead of a jump.
//
// shng::breakpoint_hook runs a callback when execution reaches one instruction, with the same
// shng::context and the same resume rules as a mid hook, so a mid-hook callback works unchanged.
// What differs is how execution gets there:
//
// - breakpoint_kind::software overwrites only the start of the one instruction with the CPU's
//   trap instruction (one byte, INT3, on x86). A mid hook writes a jump of 4 to 14 bytes, which
//   covers neighbouring instructions, and on some architectures (x86 rel32, ARM64, RV64 without
//   a scratch register) needs memory for its stub within jump reach. A software breakpoint needs
//   neither, though on ARM64 and RV64 a copy of the instruction placed out of reach costs a
//   second trap per hit. Choose it for an instruction too close to a branch target or to the end
//   of a function for a jump to fit, or where no memory is in reach.
// - breakpoint_kind::hardware writes no code at all: a CPU debug register raises the trap. Choose
//   it for code that must not change, such as code that checksums itself. There are only a few
//   debug registers (4 on x86), and the OS has to let a process set its own (see hardware()).
//   It exists only where SHNG_HAS_HARDWARE_BREAKPOINTS is defined: Linux on x86, x64, ARM64
//   and ARM32, and Windows on x86 and x64.
//
// The price is a kernel round trip per hit (a signal on Linux and FreeBSD, an exception on
// Windows): microseconds, against nanoseconds for a mid hook. Prefer a mid hook on hot code.
//
// The trap is taken by one handler for the whole process, installed the first time a breakpoint
// hook is enabled (a hook created with options::start_disabled does not install it yet) and kept
// until the process exits. On POSIX it takes over the SIGTRAP action, and SIGILL on ARM32,
// passing on every trap that is not a hook's. A process can have at most 256 breakpoint hooks,
// and one per instruction.

#include <cstdint>
#include <cstdio>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <print>
#include <utility>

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
    // The function to hook. Not inlined, and the volatile locals keep it a real function with a
    // prologue rather than a single instruction.
    EXAMPLE_NOINLINE auto mix(int a, int b) -> int {
        const volatile int x = a;
        const volatile int y = b;
        return (x * 31) + y;
    }

    // Calls go through a volatile pointer, so the compiler cannot inline them or compute the
    // result at compile time: every call really enters mix.
    int (*volatile g_mix)(int, int) = &mix;

    auto target() -> void * {
        // On ARM32 the address of a Thumb function has bit 0 set, which tells the library to
        // hook it as Thumb code.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return reinterpret_cast<void *>(g_mix);
    }

    // At a function's first instruction the calling convention fixes where the arguments are and
    // where the caller continues. Both helpers are valid only there.
#ifdef SHNG_ARCH_X64
    auto args(const shng::context &ctx) -> std::pair<int, int> {
#    ifdef SHNG_OS_WINDOWS
        return {static_cast<int>(ctx.rcx), static_cast<int>(ctx.rdx)};
#    else
        return {static_cast<int>(ctx.rdi), static_cast<int>(ctx.rsi)};
#    endif
    }
    // At the first instruction rsp points at the return address. Setting trampoline_rsp to it
    // resumes there with that slot popped, as `ret` would: the function body never runs.
    void return_from_function(shng::context &ctx, int result) {
        ctx.rax            = static_cast<std::uint32_t>(result);
        ctx.trampoline_rsp = ctx.rsp;
    }
#elifdef SHNG_ARCH_X86
    // cdecl: [esp] is the return address and the arguments follow it.
    auto args(const shng::context &ctx) -> std::pair<int, int> {
        std::array<int, 2> a {};
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto *stack = reinterpret_cast<const void *>(ctx.esp + sizeof(std::uintptr_t));
        std::memcpy(a.data(), stack, sizeof(a));
        const auto [first, second] = a;
        return {first, second};
    }
    void return_from_function(shng::context &ctx, int result) {
        ctx.eax            = static_cast<std::uint32_t>(result);
        ctx.trampoline_esp = ctx.esp;
    }
#elifdef SHNG_ARCH_ARM64
    auto args(const shng::context &ctx) -> std::pair<int, int> {
        return {static_cast<int>(ctx.x0), static_cast<int>(ctx.x1)};
    }
    void return_from_function(shng::context &ctx, int result) {
        ctx.x0 = static_cast<std::uint32_t>(result);
        ctx.pc = ctx.lr;
    }
#elifdef SHNG_ARCH_RV64
    auto args(const shng::context &ctx) -> std::pair<int, int> {
        return {static_cast<int>(ctx.a0), static_cast<int>(ctx.a1)};
    }
    void return_from_function(shng::context &ctx, int result) {
        // The RV64 psABI returns an int sign-extended to 64 bits.
        ctx.a0 = static_cast<std::uint64_t>(static_cast<std::int64_t>(result));
        ctx.pc = ctx.ra;
    }
#elifdef SHNG_ARCH_ARM32
    auto args(const shng::context &ctx) -> std::pair<int, int> {
        return {static_cast<int>(ctx.r0), static_cast<int>(ctx.r1)};
    }
    void return_from_function(shng::context &ctx, int result) {
        // Bit 0 of lr says whether the caller is Thumb code. The thread resumes in the state the
        // T bit (bit 5) of cpsr names, so it is set to match lr.
        constexpr std::uint32_t t_bit = 1U << 5;
        ctx.r0                        = static_cast<std::uint32_t>(result);
        ctx.pc                        = ctx.lr & ~1U;
        ctx.cpsr                      = (ctx.cpsr & ~t_bit) | ((ctx.lr & 1U) != 0 ? t_bit : 0U);
    }
#endif

    auto check(const char *what, int got, int want) -> bool {
        if (got != want) {
            std::println(stderr, "MISMATCH {}: got {}, want {}", what, got, want);
            return false;
        }
        return true;
    }

    void print_error(const char *what, const shng::error &e) {
        std::println("{}: {} (os code {})", what, shng::to_string(e.code), e.os_code);
    }

    // The callback runs inside the trap handler, possibly while the interrupted code holds
    // locks, so it only records; the printing happens afterwards. Lock-free atomics are safe to
    // use from a signal handler.
    std::atomic<int> g_hits {0};
    std::atomic<int> g_first_arg {0};

    // A mid_fn takes the context by non-const reference even when it only reads it.
    // NOLINTNEXTLINE(misc-const-correctness)
    void record_hit(shng::context &ctx) {
        g_first_arg = args(ctx).first;
        ++g_hits;
    }

    // A software breakpoint with a plain function callback, through the class itself.
    auto software() -> bool {
        auto hook = shng::breakpoint_hook<>::create(target(), &record_hit);
        if (!hook) {
            print_error("software breakpoint_hook::create failed", hook.error());
            return false;
        }
        // Leaving the context alone runs the hooked instruction (from a copy) and goes on.
        const int result = g_mix(5, 4);
        std::println(
            "software: mix(5, 4) = {}, {} hit, first argument {}, {} byte(s) of code replaced",
            result,
            g_hits.load(),
            g_first_arg.load(),
            hook->original_bytes().size());
        bool ok = check("mix(5, 4)", result, (5 * 31) + 4);
        ok      = check("hits", g_hits, 1) && ok;
        ok      = check("first argument", g_first_arg, 5) && ok;

        // Every hit is a trap into the kernel and back.
        constexpr int calls = 1000;
        const auto    start = std::chrono::steady_clock::now();
        for (int i = 0; i < calls; ++i) {
            g_mix(i, 1);
        }
        const std::chrono::duration<double, std::micro> took =
            std::chrono::steady_clock::now() - start;
        std::println("software: {:.2f} us per hooked call", took.count() / calls);
        ok = check("hits after the loop", g_hits, 1 + calls) && ok;

        // Disabling puts the original instruction back; enabling writes the trap again.
        if (auto r = hook->disable(); !r) {
            print_error("disable failed", r.error());
            return false;
        }
        g_mix(1, 1);
        ok = check("hits while disabled", g_hits, 1 + calls) && ok;
        if (auto r = hook->enable(); !r) {
            print_error("enable failed", r.error());
            return false;
        }
        g_mix(1, 1);
        ok = check("hits after enable", g_hits, 2 + calls) && ok;
        return ok;
    }

    // A software breakpoint whose callback, a capturing lambda, skips the function and makes the
    // caller see another result. shng::hook_breakpoint is the short form of
    // breakpoint_hook<>::create.
    auto replace_result() -> bool {
        std::atomic<int> skipped {0};
        const auto hook = shng::hook_breakpoint(target(), [&skipped](shng::context &ctx) -> void {
            const auto [a, b] = args(ctx);
            if (a == b) {
                return_from_function(ctx, -1);
                ++skipped;
            }
        });
        if (!hook) {
            print_error("hook_breakpoint failed", hook.error());
            return false;
        }
        const int same  = g_mix(3, 3);
        const int other = g_mix(3, 4);
        std::println("replaced: mix(3, 3) = {}, mix(3, 4) = {}", same, other);
        bool ok = check("mix(3, 3)", same, -1);
        ok      = check("mix(3, 4)", other, (3 * 31) + 4) && ok;
        ok      = check("calls skipped", skipped, 1) && ok;
        return ok;
    }

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
    // A hardware breakpoint: no code changes, so original_bytes() is empty. Whether one can be
    // set depends on the system, so creating it fails in some places, and a program should be
    // ready for that (it can fall back to a software breakpoint):
    // - errc::not_supported: Linux before 5.13 or with perf_event_paranoid above 2, a seccomp
    // filter or security
    //   module that refuses perf_event_open (the default in many containers), CPUs or emulators
    //   without perf execute breakpoints (qemu-user among them), and virtual machines that drop
    //   debug registers. os_code holds the system's error where there is one.
    // - errc::not_enough_space: every debug register is taken, by other hooks or a debugger; an
    //   ARM32 kernel that does not support the CPU's debug architecture (it reports none); or,
    //   on Linux, the process is out of file descriptors (one per armed thread).
    //
    // Threads differ by OS. On Linux an armed thread passes the breakpoint to the threads it
    // creates. On Windows debug registers belong to each thread and a new thread starts without
    // them, so only the threads that exist when the hook is enabled trap; call refresh() after
    // creating threads to arm them too.
    auto hardware() -> bool {
        std::atomic<int> hits {0};
        const auto       hook = shng::hook_breakpoint(
            target(),
            [&hits](shng::context &) -> void { ++hits; },
            {},
            shng::breakpoint_kind::hardware);
        if (!hook) {
            if (hook.error().code == shng::errc::not_supported ||
                hook.error().code == shng::errc::not_enough_space) {
                print_error("hardware: not available here, skipped", hook.error());
                return true;
            }
            print_error("hardware hook_breakpoint failed", hook.error());
            return false;
        }
        const int result = g_mix(2, 1);
        std::println("hardware: mix(2, 1) = {}, {} hit, {} bytes of code replaced",
                     result,
                     hits.load(),
                     hook->original_bytes().size());
        bool ok = check("mix(2, 1)", result, (2 * 31) + 1);
        ok      = check("hits", hits, 1) && ok;
        ok      = check("bytes replaced", static_cast<int>(hook->original_bytes().size()), 0) && ok;
        return ok;
    }
#endif
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    // Each step hooks the same instruction, and its hook is destroyed (which disables it and frees
    // what it holds) before the next one is created there.
    bool ok = software();
    ok      = replace_result() && ok;
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
    ok = hardware() && ok;
#endif
    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
