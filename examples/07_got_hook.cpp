// GOT hooks: redirect the calls one ELF module makes to an imported function.
//
// A module (the executable or a shared library) calls a function from another library through
// a slot in its own Global Offset Table, which the dynamic linker fills with the function's
// address. shng::got_hook rewrites that slot, so the module's calls go to a replacement while
// the library itself, and every other module, keep calling the real function. No code is
// patched. Use it to trace, fake or filter what one module asks of libc or another library,
// the way an LD_PRELOAD shim would, but from inside the running process and for one module
// only. Linux and FreeBSD.
//
// Below, the executable's own calls to getpid() are counted on their way to the real getpid().
// The library takes care of the binding details: a slot that lazy binding has not filled yet
// (glibc, FreeBSD), a GOT made read-only by full RELRO, PIE or not.

#include <print>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

#include <shng.hpp>

// GCC's noipa also keeps it from using facts about the body at the call site.
#ifdef __clang__
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    using getpid_fn = pid_t();

    shng::got_hook<getpid_fn> g_getpid;
    int                       g_calls = 0;

    // The replacement records the call, then forwards it. original() is the real getpid, never
    // the module's own PLT entry, so calling it does not come back here.
    auto counting_getpid() -> pid_t {
        ++g_calls;
        return g_getpid.original()();
    }

    // Every call to this function reads the GOT slot afresh. Inlined into main, a build that
    // calls imports through the GOT directly (-fno-plt) could load the slot once and keep using
    // that address across the hook.
    EXAMPLE_NOINLINE auto call_getpid() -> pid_t {
        return ::getpid();
    }

    auto check(bool ok, const char *what) -> bool {
        if (!ok) {
            std::println(stderr, "FAILED: {}", what);
        }
        return ok;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    const pid_t pid = call_getpid();
    std::println("getpid() = {}", pid);

    // nullptr names the main executable; a shared library is found by the end of its path, as
    // in shng::elf::module_base("libfoo.so").
    const auto exe = shng::elf::module_base(nullptr);
    if (!exe) {
        std::println(stderr, "elf::module_base failed: {}", shng::to_string(exe.error().code));
        return 1;
    }

    // The symbol is the name the module imports; every GOT slot bound to it is rewritten.
    auto hook = shng::got_hook<getpid_fn>::create(*exe, "getpid", &counting_getpid);
    if (!hook) {
        std::println(stderr, "got_hook::create failed: {}", shng::to_string(hook.error().code));
        return 1;
    }
    g_getpid = std::move(*hook);
    std::println("hooked getpid in {} GOT slot(s)", g_getpid.slot_count());

    bool ok = true;

    const pid_t first  = call_getpid();
    const pid_t second = call_getpid();
    std::println("hooked:   getpid() = {}, {} calls counted", first, g_calls);
    ok = check(first == pid && second == pid, "the replacement forwards to the real getpid") && ok;
    ok = check(g_calls == 2, "both calls went through the replacement") && ok;

    // disable() puts back what the slots held before the hook: here the real getpid, since the
    // first call in main already made the dynamic linker bind the slot. Calling an import once
    // before hooking it matters under lazy binding: a slot that is still unbound while the hook
    // is disabled can be bound behind its back, and then enable() fails.
    if (auto r = g_getpid.disable(); !r) {
        std::println(stderr, "got_hook::disable failed: {}", shng::to_string(r.error().code));
        return 1;
    }
    const pid_t direct = call_getpid();
    std::println("disabled: getpid() = {}, {} calls counted", direct, g_calls);
    ok = check(direct == pid && g_calls == 2, "a disabled hook is bypassed") && ok;

    // enable() swaps the replacement back in.
    if (auto r = g_getpid.enable(); !r) {
        std::println(stderr, "got_hook::enable failed: {}", shng::to_string(r.error().code));
        return 1;
    }
    const pid_t again = call_getpid();
    std::println("enabled:  getpid() = {}, {} calls counted", again, g_calls);
    ok = check(again == pid && g_calls == 3, "a re-enabled hook is called again") && ok;

    // reset(), or destroying the hook, disables it for good.
    g_getpid.reset();
    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
