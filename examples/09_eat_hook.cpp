// EAT hooks: change what a DLL export resolves to for everyone who looks it up later.
//
// A DLL lists its exports in an Export Address Table. GetProcAddress reads it, and so does the
// loader when it fills the import table of a module loaded afterwards. shng::eat_hook points the
// export's entry at a small thunk that jumps to a replacement, so every later lookup gets the
// replacement. Addresses looked up before the hook, including every import table the loader has
// already filled, keep pointing at the real function. Use it when the code you want to redirect
// resolves the function at run time (plugins, code that calls GetProcAddress, a DLL you are about
// to load), and you cannot or do not want to patch the function's code. Windows only.
//
// Below, kernel32!GetTickCount is made to run an hour ahead for any code that looks it up with
// GetProcAddress, while this executable's own GetTickCount calls, bound at load time, are left
// alone.

#include <cstdint>

#include <bit>
#include <print>
#include <utility>

#include <windows.h>

#include <shng.hpp>

namespace {
    // Win32 functions use stdcall on x86 (WINAPI); the hook's signature must say so.
    using tick_fn = DWORD WINAPI();

    constexpr DWORD k_hour_ms = 60 * 60 * 1000;

    shng::eat_hook<tick_fn> g_tick;

    auto WINAPI hour_ahead() -> DWORD {
        return g_tick.original()() + k_hour_ms;
    }

    // What a plugin would do to find the function.
    auto look_up(const char *name) -> std::uintptr_t {
        return std::bit_cast<std::uintptr_t>(
            GetProcAddress(GetModuleHandleA("kernel32.dll"), name));
    }

    auto as_tick_fn(std::uintptr_t address) -> tick_fn * {
        return std::bit_cast<tick_fn *>(address);
    }

    // True if `t` is `offset` ms after a tick count read in [before, after]. The tick count wraps
    // after 49.7 days, so the arithmetic stays in DWORD.
    auto ahead_by(DWORD t, DWORD before, DWORD after, DWORD offset) -> bool {
        const DWORD shifted = t - offset;
        return shifted - before <= after - before;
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
    // eat_hook takes the DLL's image base, which is also its HMODULE.
    const auto kernel32 = shng::pe::module_base("kernel32.dll");
    if (!kernel32) {
        std::println(stderr, "pe::module_base failed: {}", shng::to_string(kernel32.error().code));
        return 1;
    }
    const std::uintptr_t real = look_up("GetTickCount");

    // An export table entry is a 32-bit offset from the image base, so on 64-bit Windows the
    // thunk is allocated within 4 GiB above the DLL. A forwarded export (one kernel32 only names,
    // implemented in another DLL) has no code address in the table and is rejected with
    // invalid_argument.
    auto hook = shng::eat_hook<tick_fn>::create(*kernel32, "GetTickCount", &hour_ahead);
    if (!hook) {
        std::println(stderr,
                     "eat_hook::create failed: {} (os error {})",
                     shng::to_string(hook.error().code),
                     hook.error().os_code);
        return 1;
    }
    g_tick = std::move(*hook);

    bool ok = true;

    const std::uintptr_t resolved = look_up("GetTickCount");
    std::println("hooked: GetProcAddress gives the {}",
                 resolved == g_tick.thunk() ? "hook's thunk" : "real function");
    ok = check(resolved == g_tick.thunk(), "a lookup after the hook finds the thunk") && ok;

    // This executable imported GetTickCount when it was loaded, so its own calls still go
    // straight to kernel32.
    const DWORD before  = GetTickCount();
    const DWORD shifted = as_tick_fn(resolved)();
    const DWORD after   = GetTickCount();
    std::println("hooked: GetTickCount() = {}, through the lookup = {}", before, shifted);
    ok = check(ahead_by(shifted, before, after, k_hour_ms), "the lookup runs an hour ahead") && ok;

    // Resetting puts the real entry back. Code that looked the export up meanwhile keeps the
    // thunk's address, so the thunk is never freed; it now jumps straight to the real function.
    g_tick.reset();
    const std::uintptr_t restored     = look_up("GetTickCount");
    const DWORD          stale_before = GetTickCount();
    const DWORD          stale        = as_tick_fn(resolved)();
    const DWORD          stale_after  = GetTickCount();
    std::println("reset:  GetProcAddress gives the {}, the old thunk returns {}",
                 restored == real ? "real function" : "hook's thunk",
                 stale);
    ok = check(restored == real, "a lookup after reset finds the real function") && ok;
    ok = check(ahead_by(stale, stale_before, stale_after, 0),
               "the old thunk forwards to the real one") &&
         ok;

    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
