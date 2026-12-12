// IAT hooks: redirect the calls one Windows module makes to an imported function.
//
// A module (an .exe or a .dll) calls a function exported by a DLL through a slot in its own
// Import Address Table, which the loader fills with the function's address. shng::iat_hook
// rewrites that slot, so the module's calls go to a replacement while the DLL itself, and every
// other module, keep calling the real function. No code is patched. Use it to trace, fake or
// filter the Win32 calls one module makes, for instance a plugin you load or the game executable
// you are modding. Windows only.
//
// Below, this executable's calls to kernel32!Sleep are intercepted: long sleeps are skipped and
// recorded, short ones are passed on to the real Sleep. That is how a tool would speed up a
// program that waits on timers, or a test would run code that sleeps without waiting.

#include <cstdint>

#include <bit>
#include <print>
#include <utility>

#include <windows.h>

#include <shng.hpp>

namespace {
    // Win32 functions use stdcall on x86 (WINAPI); the hook's signature must say so.
    using sleep_fn = void WINAPI(DWORD);

    constexpr DWORD k_long_sleep_ms = 5000;
    // Sleeps this long or longer are skipped.
    constexpr DWORD k_skip_from_ms = 100;

    shng::iat_hook<sleep_fn> g_sleep;
    DWORD                    g_skipped_ms = 0;

    auto WINAPI skip_long_sleeps(DWORD ms) -> void {
        if (ms >= k_skip_from_ms) {
            g_skipped_ms += ms;
            return;
        }
        g_sleep.original()(ms);
    }

    // Each call to this function reads the IAT slot afresh. Inlined into main, the compiler may
    // load the import's address once and keep using it across the hook.
    __declspec(noinline) auto call_sleep(DWORD ms) -> void {
        Sleep(ms);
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
    // nullptr names this executable, as GetModuleHandle(nullptr) does.
    const auto exe = shng::pe::module_base(nullptr);
    if (!exe) {
        std::println(stderr, "pe::module_base failed: {}", shng::to_string(exe.error().code));
        return 1;
    }

    // The DLL name is the one in the import table (case does not matter). An import through an
    // API set, "api-ms-win-core-synch-l1-2-0.dll" for example, is listed under that name, not
    // under kernel32.dll.
    auto hook = shng::iat_hook<sleep_fn>::create(*exe, "kernel32.dll", "Sleep", &skip_long_sleeps);
    if (!hook) {
        std::println(stderr,
                     "iat_hook::create failed: {} (os error {})",
                     shng::to_string(hook.error().code),
                     hook.error().os_code);
        return 1;
    }
    g_sleep = std::move(*hook);

    bool ok = true;

    const ULONGLONG start = GetTickCount64();
    call_sleep(k_long_sleep_ms);
    call_sleep(1);
    const ULONGLONG elapsed = GetTickCount64() - start;
    std::println("hooked: Sleep(5000) and Sleep(1) took {} ms, {} ms skipped",
                 elapsed,
                 g_skipped_ms);
    ok = check(g_skipped_ms == k_long_sleep_ms, "the long sleep reached the replacement") && ok;
    ok = check(elapsed < k_long_sleep_ms, "the long sleep was skipped") && ok;

    // The hook changed one pointer: this module's IAT slot, which now holds the replacement.
    // Kernel32's export, which GetProcAddress and other modules use, is untouched, so it still
    // gives the address the slot held before the hook (the loader resolved both the same way).
    const auto in_slot =
        std::bit_cast<std::uintptr_t>(*std::bit_cast<void *const *>(g_sleep.slot()));
    const auto exported =
        std::bit_cast<std::uintptr_t>(GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"));
    const auto replacement = std::bit_cast<std::uintptr_t>(&skip_long_sleeps);
    const auto original    = std::bit_cast<std::uintptr_t>(g_sleep.original());
    std::println("hooked: the IAT slot holds {}, GetProcAddress(kernel32, \"Sleep\") gives {}",
                 in_slot == replacement ? "the replacement" : "something else",
                 exported == original ? "the real Sleep" : "something else");
    ok = check(in_slot == replacement, "the IAT slot holds the replacement") && ok;
    ok = check(exported == original, "GetProcAddress still gives the real Sleep") && ok;

    // reset(), or destroying the hook, writes the original address back into the slot.
    g_sleep.reset();
    const ULONGLONG reset_start = GetTickCount64();
    call_sleep(k_skip_from_ms);
    const ULONGLONG reset_elapsed = GetTickCount64() - reset_start;
    std::println("reset:  Sleep(100) took {} ms, {} ms skipped", reset_elapsed, g_skipped_ms);
    // The tick count advances in steps of 10 to 16 ms, so the bound is loose.
    ok = check(g_skipped_ms == k_long_sleep_ms && reset_elapsed >= k_skip_from_ms / 2,
               "Sleep is real again after reset") &&
         ok;

    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
