#include <cstdint>
#include <cstring>

#include <array>

#include <windows.h>

#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

// A DLL that statically links the library, so its win_trap state, and its vectored handler,
// go away when the host unloads it.

namespace {
    auto seven() -> int {
        return 7;
    }

    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret.
    constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};
} // namespace

/// Hooks and unhooks a fresh function with win_trap. Returns 0 if both worked.
extern "C" __declspec(dllexport) auto shng_test_trap_once() -> int {
    void *mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (mem == nullptr) {
        return 1;
    }
    std::memcpy(mem, k_ret43.data(), k_ret43.size());
    auto *target = reinterpret_cast<int (*)()>(mem);

    using policies = shng::with_threads<shng::default_policies, shng::threads::win_trap>;
    int status     = 2;
    if (auto hook = shng::inline_hook<int(), policies>::create(target, &seven); hook) {
        const int hooked = target();
        hook->reset();
        status = hooked == 7 && target() == 43 ? 0 : 3;
    }
    VirtualFree(mem, 0, MEM_RELEASE);
    return status;
}
