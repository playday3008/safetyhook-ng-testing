#include <cstddef>
#include <cstdint>
#include <cstring>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/os.hpp>

#include "arch/x86/stubs/mid_stubs.inc"

namespace shng::detail {
    namespace {
#if defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
        constexpr x86::stubs::stub k_native = x86::stubs::k_win64;
#elif defined(SHNG_ARCH_X64)
        constexpr x86::stubs::stub k_native = x86::stubs::k_sysv64;
#elif defined(SHNG_OS_WINDOWS)
        constexpr x86::stubs::stub k_native = x86::stubs::k_win32;
#else
        constexpr x86::stubs::stub k_native = x86::stubs::k_sysv32;
#endif

        static_assert(k_native.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_win64.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_sysv64.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_win32.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_sysv32.bytes.size() <= k_mid_stub_alloc);
    } // namespace

    auto build_mid_stub(const alloc::allocation &stub,
                        mid_user_fn              fn,
                        void                    *user,
                        std::uintptr_t           resume) -> std::expected<void, error> {
        if (stub.exec == 0 || stub.write == 0 || fn == nullptr || resume == 0) {
            return make_error(errc::invalid_argument, stub.exec);
        }
        if (stub.size < k_native.bytes.size()) {
            return make_error(errc::not_enough_space, stub.exec);
        }
        auto *out = reinterpret_cast<std::uint8_t *>(stub.write);
        std::memcpy(out, k_native.bytes.data(), k_native.bytes.size());
        // Each slot is a pointer-sized absolute immediate.
        const auto put = [out](std::size_t slot, std::uintptr_t value) -> void {
            std::memcpy(out + slot, &value, sizeof(value));
        };
        put(k_native.slot_callback, reinterpret_cast<std::uintptr_t>(fn));
        put(k_native.slot_user, reinterpret_cast<std::uintptr_t>(user));
        put(k_native.slot_resume, resume);
        os::flush_icache(stub.exec, k_native.bytes.size());
        return {};
    }
} // namespace shng::detail
