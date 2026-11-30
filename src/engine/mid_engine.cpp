#include <cstddef>
#include <cstdint>
#include <cstring>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/os.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include "arch/x86/stubs/mid_stubs.inc"
#elifdef SHNG_ARCH_ARM64
#    include "arch/arm64/jumps.hpp"
#    include "arch/arm64/stubs/mid_stubs.inc"
#elifdef SHNG_ARCH_RV64
#    include "arch/rv64/jumps.hpp"
#    include "arch/rv64/stubs/mid_stubs.inc"
#endif

namespace shng::detail {
    namespace {
#if defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
        constexpr x86::stubs::stub k_native = x86::stubs::k_win64;
#elifdef SHNG_ARCH_X64
        constexpr x86::stubs::stub k_native = x86::stubs::k_sysv64;
#elifdef SHNG_ARCH_X86
#    ifdef SHNG_OS_WINDOWS
        constexpr x86::stubs::stub k_native = x86::stubs::k_win32;
#    else
        constexpr x86::stubs::stub k_native = x86::stubs::k_sysv32;
#    endif
#elifdef SHNG_ARCH_ARM64
        constexpr arm64::stubs::stub k_native = arm64::stubs::k_aapcs64;
#elifdef SHNG_ARCH_RV64
        constexpr rv64::stubs::stub k_native = rv64::stubs::k_lp64d;
#elifdef SHNG_ARCH_ARM32
        // No ARM32 stub yet; build_mid_stub fails cleanly.
#else
#    error "safetyhook-ng: no mid-hook stub for this architecture"
#endif

#ifndef SHNG_ARCH_ARM32
        static_assert(k_native.bytes.size() <= k_mid_stub_alloc);
#endif
#ifdef SHNG_ARCH_ARM64
        // mid_hook.hpp places the trampoline by this reach without the encoder headers.
        static_assert(k_mid_b_reach == arm64::k_b26_reach);
#elifdef SHNG_ARCH_RV64
        static_assert(k_mid_jal_reach == rv64::k_jal_reach);
#endif
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        static_assert(x86::stubs::k_win64.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_sysv64.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_win32.bytes.size() <= k_mid_stub_alloc);
        static_assert(x86::stubs::k_sysv32.bytes.size() <= k_mid_stub_alloc);
#endif
    } // namespace

    auto build_mid_stub(const alloc::allocation &stub,
                        mid_user_fn              fn,
                        [[maybe_unused]] void   *user,
                        std::uintptr_t           resume) -> std::expected<void, error> {
        if (stub.exec == 0 || stub.write == 0 || fn == nullptr || resume == 0) {
            return make_error(errc::invalid_argument, stub.exec);
        }
#ifdef SHNG_ARCH_ARM32
        return make_error(errc::unsupported_instruction, stub.exec);
#else
        if (stub.size < k_native.bytes.size()) {
            return make_error(errc::not_enough_space, stub.exec);
        }
#    ifdef SHNG_ARCH_ARM64
        const auto resume_b = arm64::encode_b(stub.exec + k_native.slot_resume_b, resume);
        if (!resume_b) {
            return make_error(errc::ip_relative_out_of_range, stub.exec);
        }
#    elifdef SHNG_ARCH_RV64
        const auto resume_jal =
            rv64::encode_jal(stub.exec + k_native.slot_resume_jal, resume, rv64::k_x0);
        if (!resume_jal) {
            return make_error(errc::ip_relative_out_of_range, stub.exec);
        }
#    endif
        auto *out = reinterpret_cast<std::uint8_t *>(stub.write);
        std::memcpy(out, k_native.bytes.data(), k_native.bytes.size());
        // Each slot is a pointer-sized absolute immediate (ARM64, RV64: a 64-bit literal).
        const auto put = [out](std::size_t slot, std::uintptr_t value) -> void {
            std::memcpy(out + slot, &value, sizeof(value));
        };
        put(k_native.slot_callback, reinterpret_cast<std::uintptr_t>(fn));
        put(k_native.slot_user, reinterpret_cast<std::uintptr_t>(user));
        put(k_native.slot_resume, resume);
#    ifdef SHNG_ARCH_ARM64
        std::memcpy(out + k_native.slot_resume_b, &*resume_b, sizeof(*resume_b));
#    elifdef SHNG_ARCH_RV64
        std::memcpy(out + k_native.slot_resume_jal, &*resume_jal, sizeof(*resume_jal));
#    endif
        os::flush_icache(stub.exec, k_native.bytes.size());
        return {};
#endif
    }
} // namespace shng::detail
