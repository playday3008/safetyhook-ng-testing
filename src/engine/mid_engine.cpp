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
#elifdef SHNG_ARCH_ARM32
#    include <atomic>

#    if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)
#        include <sys/auxv.h>
#    endif
#    ifdef SHNG_OS_FREEBSD
#        include <machine/elf.h>
#    endif

#    include "arch/arm32/stubs/mid_stubs.inc"
#    include "engine/mid_engine.hpp"
#endif

#ifdef SHNG_ARCH_ARM32
namespace shng::detail::arm32 {
    namespace {
        /// vfp_d32() once read: 0 not yet, 1 for 16 D registers, 2 for 32.
        constinit std::atomic<std::uint8_t> g_vfp_d32 {0};
        constinit std::atomic<bool>         g_force_d16 {false};

        /// HWCAP_VFPD32 from the auxiliary vector.
        auto read_hwcap_vfpd32() -> bool {
#    ifdef SHNG_OS_LINUX
            // glibc names the bit HWCAP_ARM_VFPD32 and musl HWCAP_VFPD32; both are the kernel's
            // HWCAP_VFPD32 (1 << 19).
#        ifdef HWCAP_VFPD32
            return (getauxval(AT_HWCAP) & HWCAP_VFPD32) != 0;
#        else
            return (getauxval(AT_HWCAP) & HWCAP_ARM_VFPD32) != 0;
#        endif
#    elifdef SHNG_OS_FREEBSD
            // An arm kernel sets it from MVFR0 (sys/arm/arm/vfp.c vfp_init); an arm64 kernel
            // always sets it for a freebsd32 process (HWCAP32_DEFAULT in
            // sys/arm64/include/elf.h, applied by identify_hwcaps_sysinit in identcpu.c).
            unsigned long hwcap = 0; // NOLINT(google-runtime-int): elf_aux_info writes a u_long.
            if (elf_aux_info(AT_HWCAP, &hwcap, sizeof(hwcap)) != 0) {
                return false;
            }
            return (hwcap & HWCAP_VFPD32) != 0;
#    else
#        error "safetyhook-ng: no HWCAP_VFPD32 read for this OS"
#    endif
        }
    } // namespace

    auto vfp_d32() -> bool {
        std::uint8_t v = g_vfp_d32.load(std::memory_order_relaxed);
        if (v == 0) {
            v = read_hwcap_vfpd32() ? 2 : 1;
            g_vfp_d32.store(v, std::memory_order_relaxed);
        }
        return v == 2;
    }

    void force_vfp_d16(bool on) {
        g_force_d16.store(on, std::memory_order_relaxed);
    }

    auto saves_d32() -> bool {
        return vfp_d32() && !g_force_d16.load(std::memory_order_relaxed);
    }
} // namespace shng::detail::arm32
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
        constexpr arm32::stubs::stub k_native = arm32::stubs::k_eabihf;
#else
#    error "safetyhook-ng: no mid-hook stub for this architecture"
#endif

        static_assert(k_native.bytes.size() <= k_mid_stub_alloc);
#ifdef SHNG_ARCH_ARM64
        // mid_hook.hpp places the trampoline by this reach without the encoder headers.
        static_assert(k_mid_b_reach == arm64::k_b26_reach);
#elifdef SHNG_ARCH_RV64
        static_assert(k_mid_jal_reach == rv64::k_jal_reach);
#elifdef SHNG_ARCH_ARM32
        // mid_hook.hpp lands a Thumb target's patch on this entry without the stub header.
        static_assert(k_mid_thumb_entry == k_native.slot_thumb_entry);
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
                        void                    *user,
                        std::uintptr_t           resume) -> std::expected<void, error> {
        if (stub.exec == 0 || stub.write == 0 || fn == nullptr || resume == 0) {
            return make_error(errc::invalid_argument, stub.exec);
        }
        if (stub.size < k_native.bytes.size()) {
            return make_error(errc::not_enough_space, stub.exec);
        }
#ifdef SHNG_ARCH_ARM64
        const auto resume_b = arm64::encode_b(stub.exec + k_native.slot_resume_b, resume);
        if (!resume_b) {
            return make_error(errc::ip_relative_out_of_range, stub.exec);
        }
#elifdef SHNG_ARCH_RV64
        const auto resume_jal =
            rv64::encode_jal(stub.exec + k_native.slot_resume_jal, resume, rv64::k_x0);
        if (!resume_jal) {
            return make_error(errc::ip_relative_out_of_range, stub.exec);
        }
#endif
        auto *out = reinterpret_cast<std::uint8_t *>(stub.write);
        std::memcpy(out, k_native.bytes.data(), k_native.bytes.size());
        // Each slot is a pointer-sized absolute immediate (ARM64, RV64: a 64-bit literal; ARM32:
        // a 32-bit one).
        const auto put = [out](std::size_t slot, std::uintptr_t value) -> void {
            std::memcpy(out + slot, &value, sizeof(value));
        };
        put(k_native.slot_callback, reinterpret_cast<std::uintptr_t>(fn));
        put(k_native.slot_user, reinterpret_cast<std::uintptr_t>(user));
#ifdef SHNG_ARCH_ARM32
        // ctx.pc carries the code address; the state comes from the entry the patch lands on.
        put(k_native.slot_resume, resume & ~std::uintptr_t {1});
        put(k_native.slot_d32, arm32::saves_d32() ? 1 : 0);
#else
        put(k_native.slot_resume, resume);
#endif
#ifdef SHNG_ARCH_ARM64
        std::memcpy(out + k_native.slot_resume_b, &*resume_b, sizeof(*resume_b));
#elifdef SHNG_ARCH_RV64
        std::memcpy(out + k_native.slot_resume_jal, &*resume_jal, sizeof(*resume_jal));
#endif
        os::flush_icache(stub.exec, k_native.bytes.size());
        return {};
    }
} // namespace shng::detail
