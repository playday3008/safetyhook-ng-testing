#pragma once

#include <safetyhook-ng/config.hpp>

#ifdef SHNG_ARCH_ARM32
namespace shng::detail::arm32 {
    /// True if the CPU has 32 D registers (`HWCAP_VFPD32`), read from the auxiliary vector on
    /// the first call. Mid-hook stubs built while this is true and force_vfp_d16 is off save and
    /// restore d16-d31.
    auto vfp_d32() -> bool;

    /// Test seam: while `on`, mid-hook stubs built from then on, and the breakpoint handler,
    /// treat the CPU as having 16 D registers, whatever vfp_d32() says. Stubs already built keep
    /// what they were built with.
    void force_vfp_d16(bool on);

    /// Whether d16-d31 are converted: vfp_d32(), unless force_vfp_d16 is on. Async-signal-safe
    /// once vfp_d32() has been read.
    auto saves_d32() -> bool;
} // namespace shng::detail::arm32
#endif
