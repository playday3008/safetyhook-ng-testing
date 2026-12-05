#include <cstdint>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>

#include "engine/breakpoint_registry.hpp"

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include "arch/x86/breakpoint.hpp"
#endif

namespace shng::detail {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        return x86::analyze_breakpoint(target);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        return x86::plan_breakpoint(a, slot);
    }
#else
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        return make_error(errc::not_supported, target);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation & /*slot*/)
        -> std::expected<breakpoint_plan, error> {
        return make_error(errc::not_supported, a.target);
    }
#endif
} // namespace shng::detail

namespace shng::detail::bp {
    auto is_trap([[maybe_unused]] std::uintptr_t address) -> bool {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        return *reinterpret_cast<const std::uint8_t *>(address) == x86::k_trap_opcode;
#else
        return false;
#endif
    }
} // namespace shng::detail::bp
