#pragma once

#include <cstdint>

#include <expected>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

namespace shng::detail::x86 {
    /// `INT3`.
    inline constexpr std::uint8_t k_trap_opcode = 0xCC;

    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error>;

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error>;
} // namespace shng::detail::x86
