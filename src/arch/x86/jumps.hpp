#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng::detail::x86 {
    inline constexpr std::size_t k_rel32_size = 5;
    /// x64 `FF 25 00 00 00 00` followed by the u64 target.
    inline constexpr std::size_t k_abs_size       = 14;
    inline constexpr std::size_t k_hot_patch_size = 2;

    /// True if a rel32 displacement at `from_next` (the address after the instruction) reaches
    /// `to`. Always true on x86, where address arithmetic wraps at 32 bits.
    auto fits_rel32(std::uintptr_t from_next, std::uintptr_t to) -> bool;

    /// `E9 rel32` placed at `at`; errc::ip_relative_out_of_range if `to` is out of reach.
    auto encode_jmp_rel32(std::uintptr_t at, std::uintptr_t to)
        -> std::expected<std::array<std::uint8_t, k_rel32_size>, error>;

#if defined(SHNG_ARCH_X64)
    /// `jmp [rip+0]` followed by the u64 target; position independent.
    auto encode_jmp_abs(std::uintptr_t to) -> std::array<std::uint8_t, k_abs_size>;
#endif

    /// `EB rel8`.
    auto encode_short_jmp(std::int8_t rel) -> std::array<std::uint8_t, k_hot_patch_size>;
} // namespace shng::detail::x86
