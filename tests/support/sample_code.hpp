#pragma once

#include <cstddef>
#include <cstdint>

#include <array>

#include <safetyhook-ng/config.hpp>

namespace shng::test {
    /// AArch64 instruction words as the little-endian bytes the CPU fetches.
    template<std::size_t N>
    constexpr auto a64(const std::array<std::uint32_t, N> &words)
        -> std::array<std::uint8_t, N * 4> {
        std::array<std::uint8_t, N * 4> out {};
        for (std::size_t i = 0; i < N; ++i) {
            for (std::size_t b = 0; b < 4; ++b) {
                out.at((i * 4) + b) = static_cast<std::uint8_t>(words.at(i) >> (8 * b));
            }
        }
        return out;
    }

#ifdef SHNG_ARCH_ARM64
    /// mov w0, #42; mov w1, #1; add w0, w0, w1; nop; ret. 16 bytes before the ret, so every
    /// jump form fits.
    inline constexpr auto k_ret43 =
        a64<5>({0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD503'201F, 0xD65F'03C0});
#else
    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret. 14 bytes before the ret, so every
    /// jump form fits, and the same bytes mean the same thing on x86 and x64.
    inline constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};
#endif
} // namespace shng::test
