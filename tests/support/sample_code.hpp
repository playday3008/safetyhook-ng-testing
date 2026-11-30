#pragma once

#include <cstddef>
#include <cstdint>

#include <array>

#include <safetyhook-ng/config.hpp>

namespace shng::test {
    /// 32-bit instruction words (AArch64, A32, or uncompressed RV64) as the little-endian bytes
    /// the CPU fetches.
    template<std::size_t N>
    constexpr auto words(const std::array<std::uint32_t, N> &w) -> std::array<std::uint8_t, N * 4> {
        std::array<std::uint8_t, N * 4> out {};
        for (std::size_t i = 0; i < N; ++i) {
            for (std::size_t b = 0; b < 4; ++b) {
                out.at((i * 4) + b) = static_cast<std::uint8_t>(w.at(i) >> (8 * b));
            }
        }
        return out;
    }

    /// AArch64 instruction words; the same as words.
    template<std::size_t N>
    constexpr auto a64(const std::array<std::uint32_t, N> &w) -> std::array<std::uint8_t, N * 4> {
        return words<N>(w);
    }

#ifdef SHNG_ARCH_ARM64
    /// mov w0, #42; mov w1, #1; add w0, w0, w1; nop; ret. 16 bytes before the ret, so every
    /// jump form fits.
    inline constexpr auto k_ret43 =
        a64<5>({0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD503'201F, 0xD65F'03C0});
#elifdef SHNG_ARCH_RV64
    /// li a0, 42; li a1, 1; add a0, a0, a1; nop x4; ret, all 32-bit. 28 bytes before the ret,
    /// so every jump form fits at any alignment.
    inline constexpr auto k_ret43 = words<8>({0x02A0'0513,
                                              0x0010'0593,
                                              0x00B5'0533,
                                              0x0000'0013,
                                              0x0000'0013,
                                              0x0000'0013,
                                              0x0000'0013,
                                              0x0000'8067});
#elifdef SHNG_ARCH_ARM32
    /// A32 mov r0, #42; mov r1, #1; add r0, r0, r1; nop; bx lr. 16 bytes before the bx, so
    /// every jump form fits; the address of the buffer, bit 0 clear, runs it as A32.
    inline constexpr auto k_ret43 =
        words<5>({0xE3A0'002A, 0xE3A0'1001, 0xE080'0001, 0xE320'F000, 0xE12F'FF1E});
#else
    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret. 14 bytes before the ret, so every
    /// jump form fits, and the same bytes mean the same thing on x86 and x64.
    inline constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};
#endif
} // namespace shng::test
