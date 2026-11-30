#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <safetyhook-ng/error.hpp>

// Pure computation on instruction words: compiled on every host for the unit tests, so nothing
// here depends on the build architecture. Addresses are code addresses with bit 0 clear, the
// address of the instruction itself, unless a parameter says it carries the Thumb bit. A32 reads
// pc as the instruction address + 8; T32 as + 4, word-aligned down for literal loads, ADR and
// BLX imm. A T32 instruction word uses the layout of decode::insn::raw: the first halfword in
// bits 15:0, the second in bits 31:16, so it is stored little-endian like an A32 word.
namespace shng::detail::arm32 {
    inline constexpr std::size_t k_a32_size = 4;
    inline constexpr std::size_t k_t16_size = 2;
    inline constexpr std::size_t k_t32_size = 4;

    /// `NOP` (A32, condition AL).
    inline constexpr std::uint32_t k_nop_a32 = 0xE320'F000U;
    /// `NOP` (T32, 16-bit).
    inline constexpr std::uint16_t k_nop_t16 = 0xBF00U;
    /// `NOP.W` (T32, 32-bit).
    inline constexpr std::uint32_t k_nop_t32 = 0x8000'F3AFU;

    /// The longest encode_abs_jump: T32 at a 2-mod-4 address.
    inline constexpr std::size_t k_abs_jump_max = 10;

    constexpr std::uint8_t k_cond_al = 14;
    constexpr std::uint8_t k_lr      = 14;
    constexpr std::uint8_t k_pc      = 15;

    /// `to - from` as a signed displacement, wrapping at 32 bits as ARM32 addresses do.
    constexpr auto pc_delta(std::uintptr_t from, std::uintptr_t to) -> std::int64_t {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(to - from));
    }

    /// The pc an A32 instruction at `at` reads.
    constexpr auto a32_pc(std::uintptr_t at) -> std::uintptr_t {
        return at + 8;
    }

    /// The pc a T32 branch at `at` reads.
    constexpr auto t32_pc(std::uintptr_t at) -> std::uintptr_t {
        return at + 4;
    }

    /// `Align(pc, 4)` for a T32 literal load, ADR or BLX imm at `at`.
    constexpr auto t32_literal_base(std::uintptr_t at) -> std::uintptr_t {
        return (at + 4) & ~static_cast<std::uintptr_t>(3);
    }

    /// Size of `encode_abs_jump` placed at `at`: 8 bytes, or 10 for T32 at a 2-mod-4 `at`.
    constexpr auto abs_jump_size(std::uintptr_t at, bool thumb) -> std::size_t {
        return thumb && at % 4 != 0 ? k_abs_jump_max : 8;
    }

    // Raw encoders. `delta` is the displacement from the pc the instruction reads, and the
    // caller has checked that it fits the field and has the field's alignment.

    /// A32 `B<cond>`, or `BL<cond>` with `link`.
    constexpr auto a32_b(std::uint32_t cond, std::int64_t delta, bool link = false)
        -> std::uint32_t {
        const auto d = static_cast<std::uint32_t>(delta);
        return (cond << 28) | (link ? 0x0B00'0000U : 0x0A00'0000U) | ((d >> 2) & 0xFF'FFFFU);
    }

    /// A32 `BLX imm` to Thumb; `delta` is even.
    constexpr auto a32_blx(std::int64_t delta) -> std::uint32_t {
        const auto d = static_cast<std::uint32_t>(delta);
        return 0xFA00'0000U | (((d >> 1) & 1U) << 24) | ((d >> 2) & 0xFF'FFFFU);
    }

    /// The S:I1:I2:imm10:imm11 halves shared by T32 `B.W` (T4), `BL` and `BLX`: `hw2` holds
    /// the opcode bits 15:14 and 12.
    constexpr auto t32_b24(std::uint32_t hw2, std::int64_t delta) -> std::uint32_t {
        const auto          d  = static_cast<std::uint32_t>(delta);
        const std::uint32_t s  = (d >> 24) & 1U;
        const std::uint32_t j1 = (~((d >> 23) & 1U) ^ s) & 1U;
        const std::uint32_t j2 = (~((d >> 22) & 1U) ^ s) & 1U;
        const std::uint32_t h1 = 0xF000U | (s << 10) | ((d >> 12) & 0x3FFU);
        const std::uint32_t h2 = hw2 | (j1 << 13) | (j2 << 11) | ((d >> 1) & 0x7FFU);
        return h1 | (h2 << 16);
    }

    /// T32 `B.W` (T4).
    constexpr auto t32_b_w(std::int64_t delta) -> std::uint32_t {
        return t32_b24(0x9000U, delta);
    }

    /// T32 `BL`.
    constexpr auto t32_bl(std::int64_t delta) -> std::uint32_t {
        return t32_b24(0xD000U, delta);
    }

    /// T32 `BLX imm` to A32; `delta` is from `Align(pc, 4)` and a multiple of 4.
    constexpr auto t32_blx(std::int64_t delta) -> std::uint32_t {
        return t32_b24(0xC000U, delta);
    }

    /// T32 `B<cond>.W` (T3).
    constexpr auto t32_bcond(std::uint32_t cond, std::int64_t delta) -> std::uint32_t {
        const auto          d  = static_cast<std::uint32_t>(delta);
        const std::uint32_t h1 = 0xF000U | (((d >> 20) & 1U) << 10) | (cond << 6) |
                                 ((d >> 12) & 0x3FU);
        const std::uint32_t h2 = 0x8000U | (((d >> 18) & 1U) << 13) | (((d >> 19) & 1U) << 11) |
                                 ((d >> 1) & 0x7FFU);
        return h1 | (h2 << 16);
    }

    /// T32 16-bit `B<cond>` (T1).
    constexpr auto t16_bcond(std::uint32_t cond, std::int64_t delta) -> std::uint16_t {
        return static_cast<std::uint16_t>(0xD000U | (cond << 8) |
                                          ((static_cast<std::uint32_t>(delta) >> 1) & 0xFFU));
    }

    /// T32 `CBZ`, or `CBNZ` with `nonzero`; `delta` is in [0, 126].
    constexpr auto t16_cbz(bool nonzero, std::uint32_t rn, std::int64_t delta) -> std::uint16_t {
        const auto d = static_cast<std::uint32_t>(delta);
        return static_cast<std::uint16_t>(0xB100U | (nonzero ? 0x0800U : 0U) |
                                          (((d >> 6) & 1U) << 9) | (((d >> 1) & 0x1FU) << 3) | rn);
    }

    /// A32 `LDR<cond> rt, [pc, #+offset]`; `offset` is at most 4095.
    constexpr auto a32_ldr_literal(std::uint32_t cond, std::uint32_t rt, std::uint32_t offset)
        -> std::uint32_t {
        return (cond << 28) | 0x059F'0000U | (rt << 12) | offset;
    }

    /// T32 `LDR.W rt, [pc, #+offset]`; `offset` is at most 4095.
    constexpr auto t32_ldr_literal(std::uint32_t rt, std::uint32_t offset) -> std::uint32_t {
        return 0xF8DFU | (((rt << 12) | offset) << 16);
    }

    /// T32 `ADDW rd, pc, #imm` (`ADR.W`, T3); `imm` is at most 4095 and may be odd.
    constexpr auto t32_adr(std::uint32_t rd, std::uint32_t imm) -> std::uint32_t {
        const std::uint32_t h1 = 0xF20FU | (((imm >> 11) & 1U) << 10);
        const std::uint32_t h2 = (((imm >> 8) & 7U) << 12) | (rd << 8) | (imm & 0xFFU);
        return h1 | (h2 << 16);
    }

    /// True if an A32 `B` at `from` reaches the A32 `to`: a multiple of 4 in [-32 MiB, +32 MiB)
    /// of pc.
    auto fits_b_a32(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if a T32 `B.W` at `from` reaches `to`: even, in [-16 MiB, +16 MiB) of pc.
    auto fits_b_t32(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if a T32 `B<c>.W` at `from` reaches `to`: even, in [-1 MiB, +1 MiB) of pc.
    auto fits_bcond_t32(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if encode_bl can call `to` from `from`: `thumb` is the caller's state and `to`
    /// carries the callee's in bit 0. A same-state call is `BL` (A32 +/-32 MiB in words, T32
    /// +/-16 MiB in halfwords); a state change is `BLX imm` (A32 to Thumb +/-32 MiB in
    /// halfwords; T32 to A32 +/-16 MiB from `Align(pc, 4)`, and only to a 4-aligned callee).
    auto fits_bl(std::uintptr_t from, std::uintptr_t to, bool thumb) -> bool;

    /// `B to` at `from` in the given state, condition AL: A32 `B` or T32 `B.W` (T4);
    /// errc::ip_relative_out_of_range if `to` is out of reach.
    auto encode_b(std::uintptr_t from, std::uintptr_t to, bool thumb)
        -> std::expected<std::uint32_t, error>;
    /// `BL to` when `from_thumb == to_thumb`, else `BLX imm`, at `from`; `to` is the callee's code
    /// address. errc::ip_relative_out_of_range if `to` is out of reach, or for T32 `BLX` to an
    /// A32 callee that is not 4-aligned.
    auto encode_bl(std::uintptr_t from, std::uintptr_t to, bool from_thumb, bool to_thumb)
        -> std::expected<std::uint32_t, error>;

    struct abs_jump {
        std::array<std::uint8_t, k_abs_jump_max> bytes {};
        std::uint8_t                             size {};
    };

    /// The clobber-free far jump at `at` (4-aligned for A32, 2-aligned for T32) to `to`, which
    /// carries the destination's state in bit 0 (`LDR pc` interworks):
    ///   - A32: `LDR pc, [pc, #-4]; .word to`, 8 bytes.
    ///   - T32 at a 4-aligned `at`: `LDR.W pc, [pc, #0]; .word to`, 8 bytes.
    ///   - T32 at a 2-mod-4 `at`: `NOP; LDR.W pc, [pc, #0]; .word to`, 10 bytes, so the literal
    ///     is word-aligned.
    auto encode_abs_jump(std::uintptr_t at, std::uintptr_t to, bool thumb) -> abs_jump;

    /// Little-endian emitter over a buffer sized by the caller.
    class code_writer {
      public:
        explicit code_writer(std::uint8_t *at) : at_(at) {}

        auto u16(std::uint32_t v) -> void {
            for (int i = 0; i < 2; ++i) {
                // Bounded by the size the caller planned.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                *at_++ = static_cast<std::uint8_t>(v >> (8 * i));
            }
        }

        /// An A32 word, a T32 32-bit instruction in insn::raw layout, or a literal word.
        auto u32(std::uint32_t v) -> void {
            u16(v);
            u16(v >> 16);
        }

        auto bytes(const std::uint8_t *from, std::size_t n) -> void {
            for (std::size_t i = 0; i < n; ++i) {
                // Bounded by the size the caller planned.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                *at_++ = from[i];
            }
        }

      private:
        std::uint8_t *at_;
    };
} // namespace shng::detail::arm32
