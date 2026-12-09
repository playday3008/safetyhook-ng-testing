#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <shng/error.hpp>

// Pure computation on instruction words: compiled on every host for the unit tests, so nothing
// here depends on the build architecture. Addresses are the address of the instruction itself,
// which is the pc a RISC-V pc-relative field counts from. Under RVC an instruction is only
// 2-byte aligned, so every `at` and `from` here may be 2-aligned.
namespace shng::detail::rv64 {
    inline constexpr std::size_t k_insn_size   = 4;
    inline constexpr std::size_t k_c_insn_size = 2;

    /// `ADDI x0, x0, 0`.
    inline constexpr std::uint32_t k_nop = 0x0000'0013U;
    /// `C.NOP` (`C.ADDI x0, 0`). Only valid where the C extension is present.
    inline constexpr std::uint16_t k_c_nop = 0x0001U;

    inline constexpr std::uint8_t k_x0 = 0;
    inline constexpr std::uint8_t k_ra = 1;
    inline constexpr std::uint8_t k_t1 = 6;
    inline constexpr std::uint8_t k_t3 = 28;
    inline constexpr std::uint8_t k_t6 = 31;

    /// `JAL` reaches [-1 MiB, +1 MiB).
    inline constexpr std::uintptr_t k_jal_reach = std::uintptr_t {1} << 20;

    /// The longest `encode_abs_jump` sequence: 20 bytes of code and literal plus 6 of padding.
    inline constexpr std::size_t k_abs_jump_max = 26;

    /// `to - from` as a signed displacement, wrapping at the width of std::uintptr_t.
    constexpr auto pc_delta(std::uintptr_t from, std::uintptr_t to) -> std::int64_t {
        return static_cast<std::intptr_t>(to - from);
    }

    /// Bytes of padding that move `at` (2-aligned) up to the next 8-byte boundary: 0, 2, 4 or 6.
    /// A pad of 2 or 6 means `at` is not 4-aligned, which only happens after a compressed
    /// instruction, so the C.NOP it is filled with is valid there.
    constexpr auto literal_pad(std::uintptr_t at) -> std::size_t {
        return (8 - (at % 8)) % 8;
    }

    /// Size of `encode_abs_jump` placed at `at`: 20 + literal_pad(at + 12), so 20..26. An 8-aligned
    /// `at` gives 24 bytes.
    constexpr auto abs_jump_size(std::uintptr_t at) -> std::size_t {
        return (3 * k_insn_size) + literal_pad(at + (3 * k_insn_size)) + 8;
    }

    /// True if `JAL` at `from` reaches `to`: even displacement in [-1 MiB, +1 MiB).
    auto fits_jal(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if a conditional branch at `from` reaches `to`: even displacement in [-4 KiB, +4 KiB).
    auto fits_branch(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if `AUIPC` at `from` plus a sign-extended 12-bit low part reaches `to`: displacement
    /// in [-2 GiB - 2 KiB, +2 GiB - 2 KiB). Any parity; a jump target is even anyway.
    auto fits_pcrel32(std::uintptr_t from, std::uintptr_t to) -> bool;

    /// The AUIPC and low-12 parts of a displacement that fits_pcrel32 accepted:
    /// `(sext(hi20 << 12)) + lo12 == delta`, `lo12` in [-2048, 2047].
    struct pcrel_parts {
        std::uint32_t hi20;
        std::int32_t  lo12;
    };

    constexpr auto split_pcrel(std::int64_t delta) -> pcrel_parts {
        const std::int64_t hi = (delta + 0x800) >> 12;
        return {
            .hi20 = static_cast<std::uint32_t>(hi) & 0xF'FFFFU,
            .lo12 = static_cast<std::int32_t>(delta - (hi << 12)),
        };
    }

    // Raw encoders. Register numbers are 0..31 and immediates fit their field; the callers check.

    constexpr auto auipc(std::uint32_t rd, std::uint32_t hi20) -> std::uint32_t {
        return (hi20 << 12) | (rd << 7) | 0x17U;
    }

    constexpr auto i_type(std::uint32_t opcode,
                          std::uint32_t funct3,
                          std::uint32_t rd,
                          std::uint32_t rs1,
                          std::int32_t  imm12) -> std::uint32_t {
        return ((static_cast<std::uint32_t>(imm12) & 0xFFFU) << 20) | (rs1 << 15) | (funct3 << 12) |
               (rd << 7) | opcode;
    }

    constexpr auto addi(std::uint32_t rd, std::uint32_t rs1, std::int32_t imm12) -> std::uint32_t {
        return i_type(0x13U, 0, rd, rs1, imm12);
    }

    constexpr auto ld(std::uint32_t rd, std::uint32_t rs1, std::int32_t imm12) -> std::uint32_t {
        return i_type(0x03U, 3, rd, rs1, imm12);
    }

    constexpr auto jalr(std::uint32_t rd, std::uint32_t rs1, std::int32_t imm12) -> std::uint32_t {
        return i_type(0x67U, 0, rd, rs1, imm12);
    }

    /// `JAL rd, delta`; `delta` is even and within +/-1 MiB.
    constexpr auto jal(std::uint32_t rd, std::int64_t delta) -> std::uint32_t {
        const auto d = static_cast<std::uint32_t>(static_cast<std::uint64_t>(delta));
        return (((d >> 20) & 1U) << 31) | (((d >> 1) & 0x3FFU) << 21) | (((d >> 11) & 1U) << 20) |
               (((d >> 12) & 0xFFU) << 12) | (rd << 7) | 0x6FU;
    }

    /// B-type branch `funct3 rs1, rs2, delta`; `delta` is even and within +/-4 KiB.
    constexpr auto
        branch(std::uint32_t funct3, std::uint32_t rs1, std::uint32_t rs2, std::int64_t delta)
            -> std::uint32_t {
        const auto d = static_cast<std::uint32_t>(static_cast<std::uint64_t>(delta));
        return (((d >> 12) & 1U) << 31) | (((d >> 5) & 0x3FU) << 25) | (rs2 << 20) | (rs1 << 15) |
               (funct3 << 12) | (((d >> 1) & 0xFU) << 8) | (((d >> 11) & 1U) << 7) | 0x63U;
    }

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

        auto u32(std::uint32_t v) -> void {
            u16(v);
            u16(v >> 16);
        }

        auto u64(std::uintptr_t v) -> void {
            const auto wide = static_cast<std::uint64_t>(v);
            u32(static_cast<std::uint32_t>(wide));
            u32(static_cast<std::uint32_t>(wide >> 32));
        }

        /// `bytes` (0, 2, 4 or 6) of NOP, then C.NOP for an odd halfword.
        auto pad(std::size_t bytes) -> void {
            for (; bytes >= k_insn_size; bytes -= k_insn_size) {
                u32(k_nop);
            }
            if (bytes != 0) {
                u16(k_c_nop);
            }
        }

      private:
        std::uint8_t *at_;
    };

    /// `JAL rd, to` placed at `from`; errc::ip_relative_out_of_range if `to` is out of reach.
    auto encode_jal(std::uintptr_t from, std::uintptr_t to, std::uint8_t rd)
        -> std::expected<std::uint32_t, error>;

    /// `AUIPC reg, hi; JALR link_rd, lo(reg)` placed at `from`, jumping to `to`. The caller has
    /// checked fits_pcrel32(from, to). Writes `reg` and `link_rd` only.
    auto encode_auipc_jalr(std::uintptr_t from,
                           std::uintptr_t to,
                           std::uint8_t   reg,
                           std::uint8_t   link_rd) -> std::array<std::uint32_t, 2>;

    struct abs_jump {
        std::array<std::uint8_t, k_abs_jump_max> bytes {};
        std::uint8_t                             size {};
    };

    /// `AUIPC reg, 0; LD reg, 12+pad(reg); JALR x0, 0(reg); pad; .quad to` placed at `at`
    /// (2-aligned), reaching any address and writing only `reg`. The pad (abs_jump_size) puts
    /// the literal on an 8-byte boundary, since a misaligned LD may trap or be emulated; it
    /// follows the JALR, so it never runs. At an 8-aligned `at` this is the 24-byte
    /// `AUIPC; LD reg, 16(reg); JALR; NOP; .quad`.
    auto encode_abs_jump(std::uintptr_t at, std::uint8_t reg, std::uintptr_t to) -> abs_jump;
} // namespace shng::detail::rv64
