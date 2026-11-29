#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <safetyhook-ng/error.hpp>

// Pure computation on instruction words: compiled on every host for the unit tests, so nothing
// here depends on the build architecture. Addresses are the address of the instruction itself,
// which is the PC an AArch64 pc-relative field counts from.
namespace shng::detail::arm64 {
    inline constexpr std::size_t k_insn_size = 4;
    /// `LDR x16, #8; BR x16; .quad to`.
    inline constexpr std::size_t k_abs_branch_size = 16;
    /// `LDR x16, #12; BLR x16; B #12; .quad to`.
    inline constexpr std::size_t k_abs_call_size = 20;

    inline constexpr std::uint32_t k_nop = 0xD503'201FU;

    /// `B` and `BL` reach [-128 MiB, +128 MiB).
    inline constexpr std::uintptr_t k_b26_reach = std::uintptr_t {1} << 27;

    /// `to - from` as a signed displacement, wrapping at the width of std::uintptr_t.
    constexpr auto pc_delta(std::uintptr_t from, std::uintptr_t to) -> std::int64_t {
        return static_cast<std::intptr_t>(to - from);
    }

    /// The word displacement `to - from` as a two's complement field of `bits` bits. The caller
    /// has checked that it fits.
    constexpr auto imm_field(std::uintptr_t from, std::uintptr_t to, unsigned bits)
        -> std::uint32_t {
        return static_cast<std::uint32_t>(static_cast<std::uint64_t>(pc_delta(from, to) / 4) &
                                          ((1ULL << bits) - 1U));
    }

    /// True if a `B`/`BL` imm26 at `from` reaches `to` (+/-128 MiB, word aligned).
    auto fits_b26(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if an imm19 field (B.cond, CBZ/CBNZ, LDR literal) at `from` reaches `to` (+/-1 MiB).
    auto fits_imm19(std::uintptr_t from, std::uintptr_t to) -> bool;
    /// True if a TBZ/TBNZ imm14 at `from` reaches `to` (+/-32 KiB).
    auto fits_imm14(std::uintptr_t from, std::uintptr_t to) -> bool;

    /// `B to` placed at `from`; errc::ip_relative_out_of_range if `to` is out of reach.
    auto encode_b(std::uintptr_t from, std::uintptr_t to) -> std::expected<std::uint32_t, error>;
    /// `BL to` placed at `from`; errc::ip_relative_out_of_range if `to` is out of reach.
    auto encode_bl(std::uintptr_t from, std::uintptr_t to) -> std::expected<std::uint32_t, error>;

    /// `LDR x16, #8; BR x16; .quad to`, position independent; clobbers x16. The literal only
    /// needs the 4-byte alignment of the instruction stream: LDR (literal) of an X register
    /// accepts an unaligned address in normal memory.
    auto encode_abs_branch(std::uintptr_t to) -> std::array<std::uint32_t, 4>;
    /// `LDR x16, #12; BLR x16; B #12; .quad to`: calls `to` and resumes after the literal;
    /// clobbers x16.
    auto encode_abs_call(std::uintptr_t to) -> std::array<std::uint32_t, 5>;
} // namespace shng::detail::arm64
