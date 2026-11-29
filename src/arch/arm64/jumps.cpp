#include "arch/arm64/jumps.hpp"

namespace shng::detail::arm64 {
    namespace {
        /// True if `to - from` is a multiple of 4 that a signed word field of `bits` bits holds.
        auto fits_words(std::uintptr_t from, std::uintptr_t to, unsigned bits) -> bool {
            const std::int64_t delta = pc_delta(from, to);
            const std::int64_t reach = std::int64_t {4} << (bits - 1);
            return delta % 4 == 0 && delta >= -reach && delta < reach;
        }

        constexpr std::uint32_t k_b   = 0x1400'0000U;
        constexpr std::uint32_t k_bl  = 0x9400'0000U;
        constexpr std::uint32_t k_br  = 0xD61F'0200U; // BR x16
        constexpr std::uint32_t k_blr = 0xD63F'0200U; // BLR x16

        auto lo32(std::uintptr_t v) -> std::uint32_t {
            return static_cast<std::uint32_t>(static_cast<std::uint64_t>(v));
        }

        auto hi32(std::uintptr_t v) -> std::uint32_t {
            return static_cast<std::uint32_t>(static_cast<std::uint64_t>(v) >> 32);
        }
    } // namespace

    auto fits_b26(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits_words(from, to, 26);
    }

    auto fits_imm19(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits_words(from, to, 19);
    }

    auto fits_imm14(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits_words(from, to, 14);
    }

    auto encode_b(std::uintptr_t from, std::uintptr_t to) -> std::expected<std::uint32_t, error> {
        if (!fits_b26(from, to)) {
            return make_error(errc::ip_relative_out_of_range, from);
        }
        return k_b | imm_field(from, to, 26);
    }

    auto encode_bl(std::uintptr_t from, std::uintptr_t to) -> std::expected<std::uint32_t, error> {
        if (!fits_b26(from, to)) {
            return make_error(errc::ip_relative_out_of_range, from);
        }
        return k_bl | imm_field(from, to, 26);
    }

    auto encode_abs_branch(std::uintptr_t to) -> std::array<std::uint32_t, 4> {
        // LDR x16, #8
        return {0x5800'0050U, k_br, lo32(to), hi32(to)};
    }

    auto encode_abs_call(std::uintptr_t to) -> std::array<std::uint32_t, 5> {
        // LDR x16, #12; BLR x16; B #12
        return {0x5800'0070U, k_blr, k_b | 3U, lo32(to), hi32(to)};
    }
} // namespace shng::detail::arm64
