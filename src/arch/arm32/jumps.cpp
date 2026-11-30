#include "arch/arm32/jumps.hpp"

namespace shng::detail::arm32 {
    namespace {
        constexpr std::int64_t k_mib = std::int64_t {1} << 20;

        /// True if `delta` is a multiple of `align` in [-reach, reach).
        auto fits(std::int64_t delta, std::int64_t reach, std::int64_t align) -> bool {
            return delta % align == 0 && delta >= -reach && delta < reach;
        }

        // LDR pc, [pc, #-4]
        constexpr std::uint32_t k_a32_ldr_pc = 0xE51F'F004U;
    } // namespace

    auto fits_b_a32(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits(pc_delta(a32_pc(from), to), 32 * k_mib, 4);
    }

    auto fits_b_t32(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits(pc_delta(t32_pc(from), to), 16 * k_mib, 2);
    }

    auto fits_bcond_t32(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits(pc_delta(t32_pc(from), to), k_mib, 2);
    }

    auto fits_bl(std::uintptr_t from, std::uintptr_t to, bool thumb) -> bool {
        const bool           to_thumb = (to & 1U) != 0;
        const std::uintptr_t code     = to & ~static_cast<std::uintptr_t>(1);
        if (!thumb) {
            // BL lands on a word, BLX on any halfword (H bit).
            return fits(pc_delta(a32_pc(from), code), 32 * k_mib, to_thumb ? 2 : 4);
        }
        if (to_thumb) {
            return fits_b_t32(from, code);
        }
        return code % 4 == 0 && fits(pc_delta(t32_literal_base(from), code), 16 * k_mib, 4);
    }

    auto encode_b(std::uintptr_t from, std::uintptr_t to, bool thumb)
        -> std::expected<std::uint32_t, error> {
        if (thumb) {
            if (!fits_b_t32(from, to)) {
                return make_error(errc::ip_relative_out_of_range, from);
            }
            return t32_b_w(pc_delta(t32_pc(from), to));
        }
        if (!fits_b_a32(from, to)) {
            return make_error(errc::ip_relative_out_of_range, from);
        }
        return a32_b(k_cond_al, pc_delta(a32_pc(from), to));
    }

    auto encode_bl(std::uintptr_t from, std::uintptr_t to, bool from_thumb, bool to_thumb)
        -> std::expected<std::uint32_t, error> {
        const std::uintptr_t code = to & ~static_cast<std::uintptr_t>(1);
        if (!fits_bl(from, code | (to_thumb ? 1U : 0U), from_thumb)) {
            return make_error(errc::ip_relative_out_of_range, from);
        }
        if (!from_thumb) {
            const std::int64_t delta = pc_delta(a32_pc(from), code);
            return to_thumb ? a32_blx(delta) : a32_b(k_cond_al, delta, true);
        }
        if (to_thumb) {
            return t32_bl(pc_delta(t32_pc(from), code));
        }
        return t32_blx(pc_delta(t32_literal_base(from), code));
    }

    auto encode_abs_jump(std::uintptr_t at, std::uintptr_t to, bool thumb) -> abs_jump {
        abs_jump    out {};
        code_writer w {out.bytes.data()};
        out.size = static_cast<std::uint8_t>(abs_jump_size(at, thumb));
        if (!thumb) {
            w.u32(k_a32_ldr_pc);
        } else {
            if (out.size == k_abs_jump_max) {
                w.u16(k_nop_t16);
            }
            w.u32(t32_ldr_literal(k_pc, 0));
        }
        w.u32(static_cast<std::uint32_t>(to));
        return out;
    }
} // namespace shng::detail::arm32
