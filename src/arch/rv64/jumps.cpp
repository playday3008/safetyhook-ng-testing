#include "arch/rv64/jumps.hpp"

namespace shng::detail::rv64 {
    namespace {
        /// True if `to - from` is even and in [-reach, reach).
        auto fits_even(std::uintptr_t from, std::uintptr_t to, std::int64_t reach) -> bool {
            const std::int64_t delta = pc_delta(from, to);
            return delta % 2 == 0 && delta >= -reach && delta < reach;
        }
    } // namespace

    auto fits_jal(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits_even(from, to, std::int64_t {1} << 20);
    }

    auto fits_branch(std::uintptr_t from, std::uintptr_t to) -> bool {
        return fits_even(from, to, std::int64_t {1} << 12);
    }

    auto fits_pcrel32(std::uintptr_t from, std::uintptr_t to) -> bool {
        // hi = (delta + 0x800) >> 12 must be a signed 20-bit value.
        const std::int64_t biased = pc_delta(from, to) + 0x800;
        return biased >= -(std::int64_t {1} << 31) && biased < (std::int64_t {1} << 31);
    }

    auto encode_jal(std::uintptr_t from, std::uintptr_t to, std::uint8_t rd)
        -> std::expected<std::uint32_t, error> {
        if (!fits_jal(from, to)) {
            return make_error(errc::ip_relative_out_of_range, from);
        }
        return jal(rd, pc_delta(from, to));
    }

    auto encode_auipc_jalr(std::uintptr_t from,
                           std::uintptr_t to,
                           std::uint8_t   reg,
                           std::uint8_t   link_rd) -> std::array<std::uint32_t, 2> {
        const pcrel_parts p = split_pcrel(pc_delta(from, to));
        return {auipc(reg, p.hi20), jalr(link_rd, reg, p.lo12)};
    }

    auto encode_abs_jump(std::uintptr_t at, std::uint8_t reg, std::uintptr_t to) -> abs_jump {
        const std::size_t code = 3 * k_insn_size;
        const std::size_t pad  = literal_pad(at + code);
        abs_jump          out {};
        code_writer       w {out.bytes.data()};
        w.u32(auipc(reg, 0));
        w.u32(ld(reg, reg, static_cast<std::int32_t>(code + pad)));
        w.u32(jalr(k_x0, reg, 0));
        w.pad(pad);
        w.u64(to);
        out.size = static_cast<std::uint8_t>(code + pad + 8);
        return out;
    }
} // namespace shng::detail::rv64
