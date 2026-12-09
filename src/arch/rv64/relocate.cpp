#include "arch/rv64/relocate.hpp"

#include <optional>

#include "arch/rv64/jumps.hpp"

namespace shng::detail::rv64 {
    namespace {
        using decode::insn;
        using decode::kind;

        constexpr std::size_t k_max_insns = k_max_reloc_insns;

        enum class form : std::uint8_t {
            copy,
            /// AUIPC rd, hi; ADDI rd, rd, lo.
            addr_pcrel,
            /// AUIPC rd, 0; LD rd, (rd); JAL x0 over the literal; pad; .quad.
            addr_abs,
            /// JAL rd re-encoded for the new address.
            jal,
            /// AUIPC rd, hi; JALR rd, lo(rd).
            call_pcrel,
            /// AUIPC rd, 0; LD rd, (rd); JALR rd, 0(rd); JAL x0 over the literal; pad; .quad.
            call_abs,
            /// AUIPC R, hi; JALR x0, lo(R).
            jump_pcrel,
            /// encode_abs_jump through R.
            jump_abs,
            /// The 32-bit branch re-encoded for the new address.
            cond,
            /// Inverted branch over JAL x0.
            cond_jal,
            /// Inverted branch over AUIPC R; JALR x0.
            cond_pcrel,
            /// Inverted branch over encode_abs_jump through R.
            cond_abs,
        };

        struct slot {
            form          shape {};
            std::uint16_t offset {};
            std::uint8_t  size {};
            /// Index of the stolen instruction an internal branch lands on, or k_max_insns.
            std::size_t internal {k_max_insns};
        };

        // Code bytes before the literal of each literal form, excluding its pad.
        constexpr std::size_t k_addr_abs_code = 3 * k_insn_size;
        constexpr std::size_t k_call_abs_code = 4 * k_insn_size;
        constexpr std::size_t k_literal       = 8;

        /// A conditional branch as its 32-bit fields; C.BEQZ/C.BNEZ become BEQ/BNE rs1', x0.
        struct cond_fields {
            std::uint32_t funct3;
            std::uint32_t rs1;
            std::uint32_t rs2;
        };

        auto fields_of(const insn &i) -> cond_fields {
            if (i.length == k_c_insn_size) {
                // C.BEQZ is funct3 110, C.BNEZ 111.
                return {.funct3 = (i.raw >> 13) & 1U, .rs1 = i.reg, .rs2 = 0};
            }
            return {
                .funct3 = (i.raw >> 12) & 7U,
                .rs1    = (i.raw >> 15) & 0x1FU,
                .rs2    = (i.raw >> 20) & 0x1FU,
            };
        }

        /// The branch with the opposite condition (BEQ<->BNE, BLT<->BGE, BLTU<->BGEU), branching
        /// `skip` bytes ahead.
        auto inverted(const cond_fields &f, std::size_t skip) -> std::uint32_t {
            return branch(f.funct3 ^ 1U, f.rs1, f.rs2, static_cast<std::int64_t>(skip));
        }

        auto size_of(form shape, std::uintptr_t here, std::size_t length) -> std::size_t {
            switch (shape) {
                case form::copy:
                    return length;
                case form::jal:
                case form::cond:
                    return k_insn_size;
                case form::addr_pcrel:
                case form::call_pcrel:
                case form::jump_pcrel:
                case form::cond_jal:
                    return 2 * k_insn_size;
                case form::cond_pcrel:
                    return 3 * k_insn_size;
                case form::addr_abs:
                    return k_addr_abs_code + literal_pad(here + k_addr_abs_code) + k_literal;
                case form::call_abs:
                    return k_call_abs_code + literal_pad(here + k_call_abs_code) + k_literal;
                case form::jump_abs:
                    return abs_jump_size(here);
                case form::cond_abs:
                    return k_insn_size + abs_jump_size(here + k_insn_size);
            }
            return 0;
        }

        /// The form for a jump or branch from `here` to `to`; `internal` targets always reach.
        auto branch_form(const insn    &i,
                         std::uintptr_t here,
                         std::uintptr_t to,
                         bool           internal,
                         std::uint8_t   scratch) -> std::expected<form, error> {
            if (i.kind == kind::rel_call) {
                // The link register is written anyway, so it carries the far address too.
                if (internal || fits_jal(here, to)) {
                    return form::jal;
                }
                return fits_pcrel32(here, to) ? form::call_pcrel : form::call_abs;
            }
            if (i.kind == kind::rel_jump) {
                if (internal || fits_jal(here, to)) {
                    return form::jal;
                }
                if (scratch == 0) {
                    return make_error(errc::ip_relative_out_of_range, i.address);
                }
                return fits_pcrel32(here, to) ? form::jump_pcrel : form::jump_abs;
            }
            if (internal || fits_branch(here, to)) {
                return form::cond;
            }
            // The taken path starts one instruction after the inverted branch. Only a target
            // beyond JAL reach costs R, which may be live inside the function.
            const std::uintptr_t taken = here + k_insn_size;
            if (fits_jal(taken, to)) {
                return form::cond_jal;
            }
            if (scratch == 0) {
                return make_error(errc::ip_relative_out_of_range, i.address);
            }
            return fits_pcrel32(taken, to) ? form::cond_pcrel : form::cond_abs;
        }

        constexpr auto field(std::uint32_t w, unsigned lo, unsigned bits) -> std::uint32_t {
            return (w >> lo) & ((1U << bits) - 1U);
        }

        constexpr auto sext(std::uint32_t v, unsigned bits) -> std::int64_t {
            const std::uint32_t sign = 1U << (bits - 1);
            return static_cast<std::int64_t>(v ^ sign) - static_cast<std::int64_t>(sign);
        }

        /// partner_offset for a compressed instruction `w`.
        auto c_partner_offset(std::uint32_t w, std::uint32_t rd) -> std::optional<std::int64_t> {
            const std::uint32_t funct3 = field(w, 13, 3);
            switch (field(w, 0, 2)) {
                case 0: {
                    // rs1' at bits 9:7; C.ADDI4SPN (funct3 0) is sp-relative, 4 is reserved.
                    if (funct3 == 0 || funct3 == 4 || 8U + field(w, 7, 3) != rd) {
                        return std::nullopt;
                    }
                    const std::uint32_t hi = field(w, 10, 3) << 3;
                    if ((funct3 & 3U) == 2) {
                        // C.LW/C.SW: uimm[2] at bit 6, uimm[6] at bit 5.
                        return hi | (field(w, 6, 1) << 2) | (field(w, 5, 1) << 6);
                    }
                    // C.FLD/C.LD/C.FSD/C.SD: uimm[7:6] at bits 6:5.
                    return hi | (field(w, 5, 2) << 6);
                }
                case 1:
                    // C.ADDI: imm[5] at bit 12, imm[4:0] at bits 6:2.
                    if (funct3 == 0 && field(w, 7, 5) == rd) {
                        return sext((field(w, 12, 1) << 5) | field(w, 2, 5), 6);
                    }
                    return std::nullopt;
                default:
                    // C.JR/C.JALR: rs2 = 0, rs1 at bits 11:7.
                    if ((w & 0xE07FU) == 0x8002U && field(w, 7, 5) == rd) {
                        return 0;
                    }
                    return std::nullopt;
            }
        }

        /// The offset `p` adds to its base register when it is a `%pcrel_lo`-style partner of an
        /// AUIPC into `rd`: rd is its base and it carries a low-bits immediate. Empty otherwise.
        auto partner_offset(const insn &p, std::uint32_t rd) -> std::optional<std::int64_t> {
            const std::uint32_t w = p.raw;
            if (p.length == k_c_insn_size) {
                return c_partner_offset(w, rd);
            }
            if (field(w, 15, 5) != rd) {
                return std::nullopt;
            }
            const std::uint32_t funct3 = field(w, 12, 3);
            const std::int64_t  i_imm  = sext(field(w, 20, 12), 12);
            const std::int64_t  s_imm  = sext((field(w, 25, 7) << 5) | field(w, 7, 5), 12);
            switch (field(w, 0, 7)) {
                case 0x13: // ADDI
                    return funct3 == 0 ? std::optional {i_imm} : std::nullopt;
                case 0x03: // LB..LD, LBU..LWU
                    return funct3 != 7 ? std::optional {i_imm} : std::nullopt;
                case 0x67: // JALR
                    return funct3 == 0 ? std::optional {i_imm} : std::nullopt;
                case 0x07: // FLH..FLQ; the other widths are vector loads with no offset
                    return funct3 >= 1 && funct3 <= 4 ? std::optional {i_imm} : std::nullopt;
                case 0x23: // SB..SD
                    return funct3 <= 3 ? std::optional {s_imm} : std::nullopt;
                case 0x27: // FSH..FSQ
                    return funct3 >= 1 && funct3 <= 4 ? std::optional {s_imm} : std::nullopt;
                default:
                    return std::nullopt;
            }
        }
    } // namespace

    auto pick_scratch(std::span<const decode::insn> insns,
                      std::uint8_t                  preferred,
                      bool                          allow_fallbacks) -> std::uint8_t {
        std::uint32_t used = 0;
        for (const insn &i : insns) {
            used |= i.regs;
        }
        const auto free = [used](std::uint8_t r) -> bool {
            return r != 0 && r < 32 && (used & (1U << r)) == 0;
        };
        if (free(preferred)) {
            return preferred;
        }
        if (!allow_fallbacks) {
            return 0;
        }
        for (std::uint8_t r = k_t3; r <= k_t6; ++r) {
            if (free(r)) {
                return r;
            }
        }
        return 0;
    }

    // Plans every instruction, then emits them; the plan and the emission share the slot table.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto relocate(std::span<const decode::insn> insns,
                  const decode::insn           *next,
                  std::uintptr_t                dest,
                  std::uint8_t                  scratch) -> std::expected<relocated, error> {
        if (insns.empty() || dest % k_c_insn_size != 0) {
            return make_error(errc::invalid_argument, dest);
        }
        if (insns.size() > k_max_insns) {
            return make_error(errc::not_enough_space, insns.front().address);
        }

        const std::uintptr_t begin = insns.front().address;
        const std::uintptr_t end   = insns.back().address + insns.back().length;

        // True if the instruction right after the AUIPC at `n` is its partner and the address
        // they form lies inside the stolen range.
        const auto addresses_range = [&](std::size_t n) -> bool {
            // Index bounded by the caller's loop.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn &au      = insns[n];
            const insn *partner = n + 1 < insns.size() ? &insns[n + 1] : next;
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (partner == nullptr) {
                return false;
            }
            const auto offset = partner_offset(*partner, au.reg);
            if (!offset) {
                return false;
            }
            const std::uintptr_t at = au.target + static_cast<std::uintptr_t>(*offset);
            return at >= begin && at < end;
        };

        // Pass 1: choose a form for every instruction. Internal branches span at most
        // k_max_reloc bytes, inside every field's reach, and always keep their direct form, so
        // each form and size depends only on the instruction's own relocated address and one
        // forward sweep fixes every offset.
        std::array<slot, k_max_insns> slots {};
        std::size_t                   size = 0;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn &i = insns[n];
            slot       &s = slots[n];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::uintptr_t here = dest + size;

            switch (i.kind) {
                case kind::plain:
                case kind::ret:
                case kind::indirect_branch:
                    s.shape = form::copy;
                    break;
                case kind::pc_rel_addr:
                    if (i.reg == k_x0) {
                        // A hint, or the Zicfilp lpad: nothing to rebuild.
                        s.shape = form::copy;
                    } else if (addresses_range(n)) {
                        // The stolen bytes hold the patch once the hook is enabled.
                        return make_error(errc::unsupported_instruction, i.address);
                    } else {
                        s.shape = fits_pcrel32(here, i.target) ? form::addr_pcrel : form::addr_abs;
                    }
                    break;
                case kind::rel_jump:
                case kind::rel_call:
                case kind::cond_jump: {
                    bool internal = false;
                    if (i.target >= begin && i.target < end) {
                        for (std::size_t t = 0; t < insns.size(); ++t) {
                            // Index bounded by the loop or capacity guard.
                            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                            if (insns[t].address == i.target) {
                                s.internal = t;
                                break;
                            }
                        }
                        if (s.internal == k_max_insns) {
                            return make_error(errc::unsupported_instruction, i.address);
                        }
                        internal = true;
                    }
                    auto shape = branch_form(i, here, i.target, internal, scratch);
                    if (!shape) {
                        return std::unexpected(shape.error());
                    }
                    s.shape = *shape;
                    break;
                }
                default:
                    return make_error(errc::unsupported_instruction, i.address);
            }

            s.offset = static_cast<std::uint16_t>(size);
            s.size   = static_cast<std::uint8_t>(size_of(s.shape, here, i.length));
            size += s.size;
        }

        // Pass 2: encode.
        relocated out {};
        out.size = size;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn          &i    = insns[n];
            const slot          &s    = slots[n];
            const std::uintptr_t here = dest + s.offset;
            const std::uintptr_t to   = s.internal != k_max_insns ? dest + slots[s.internal].offset
                                                                  : i.target;
            code_writer          w {out.code.data() + s.offset};
            const std::uint32_t  rd = i.reg;

            out.maps[n]     = threads::ip_map {.from = i.address, .to = here};
            const auto back = [&](std::size_t at, std::uintptr_t original) -> void {
                out.back_maps[out.back_count++] =
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    threads::ip_map {.from = here + at, .to = original};
            };
            back(0, i.address);

            const auto abs_jump_at = [&](std::size_t at) -> void {
                const auto j = encode_abs_jump(here + at, scratch, to);
                for (std::size_t b = 0; b < j.size; ++b) {
                    // Index bounded by the size of abs_jump.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    out.code[s.offset + at + b] = j.bytes[b];
                }
            };

            switch (s.shape) {
                case form::copy:
                    if (i.length == k_c_insn_size) {
                        w.u16(i.raw);
                    } else {
                        w.u32(i.raw);
                    }
                    break;
                case form::addr_pcrel: {
                    const pcrel_parts p = split_pcrel(pc_delta(here, i.target));
                    w.u32(auipc(rd, p.hi20));
                    w.u32(addi(rd, rd, p.lo12));
                    back(4, i.address);
                    break;
                }
                case form::addr_abs: {
                    const std::size_t pad = literal_pad(here + k_addr_abs_code);
                    w.u32(auipc(rd, 0));
                    w.u32(ld(rd, rd, static_cast<std::int32_t>(k_addr_abs_code + pad)));
                    w.u32(jal(k_x0, static_cast<std::int64_t>(k_insn_size + pad + k_literal)));
                    w.pad(pad);
                    w.u64(i.target);
                    back(4, i.address);
                    back(8, i.address);
                    break;
                }
                case form::jal:
                    w.u32(jal(rd, pc_delta(here, to)));
                    break;
                case form::call_pcrel:
                    for (const std::uint32_t word :
                         encode_auipc_jalr(here,
                                           to,
                                           static_cast<std::uint8_t>(rd),
                                           static_cast<std::uint8_t>(rd))) {
                        w.u32(word);
                    }
                    back(4, i.address);
                    break;
                case form::call_abs: {
                    const std::size_t pad = literal_pad(here + k_call_abs_code);
                    w.u32(auipc(rd, 0));
                    w.u32(ld(rd, rd, static_cast<std::int32_t>(k_call_abs_code + pad)));
                    w.u32(jalr(rd, rd, 0));
                    w.u32(jal(k_x0, static_cast<std::int64_t>(k_insn_size + pad + k_literal)));
                    w.pad(pad);
                    w.u64(to);
                    back(4, i.address);
                    back(8, i.address);
                    // The JAL over the literal runs once the call has returned.
                    back(12, i.address + i.length);
                    break;
                }
                case form::jump_pcrel:
                    for (const std::uint32_t word : encode_auipc_jalr(here, to, scratch, k_x0)) {
                        w.u32(word);
                    }
                    back(4, i.address);
                    break;
                case form::jump_abs:
                    abs_jump_at(0);
                    back(4, i.address);
                    back(8, i.address);
                    break;
                case form::cond: {
                    const cond_fields f = fields_of(i);
                    w.u32(branch(f.funct3, f.rs1, f.rs2, pc_delta(here, to)));
                    break;
                }
                case form::cond_jal:
                    w.u32(inverted(fields_of(i), s.size));
                    w.u32(jal(k_x0, pc_delta(here + k_insn_size, to)));
                    // Reaching the JAL means the original branch is taken.
                    back(4, to);
                    break;
                case form::cond_pcrel:
                    w.u32(inverted(fields_of(i), s.size));
                    for (const std::uint32_t word :
                         encode_auipc_jalr(here + k_insn_size, to, scratch, k_x0)) {
                        w.u32(word);
                    }
                    back(4, to);
                    back(8, to);
                    break;
                case form::cond_abs:
                    w.u32(inverted(fields_of(i), s.size));
                    abs_jump_at(k_insn_size);
                    // Past the inverted branch the original is taken; re-evaluating it could
                    // read a register R has overwritten.
                    back(4, to);
                    back(8, to);
                    back(12, to);
                    break;
            }
        }
        out.map_count = static_cast<std::uint8_t>(insns.size());
        return out;
    }
} // namespace shng::detail::rv64
