#include "arch/arm32/relocate.hpp"

#include <algorithm>
#include <ranges>

namespace shng::detail::arm32 {
    namespace {
        using decode::insn;
        using decode::kind;

        constexpr std::size_t k_none = k_max_reloc_insns;

        enum class form : std::uint8_t {
            copy,
            /// PLD/PLI as a NOP of the same length.
            nop,
            /// B, B<c>, B.W or B<c>.W re-encoded for the new address.
            branch,
            /// CBZ/CBNZ re-encoded for the new address.
            cbz,
            /// BL or BLX imm re-encoded for the new address.
            call,
            /// Literal load re-encoded to read its pool slot.
            load,
            /// ADR as `LDR rd` from a pool slot holding the value.
            adr_load,
            /// The ADD of a PIC pair, folded into the load before it: emits nothing.
            fused,
            far_jump,
            /// T32: 16-bit inverted B<c> or CBZ/CBNZ over a B.W.
            cond_near,
            /// Inverted branch over the far form.
            cond_far,
            /// `ADD lr, pc, #4` (A32) or `ADR.W lr, ret + 1` (T32), then the far form.
            call_far,
            /// A32: `B<!c>` over call_far.
            cond_call_far,
        };

        struct slot {
            form          shape {};
            std::uint16_t offset {};
            /// Index of the stolen instruction an internal branch lands on, or k_none.
            std::size_t internal {k_none};
            /// An internal CBZ whose target the 16-bit form no longer reaches.
            bool          cbz_long {};
            std::uint16_t pool {};
            /// The ADD of a PIC pair, folded into the load before it.
            bool fused {};
            /// On the load of a PIC pair: the pc its ADD read, added to the pool copy; 0 for none.
            std::uintptr_t pic_add {};
        };

        // ADD lr, pc, #4
        constexpr std::uint32_t k_a32_add_lr = 0xE28F'E004U;
        // A32 LDR (literal) U bit.
        constexpr std::uint32_t k_a32_u = 1U << 23;
        // T32 literal load U bit, in the first halfword.
        constexpr std::uint32_t k_t32_u = 1U << 7;

        // Pool offsets are positive (the pool follows the code) and the farthest is bounded by
        // the code after the load, the earlier pool slots (at most 8 bytes per instruction), the
        // jump-back gap and the pool alignment. The tightest fields are the A32 LDRH/LDRSB/
        // LDRSH/LDRD imm8 (255 bytes from pc = load + 8) and the T32 LDRD/VLDR imm8 * 4 (1020
        // bytes from Align(pc, 4) >= load + 2), so every load reaches its slot.
        static_assert(((k_max_reloc_insns - 1) * k_max_insn_expansion) + k_a32_size +
                          k_jump_back_max + 3 - 8 <=
                      255);
        static_assert(((k_max_reloc_insns - 1) * k_max_insn_expansion) + k_t32_size +
                          k_jump_back_max + 3 - 2 <=
                      1020);
        static_assert(k_max_reloc + k_jump_back_max + 3 + k_max_pool <= 0xFFFF);

        constexpr auto size_of(form shape, bool thumb, std::size_t length, std::uintptr_t here)
            -> std::size_t {
            switch (shape) {
                case form::copy:
                case form::nop:
                    return length;
                case form::fused:
                    return 0;
                case form::cbz:
                    return k_t16_size;
                case form::branch:
                case form::call:
                case form::load:
                case form::adr_load:
                    return 4;
                case form::far_jump:
                    return abs_jump_size(here, thumb);
                case form::cond_near:
                    return k_t16_size + k_t32_size;
                case form::cond_far:
                    return thumb ? k_t16_size + abs_jump_size(here + k_t16_size, true)
                                 : k_a32_size + abs_jump_size(here + k_a32_size, false);
                case form::call_far:
                    return 4 + abs_jump_size(here + 4, thumb);
                case form::cond_call_far:
                    return k_a32_size + 4 + abs_jump_size(here + 8, false);
            }
            return 0;
        }

        constexpr auto worst_expansion() -> std::size_t {
            std::size_t worst = 0;
            for (auto f = static_cast<int>(form::copy); f <= static_cast<int>(form::cond_call_far);
                 ++f) {
                for (const bool thumb : {false, true}) {
                    // T32 sizes depend on the alignment of the address; A32 is always 4-aligned.
                    for (const std::uintptr_t here : {0U, 2U}) {
                        if (thumb || here == 0) {
                            worst = std::max(worst, size_of(static_cast<form>(f), thumb, 4, here));
                        }
                    }
                }
            }
            return worst;
        }

        static_assert(worst_expansion() == k_max_insn_expansion);

        auto is_table_branch(const insn &i) -> bool {
            return i.thumb && i.length == 4 && (i.raw & 0xFFF0U) == 0xE8D0U &&
                   ((i.raw >> 16) & 0xFFE0U) == 0xF000U;
        }

        auto is_cbz(const insn &i) -> bool {
            return i.thumb && i.length == 2 && (i.raw & 0xF500U) == 0xB100U;
        }

        auto cbz_nonzero(const insn &i) -> bool {
            return (i.raw & 0x0800U) != 0;
        }

        auto is_branch(const insn &i) -> bool {
            return i.kind == kind::rel_jump || i.kind == kind::cond_jump ||
                   i.kind == kind::rel_call;
        }

        auto code_of(std::uintptr_t a) -> std::uintptr_t {
            return a & ~static_cast<std::uintptr_t>(1);
        }

        /// The state the branch or call lands in: a call target carries it in bit 0.
        auto lands_thumb(const insn &i) -> bool {
            return i.kind == kind::rel_call ? (i.target & 1U) != 0 : i.thumb;
        }

        auto with_state(std::uintptr_t a, bool thumb) -> std::uintptr_t {
            return thumb ? a | 1U : a;
        }

        /// Pool bytes a load or ADR takes: 4, or 8 for an 8-byte literal.
        auto pool_bytes(const insn &i) -> std::size_t {
            return i.kind == kind::pc_rel_load && i.literal_size == 8 ? 8 : 4;
        }

        /// Literal load `i` re-encoded at `here` to read `slot` (at or after its pc), keeping
        /// every other field.
        auto literal_load(const insn &i, std::uintptr_t here, std::uintptr_t slot)
            -> std::uint32_t {
            const std::uint32_t w = i.raw;
            if (!i.thumb) {
                const auto off = static_cast<std::uint32_t>(slot - a32_pc(here));
                if ((w & 0x0E00'0000U) == 0x0400'0000U) { // LDR, LDRB: imm12
                    return (w & ~(k_a32_u | 0xFFFU)) | k_a32_u | off;
                }
                if ((w & 0x0E00'0000U) == 0x0C00'0000U) { // VLDR: imm8, scaled
                    const std::uint32_t scale = ((w >> 8) & 0xFU) == 0x9U ? 2 : 4;
                    return (w & ~(k_a32_u | 0xFFU)) | k_a32_u | (off / scale);
                }
                // LDRH, LDRSB, LDRSH, LDRD: imm4H:imm4L
                return (w & ~(k_a32_u | 0xF0FU)) | k_a32_u | ((off >> 4) << 8) | (off & 0xFU);
            }
            const auto off = static_cast<std::uint32_t>(slot - t32_literal_base(here));
            if (i.length == 2) {
                return t32_ldr_literal(i.reg, off);
            }
            const std::uint32_t hw1 = (w & 0xFFFFU) | k_t32_u;
            std::uint32_t       hw2 = w >> 16;
            if ((hw1 & 0xFE00U) == 0xF800U) { // LDR{S}{B,H}.W, LDR.W: imm12
                hw2 = (hw2 & ~0xFFFU) | off;
            } else if ((hw1 & 0xFF00U) == 0xED00U) { // VLDR: imm8, scaled
                const std::uint32_t scale = ((hw2 >> 8) & 0xFU) == 0x9U ? 2 : 4;
                hw2                       = (hw2 & ~0xFFU) | (off / scale);
            } else { // LDRD: imm8 * 4
                hw2 = (hw2 & ~0xFFU) | (off / 4);
            }
            return hw1 | (hw2 << 16);
        }

        /// True if the widest direct form of branch `i` (A32 `B<c>`, T32 `B.W` or `B<c>.W`)
        /// reaches `to` from `here`.
        auto direct_reaches(const insn &i, std::uintptr_t here, std::uintptr_t to) -> bool {
            if (!i.thumb) {
                return fits_b_a32(here, to);
            }
            return i.kind == kind::rel_jump ? fits_b_t32(here, to) : fits_bcond_t32(here, to);
        }

        /// The form of a B<c> or CBZ/CBNZ at `here`.
        auto choose_cond(const insn &i, const slot &s, std::uintptr_t here) -> form {
            const bool internal = s.internal != k_none;
            if (is_cbz(i) ? internal && !s.cbz_long
                          : internal || direct_reaches(i, here, code_of(i.target))) {
                return is_cbz(i) ? form::cbz : form::branch;
            }
            if (!i.thumb) {
                return form::cond_far;
            }
            // A copy is far shorter than B.W reach, so an internal target always fits.
            return internal || fits_b_t32(here + k_t16_size, code_of(i.target)) ? form::cond_near
                                                                                : form::cond_far;
        }

        /// True if `add` computes `rX = rX + pc` for the rX that `ldr`, a word literal load
        /// right before it, loads: T16 `ADD rX, pc`, or A32 `ADD rX, pc, rX` or `ADD rX, rX, pc`
        /// (register, no shift, no S, AL). Position-independent code builds addresses this way.
        /// The ADD reads pc as a register operand, so the decoder leaves it unsupported; it is
        /// recognised here from its bits, where its partner is known.
        auto pic_pair(const insn &ldr, const insn &add) -> bool {
            if (ldr.kind != kind::pc_rel_load || ldr.literal_size != 4 || ldr.simd_literal ||
                ldr.cond != k_cond_al || ldr.reg == k_pc || add.kind != kind::unsupported) {
                return false;
            }
            const std::uint32_t x = ldr.reg;
            const std::uint32_t w = add.raw;
            if (add.thumb) {
                return add.length == k_t16_size && (w & 0xFF78U) == 0x4478U &&
                       ((w & 7U) | ((w >> 4) & 8U)) == x;
            }
            const std::uint32_t rn = (w >> 16) & 0xFU;
            const std::uint32_t rm = w & 0xFU;
            return (w & 0xFFF0'0FF0U) == 0xE080'0000U && ((w >> 12) & 0xFU) == x &&
                   ((rn == k_pc && rm == x) || (rn == x && rm == k_pc));
        }

        auto choose(const insn &i, const slot &s, std::uintptr_t here) -> form {
            if (s.fused) {
                return form::fused;
            }
            const bool internal    = s.internal != k_none;
            const bool conditional = !i.thumb && i.cond != k_cond_al;
            switch (i.kind) {
                case kind::rel_jump:
                    return internal || direct_reaches(i, here, code_of(i.target)) ? form::branch
                                                                                  : form::far_jump;
                case kind::cond_jump:
                    return choose_cond(i, s, here);
                case kind::rel_call:
                    if (internal || fits_bl(here, i.target, i.thumb)) {
                        return form::call;
                    }
                    return conditional ? form::cond_call_far : form::call_far;
                case kind::pc_rel_load:
                    return i.literal_size == 0 ? form::nop : form::load;
                case kind::pc_rel_addr:
                    if (i.reg != k_pc) {
                        return form::adr_load;
                    }
                    return conditional ? form::cond_far : form::far_jump;
                default:
                    return form::copy;
            }
        }
    } // namespace

    auto literal_window_of(std::span<const decode::insn> insns) -> literal_window {
        std::uintptr_t lo = UINTPTR_MAX;
        std::uintptr_t hi = 0;
        for (const insn &i : insns) {
            if (i.kind == kind::pc_rel_load && i.literal_size != 0) {
                lo = std::min(lo, i.target);
                hi = std::max(hi, i.target + i.literal_size);
            }
        }
        if (lo >= hi) {
            return {};
        }
        return {.address = lo, .size = hi - lo};
    }

    // Validates and plans every instruction, then emits them; the plan and the emission share
    // the slot table.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto relocate(std::span<const decode::insn> insns,
                  std::uintptr_t                dest,
                  std::span<const std::uint8_t> literal_source) -> std::expected<relocated, error> {
        if (insns.empty()) {
            return make_error(errc::invalid_argument, dest);
        }
        if (insns.size() > k_max_reloc_insns) {
            return make_error(errc::not_enough_space, insns.front().address);
        }
        const bool thumb = insns.front().thumb;
        if (dest % (thumb ? k_t16_size : k_a32_size) != 0) {
            return make_error(errc::invalid_argument, dest);
        }
        const literal_window window = literal_window_of(insns);
        if (literal_source.size() < window.size) {
            return make_error(errc::invalid_argument, window.address);
        }

        const std::uintptr_t begin = insns.front().address;
        const std::uintptr_t end   = insns.back().address + insns.back().length;

        // Pass 1: refuse what cannot be relocated and find internal branch targets.
        std::array<slot, k_max_reloc_insns> slots {};
        std::size_t                         it_left = 0;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn &i = insns[n];
            slot       &s = slots[n];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (i.thumb != thumb) {
                return make_error(errc::invalid_argument, i.address);
            }
            const bool copyable = i.kind == kind::plain || i.kind == kind::ret ||
                                  i.kind == kind::indirect_branch;
            if (is_table_branch(i) || (it_left != 0 && !copyable)) {
                return make_error(errc::unsupported_instruction, i.address);
            }
            if (it_left != 0) {
                --it_left;
            } else {
                it_left = i.it_mask;
            }
            // Index bounded by the loop.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (n != 0 && pic_pair(insns[n - 1], i)) {
                // The pair becomes one load of literal + the ADD's pc.
                s.fused              = true;
                slots[n - 1].pic_add = thumb ? t32_pc(i.address) : a32_pc(i.address);
                continue;
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (!copyable && !is_branch(i) && i.kind != kind::pc_rel_load &&
                i.kind != kind::pc_rel_addr) {
                return make_error(errc::unsupported_instruction, i.address);
            }
            const std::uintptr_t to = code_of(i.target);
            // The stolen bytes hold the patch once the hook is enabled, so an address computed
            // into them would point at the patch.
            if (i.kind == kind::pc_rel_addr && to >= begin && to < end) {
                return make_error(errc::unsupported_instruction, i.address);
            }
            if (is_branch(i) && to >= begin && to < end) {
                for (std::size_t t = 0; t < insns.size(); ++t) {
                    // Index bounded by the loop.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    if (insns[t].address == to) {
                        s.internal = t;
                        break;
                    }
                }
                // A call into the stolen range must land in the range's own state.
                if (s.internal == k_none || lands_thumb(i) != thumb) {
                    return make_error(errc::unsupported_instruction, i.address);
                }
            }
        }
        // The span ends inside an IT block.
        if (it_left != 0) {
            return make_error(errc::unsupported_instruction, insns.back().address);
        }
        // A branch to a fused ADD would skip the load that now does its work.
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (slots[n].internal != k_none && slots[slots[n].internal].fused) {
                return make_error(errc::unsupported_instruction, insns[n].address);
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }

        // Pass 2: lay out. Each form depends only on its own address, except an internal CBZ,
        // which needs its target's. Start every internal CBZ short and lengthen the ones that
        // do not reach until none changes. Lengthening adds 4 bytes, which keeps the alignment
        // (and so the size) of everything after it, and only ever moves targets further.
        std::size_t size = 0;
        for (bool changed = true; changed;) {
            size = 0;
            for (std::size_t n = 0; n < insns.size(); ++n) {
                // Index bounded by the capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const insn &i = insns[n];
                slot       &s = slots[n];
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const std::uintptr_t here = dest + size;
                s.shape                   = choose(i, s, here);
                s.offset                  = static_cast<std::uint16_t>(size);
                size += size_of(s.shape, thumb, i.length, here);
            }
            changed = false;
            for (slot &s : std::span {slots}.first(insns.size())) {
                if (s.shape != form::cbz) {
                    continue;
                }
                // Index bounded by the capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const std::int64_t delta = pc_delta(t32_pc(s.offset), slots[s.internal].offset);
                if (delta < 0 || delta > 126) {
                    s.cbz_long = true;
                    changed    = true;
                }
            }
        }

        relocated out {};
        out.size        = size;
        out.pool_offset = ((dest + size + k_jump_back_max + 3) & ~std::uintptr_t {3}) - dest;
        const std::uintptr_t pool = dest + out.pool_offset;

        // Pass 3: encode.
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn          &i    = insns[n];
            const slot          &s    = slots[n];
            const std::uintptr_t here = dest + s.offset;
            const std::uintptr_t to   = s.internal != k_none ? dest + slots[s.internal].offset
                                                             : code_of(i.target);
            code_writer          w {out.code.data() + s.offset};

            // A thread at a fused ADD holds only the literal; the fused load redoes both.
            out.maps[n]     = threads::ip_map {.from = i.address,
                                               .to   = s.fused ? dest + slots[n - 1].offset : here};
            const auto back = [&](std::uintptr_t at, std::uintptr_t original) -> void {
                out.back_maps[out.back_count++] = threads::ip_map {.from = at, .to = original};
            };
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const auto far =
                [&](std::uintptr_t at, std::uintptr_t literal, std::uintptr_t original) -> void {
                const abs_jump j = encode_abs_jump(at, literal, thumb);
                w.bytes(j.bytes.data(), j.size);
                back(at, original);
                if (j.size == k_abs_jump_max) {
                    back(at + k_t16_size, original);
                }
            };
            const auto take_slot = [&](std::size_t bytes) -> std::uintptr_t {
                const std::uintptr_t at = pool + out.pool_size;
                out.pool_size += bytes;
                return at;
            };
            // Where the far form of a branch goes, in the state it lands in; ADR pc jumps to its
            // value, which interworks in A32 and stays in Thumb in T32.
            const std::uintptr_t far_to = i.kind == kind::pc_rel_addr
                                              ? with_state(i.target, thumb)
                                              : with_state(to, lands_thumb(i));
            // The taken path of a conditional branch has already branched; re-running ADD pc
            // from the start is equivalent, as nothing in the expansion changes flags.
            const std::uintptr_t taken = i.kind == kind::pc_rel_addr ? i.address : i.target;
            const std::uint32_t  cond  = i.cond;

            // The far form maps its own instructions; a fused ADD has none.
            if (s.shape != form::far_jump && s.shape != form::fused) {
                back(here, i.address);
            }
            switch (s.shape) {
                case form::copy:
                    w.bytes(i.bytes.data(), i.length);
                    break;
                case form::fused:
                    break;
                case form::nop:
                    w.u32(thumb ? k_nop_t32 : k_nop_a32);
                    break;
                case form::branch:
                    if (!thumb) {
                        w.u32(a32_b(cond, pc_delta(a32_pc(here), to)));
                    } else if (i.kind == kind::rel_jump) {
                        w.u32(t32_b_w(pc_delta(t32_pc(here), to)));
                    } else {
                        w.u32(t32_bcond(cond, pc_delta(t32_pc(here), to)));
                    }
                    break;
                case form::cbz:
                    w.u16(t16_cbz(cbz_nonzero(i), i.reg, pc_delta(t32_pc(here), to)));
                    break;
                case form::call: {
                    auto bl = encode_bl(here, to, thumb, lands_thumb(i));
                    if (!bl) {
                        return std::unexpected {bl.error()};
                    }
                    // BL<c> keeps its condition; BLX imm is unconditional.
                    if (!thumb && *bl >> 28 == k_cond_al) {
                        *bl = (*bl & 0x0FFF'FFFFU) | (cond << 28);
                    }
                    w.u32(*bl);
                    break;
                }
                case form::load: {
                    const std::uintptr_t at = take_slot(pool_bytes(i));
                    w.u32(literal_load(i, here, at));
                    const auto literal =
                        literal_source.subspan(i.target - window.address, i.literal_size);
                    std::ranges::copy(literal,
                                      out.pool.begin() + static_cast<std::ptrdiff_t>(at - pool));
                    if (s.pic_add != 0) {
                        std::uint32_t v = 0;
                        for (const std::uint8_t byte : literal | std::views::reverse) {
                            v = (v << 8) | byte;
                        }
                        code_writer {out.pool.data() + (at - pool)}.u32(
                            v + static_cast<std::uint32_t>(s.pic_add));
                    }
                    break;
                }
                case form::adr_load: {
                    const std::uintptr_t at = take_slot(pool_bytes(i));
                    if (thumb) {
                        w.u32(t32_ldr_literal(
                            i.reg,
                            static_cast<std::uint32_t>(at - t32_literal_base(here))));
                    } else {
                        w.u32(a32_ldr_literal(cond,
                                              i.reg,
                                              static_cast<std::uint32_t>(at - a32_pc(here))));
                    }
                    code_writer {out.pool.data() + (at - pool)}.u32(
                        static_cast<std::uint32_t>(i.target));
                    break;
                }
                case form::far_jump:
                    far(here, far_to, i.address);
                    break;
                case form::cond_near:
                    if (is_cbz(i)) {
                        w.u16(t16_cbz(!cbz_nonzero(i), i.reg, k_t32_size - 2));
                    } else {
                        w.u16(t16_bcond(cond ^ 1U, k_t32_size - 2));
                    }
                    w.u32(t32_b_w(pc_delta(t32_pc(here + k_t16_size), to)));
                    back(here + k_t16_size, i.target);
                    break;
                case form::cond_far: {
                    const std::uintptr_t next =
                        here + size_of(form::cond_far, thumb, i.length, here);
                    if (!thumb) {
                        w.u32(a32_b(cond ^ 1U, pc_delta(a32_pc(here), next)));
                        far(here + k_a32_size, far_to, taken);
                    } else {
                        const std::int64_t skip = pc_delta(t32_pc(here), next);
                        w.u16(is_cbz(i) ? t16_cbz(!cbz_nonzero(i), i.reg, skip)
                                        : t16_bcond(cond ^ 1U, skip));
                        far(here + k_t16_size, far_to, taken);
                    }
                    break;
                }
                case form::call_far:
                case form::cond_call_far: {
                    const std::uintptr_t next = here + size_of(s.shape, thumb, i.length, here);
                    std::uintptr_t       at   = here;
                    if (s.shape == form::cond_call_far) {
                        w.u32(a32_b(cond ^ 1U, pc_delta(a32_pc(here), next)));
                        at += k_a32_size;
                        back(at, i.address);
                    }
                    // lr = the return address past the literal, in the caller's state. T32
                    // ADR.W adds a byte immediate to Align(pc, 4), so it can produce the odd
                    // value directly.
                    if (thumb) {
                        w.u32(t32_adr(
                            k_lr,
                            static_cast<std::uint32_t>((next | 1U) - t32_literal_base(at))));
                    } else {
                        w.u32(k_a32_add_lr);
                    }
                    // The call has not happened until LDR pc runs, so every part maps to it.
                    far(at + 4, far_to, i.address);
                    break;
                }
            }
        }
        out.map_count = static_cast<std::uint8_t>(insns.size());
        return out;
    }
} // namespace shng::detail::arm32
