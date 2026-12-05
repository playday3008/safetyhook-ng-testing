#include "arch/arm64/breakpoint.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <expected>
#include <span>
#include <tuple>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "arch/arm64/jumps.hpp"
#include "arch/arm64/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::arm64 {
    namespace {
        using decode::kind;

        /// How the planner treats the hooked instruction.
        enum class shape : std::uint8_t {
            /// Copied, or rewritten by the relocator (ADR, ADRP, literal loads).
            relocated,
            /// `BLR` and its PAC forms: copied, and the slot pinned.
            indirect_call,
            /// `BL`: emulated.
            call,
            /// `B`, and `B.cond` with AL or NV, which always branch.
            jump,
            /// B.cond, BC.cond, CBZ/CBNZ, TBZ/TBNZ.
            cond,
        };

        // Bounds per shape, way back included (a return trap at worst).
        // Relocated: the relocator's widest single instruction (20 bytes).
        constexpr std::size_t k_relocated_max =
            (k_max_reloc / k_max_reloc_insns) + k_return_trap_size;
        // Call: LDR x30, then a trap, then the literal.
        constexpr std::size_t k_call_max = k_insn_size + k_return_trap_size + 8;
        // Jump: a trap, then the way back.
        constexpr std::size_t k_jump_max = 2 * k_return_trap_size;
        // Conditional: the inverse, a trap, the way back.
        constexpr std::size_t k_cond_max = k_insn_size + (2 * k_return_trap_size);
        constexpr std::size_t k_slot_max =
            std::max({k_relocated_max, k_call_max, k_jump_max, k_cond_max});
        static_assert(k_slot_max <= std::tuple_size_v<decltype(breakpoint_plan::slot)>);

        // LDR (literal) of an X register: opc 01, V 0.
        constexpr std::uint32_t k_ldr_x_literal = 0x5800'0000U;
        constexpr std::uint32_t k_x30           = 30;

        // B.cond/BC.cond and CBZ/CBNZ keep imm19 at bits 23:5, TBZ/TBNZ imm14 at bits 18:5.
        constexpr std::uint32_t k_imm19_mask = 0x7FFFFU << 5U;
        constexpr std::uint32_t k_imm14_mask = 0x3FFFU << 5U;
        // CBZ<->CBNZ, TBZ<->TBNZ.
        constexpr std::uint32_t k_cb_tb_op = 1U << 24U;

        auto is_bcond(std::uint32_t w) -> bool {
            return (w & 0xFF00'0000U) == 0x5400'0000U;
        }

        auto is_tb(std::uint32_t w) -> bool {
            return (w & 0x7E00'0000U) == 0x3600'0000U;
        }

        /// BLR, BLRAA, BLRAB, BLRAAZ, BLRABZ (as the decoder sorts them).
        auto is_indirect_call(std::uint32_t w) -> bool {
            return (w & 0xFFFF'FC1FU) == 0xD63F'0000U || (w & 0xFEFF'F800U) == 0xD63F'0800U;
        }

        auto shape_of(const decode::insn &i) -> shape {
            switch (i.kind) {
                case kind::rel_call:
                    return shape::call;
                case kind::rel_jump:
                    return shape::jump;
                case kind::cond_jump:
                    // AL and NV (cond 111x) always branch; BC.cond keeps the same field.
                    return is_bcond(i.raw) && (i.raw & 0xEU) == 0xEU ? shape::jump : shape::cond;
                case kind::indirect_branch:
                    return is_indirect_call(i.raw) ? shape::indirect_call : shape::relocated;
                default:
                    return shape::relocated;
            }
        }

        /// Whether the conditional branch `w`'s own field reaches `to` from `from`.
        auto cond_reaches(std::uint32_t w, std::uintptr_t from, std::uintptr_t to) -> bool {
            return is_tb(w) ? fits_imm14(from, to) : fits_imm19(from, to);
        }

        /// `w` with its displacement replaced by the one from `from` to `to`, which fits.
        auto rebranch(std::uint32_t w, std::uintptr_t from, std::uintptr_t to) -> std::uint32_t {
            if (is_tb(w)) {
                return (w & ~k_imm14_mask) | (imm_field(from, to, 14) << 5U);
            }
            return (w & ~k_imm19_mask) | (imm_field(from, to, 19) << 5U);
        }

        /// The inverse of conditional branch `w`, branching `words` instructions ahead.
        /// B.cond flips the condition's low bit (BC.cond keeps its bit 4); CBZ/TBZ flip to
        /// CBNZ/TBNZ and back.
        auto inverted(std::uint32_t w, std::uint32_t words) -> std::uint32_t {
            if (is_bcond(w)) {
                return ((w & ~k_imm19_mask) ^ 1U) | (words << 5U);
            }
            if (is_tb(w)) {
                return ((w & ~k_imm14_mask) ^ k_cb_tb_op) | (words << 5U);
            }
            return ((w & ~k_imm19_mask) ^ k_cb_tb_op) | (words << 5U);
        }

        /// Writes the slot of one plan, word by word, and records its maps.
        class emitter {
          public:
            emitter(breakpoint_plan &p, std::uintptr_t base) : p_(&p), base_(base) {}

            [[nodiscard]] auto here() const -> std::uintptr_t { return base_ + off_; }
            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

            void word(std::uint32_t w) {
                for (std::size_t i = 0; i < k_insn_size; ++i) {
                    // Bounded by k_slot_max, checked against the slot array above.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off_++] = static_cast<std::uint8_t>(w >> (8 * i));
                }
            }

            void quad(std::uintptr_t v) {
                const auto wide = static_cast<std::uint64_t>(v);
                word(static_cast<std::uint32_t>(wide));
                word(static_cast<std::uint32_t>(wide >> 32U));
            }

            void bytes(std::span<const std::uint8_t> b) {
                for (const std::uint8_t byte : b) {
                    // Bounded as in word().
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off_++] = byte;
                }
            }

            /// A thread stopped at slot address `from` resumes at `to`.
            void back(std::uintptr_t from, std::uintptr_t to) {
                // At most four maps per slot (relocate.hpp: three per instruction, then the
                // way back), far below the array's size.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                p_->back_maps[p_->back_count++] = threads::ip_map {.from = from, .to = to};
            }

            /// A trap whose handler continues at `to`, mapped there; returns its address.
            auto trap(std::uintptr_t to) -> std::uintptr_t {
                const std::uintptr_t at = here();
                back(at, to);
                word(brk(k_return_imm));
                word(k_return_marker);
                quad(to);
                return at;
            }

            /// A branch to `to`: `B` when it reaches, else a trap. Returns the trap's address,
            /// or 0 for `B`.
            auto branch(std::uintptr_t to) -> std::uintptr_t {
                if (const auto b = encode_b(here(), to)) {
                    back(here(), to);
                    word(*b);
                    return 0;
                }
                return trap(to);
            }

          private:
            breakpoint_plan *p_;
            std::uintptr_t   base_;
            std::size_t      off_ {};
        };
    } // namespace

    auto analyze_breakpoint(const decode::insn &i) -> std::expected<breakpoint_analysis, error> {
        if (i.address % k_insn_size != 0 || i.length != k_insn_size) {
            return make_error(errc::invalid_argument, i.address);
        }
        if (i.kind == kind::unsupported) {
            return make_error(errc::unsupported_instruction, i.address);
        }
        breakpoint_analysis out {
            .target     = i.address,
            .insn       = i,
            .trap_size  = k_insn_size,
            .slot_range = alloc::anywhere,
            .slot_size  = k_slot_max,
        };
        if (i.kind == kind::pc_rel_load && i.simd_literal) {
            // Only LDR (literal) itself reaches the literal without x17.
            const std::uintptr_t reach = (std::uintptr_t {1} << 20U) - k_slot_max;
            out.slot_range             = alloc::range_around(i.target, i.target, reach);
            if (out.slot_range.lo >= out.slot_range.hi) {
                return make_error(errc::ip_relative_out_of_range, i.address);
            }
        }
        // Within B reach of the way back and of a branch's target nothing needs a trap. The
        // margin covers the slot's own size.
        const std::uintptr_t reach   = k_b26_reach - k_slot_max;
        const std::uintptr_t resume  = i.address + k_insn_size;
        alloc::near_range    prefer  = alloc::range_around(i.address, resume, reach);
        const bool           branchy = i.kind == kind::rel_jump || i.kind == kind::rel_call ||
                                       i.kind == kind::cond_jump;
        if (branchy) {
            const auto t = alloc::range_around(i.target, i.target, reach);
            prefer.lo    = std::max(prefer.lo, t.lo);
            prefer.hi    = std::min(prefer.hi, t.hi);
        }
        prefer.lo           = std::max(prefer.lo, out.slot_range.lo);
        prefer.hi           = std::min(prefer.hi, out.slot_range.hi);
        out.preferred_range = prefer.lo < prefer.hi ? prefer : alloc::near_range {};
        return out;
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        const decode::insn &i = a.insn;
        if (a.target == 0 || i.length != k_insn_size || slot.exec == 0 ||
            slot.exec % k_insn_size != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        if (slot.size < k_slot_max) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        breakpoint_plan p {};
        p.trap_address           = a.target;
        p.trap_size              = k_insn_size;
        const std::uint32_t trap = brk(k_trap_imm);
        for (std::size_t n = 0; n < k_insn_size; ++n) {
            // Bounded by the 4-byte arrays.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.trap[n]     = static_cast<std::uint8_t>(trap >> (8 * n));
            p.original[n] = static_cast<std::uint8_t>(i.raw >> (8 * n));
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        p.resume     = a.target + k_insn_size;
        p.slot_entry = slot.exec;

        emitter e {p, slot.exec};
        switch (shape_of(i)) {
            case shape::call: {
                // LDR x30, literal: the return address the BL would have left. Then to the
                // callee, which returns to the original code. The literal goes last, after a
                // B or after a trap.
                e.back(e.here(), a.target);
                const std::size_t load = e.offset();
                e.word(0);
                p.branch_trap    = e.branch(i.target);
                p.branch_target  = p.branch_trap != 0 ? i.target : 0;
                const auto words = static_cast<std::uint32_t>((e.offset() - load) / k_insn_size);
                const std::uint32_t ldr = k_ldr_x_literal | (words << 5U) | k_x30;
                for (std::size_t n = 0; n < k_insn_size; ++n) {
                    // Bounded as in emitter::word().
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p.slot[load + n] = static_cast<std::uint8_t>(ldr >> (8 * n));
                }
                e.quad(p.resume);
                // Nothing falls through: the callee returns past the target.
                p.slot_size = e.offset();
                return p;
            }
            case shape::jump:
                p.branch_trap   = e.branch(i.target);
                p.branch_target = p.branch_trap != 0 ? i.target : 0;
                break;
            case shape::cond:
                e.back(e.here(), a.target);
                if (cond_reaches(i.raw, e.here(), i.target)) {
                    e.word(rebranch(i.raw, e.here(), i.target));
                } else if (fits_b26(e.here() + k_insn_size, i.target)) {
                    // Over the B.
                    e.word(inverted(i.raw, 2));
                    e.branch(i.target);
                } else {
                    // Over the trap.
                    e.word(inverted(i.raw, 1 + (k_return_trap_size / k_insn_size)));
                    p.branch_trap   = e.trap(i.target);
                    p.branch_target = i.target;
                }
                break;
            case shape::indirect_call:
            case shape::relocated: {
                const auto rel = relocate(std::span {&i, 1}, slot.exec, false);
                if (!rel) {
                    return std::unexpected {rel.error()};
                }
                e.bytes(std::span {rel->code}.first(rel->size));
                for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
                    e.back(m.from, m.to);
                }
                // Its return address is the slot's.
                p.slot_pinned = shape_of(i) == shape::indirect_call;
                break;
            }
        }
        // The way back, emitted even after an instruction that never falls through.
        const std::uintptr_t way_back = e.branch(p.resume);
        p.return_trap                 = way_back;
        p.slot_size                   = e.offset();
        return p;
    }
} // namespace shng::detail::arm64
