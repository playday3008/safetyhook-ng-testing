#include "arch/arm32/breakpoint.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <expected>
#include <span>
#include <tuple>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "arch/arm32/jumps.hpp"
#include "arch/arm32/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::arm32 {
    namespace {
        using decode::kind;

        /// How the planner treats the hooked instruction.
        enum class shape : std::uint8_t {
            /// Copied, or rewritten by the relocator (literal loads, ADR).
            relocated,
            /// `BLX` register: copied, and the slot pinned.
            indirect_call,
            /// `BL`, `BLX` imm: emulated.
            call,
            /// `B` with condition AL.
            jump,
            /// `B<c>`, `CBZ`/`CBNZ`.
            cond,
        };

        constexpr std::uint32_t k_t_bit = 1;
        /// Padding that word-aligns a literal (T32) or the relocator's pool.
        constexpr std::size_t k_align_max = 3;
        /// `LDR.W lr` / `LDR lr` of a call, and its literal.
        constexpr std::size_t k_load_lr = 2 * k_a32_size;

        // Bounds per shape, way back included (encode_abs_jump at worst).
        // Relocated: the widest expansion, the gap relocate() leaves for the way back, the
        // pool's alignment and its widest slot.
        constexpr std::size_t k_relocated_max =
            k_max_insn_expansion + k_jump_back_max + k_align_max + 8;
        // Call: an A32 B<!c>, the lr load, the jump to the callee, the way back, the alignment
        // of the literal.
        constexpr std::size_t k_call_max =
            k_a32_size + k_load_lr + (2 * k_abs_jump_max) + k_align_max;
        // Jump: the jump, the way back.
        constexpr std::size_t k_jump_max = 2 * k_abs_jump_max;
        // Conditional: the inverse, the jump, the way back.
        constexpr std::size_t k_cond_max = k_a32_size + (2 * k_abs_jump_max);
        constexpr std::size_t k_slot_max =
            std::max({k_relocated_max, k_call_max, k_jump_max, k_cond_max});
        static_assert(k_slot_max <= std::tuple_size_v<decltype(breakpoint_plan::slot)>);

        /// A32 `LDR<c> rt, [pc, #+offset]` needs no more than this offset; the slot is far
        /// smaller.
        static_assert(k_slot_max < 4096);

        auto is_blx_register(const decode::insn &i) -> bool {
            if (!i.thumb) {
                return (i.raw & 0x0FFF'FFF0U) == 0x012F'FF30U;
            }
            return i.length == k_t16_size && (i.raw & 0xFF87U) == 0x4780U;
        }

        auto shape_of(const decode::insn &i) -> shape {
            switch (i.kind) {
                case kind::rel_call:
                    return shape::call;
                case kind::rel_jump:
                    return shape::jump;
                case kind::cond_jump:
                    return shape::cond;
                case kind::indirect_branch:
                    return is_blx_register(i) ? shape::indirect_call : shape::relocated;
                default:
                    return shape::relocated;
            }
        }

        auto is_cbz(const decode::insn &i) -> bool {
            return i.thumb && i.length == k_t16_size && (i.raw & 0xF500U) == 0xB100U;
        }

        /// Writes the slot of one plan and records its maps.
        class emitter {
          public:
            emitter(breakpoint_plan &p, std::uintptr_t base, bool thumb)
                : p_(&p),
                  base_(base),
                  thumb_(thumb) {}

            [[nodiscard]] auto here() const -> std::uintptr_t { return base_ + off_; }
            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

            void u16(std::uint32_t v) {
                for (std::size_t i = 0; i < k_t16_size; ++i) {
                    // Bounded by k_slot_max, checked against the slot array above.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off_++] = static_cast<std::uint8_t>(v >> (8 * i));
                }
            }

            void u32(std::uint32_t v) {
                u16(v);
                u16(v >> 16U);
            }

            /// Overwrites the word at `off`.
            void patch(std::size_t off, std::uint32_t v) {
                for (std::size_t i = 0; i < k_a32_size; ++i) {
                    // Bounded as in u16().
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off + i] = static_cast<std::uint8_t>(v >> (8 * i));
                }
            }

            void bytes(std::span<const std::uint8_t> b) {
                for (const std::uint8_t byte : b) {
                    // Bounded as in u16().
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off_++] = byte;
                }
            }

            /// Never-executed filler up to offset `to`: T16 `NOP`s, or zero bytes for A32.
            void fill_to(std::size_t to) {
                while (off_ < to) {
                    if (thumb_ && to - off_ >= k_t16_size) {
                        u16(k_nop_t16);
                    } else {
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                        p_->slot[off_++] = 0;
                    }
                }
            }

            /// A thread stopped at slot address `from` resumes at `to`.
            void back(std::uintptr_t from, std::uintptr_t to) {
                // At most five maps per slot (three for a relocated instruction, two for the
                // way back), below the array's size.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                p_->back_maps[p_->back_count++] = threads::ip_map {.from = from, .to = to};
            }

            /// Never-executed filler up to the next word boundary.
            void align_word() {
                fill_to(off_ + ((k_a32_size - (here() % k_a32_size)) % k_a32_size));
            }

            /// Size of jump() to `to` (bit 0 the destination's state) placed `ahead` bytes on.
            [[nodiscard]] auto jump_size(std::uintptr_t to, std::size_t ahead) const
                -> std::size_t {
                if (direct(here() + ahead, to)) {
                    return k_a32_size;
                }
                return abs_jump_size(here() + ahead, thumb_);
            }

            /// To `to`, whose bit 0 is the destination's state: `B`/`B.W` when that is the
            /// slot's state and in reach, else `LDR pc` from a literal, which interworks. Each
            /// instruction that runs is mapped to `back_to`.
            void jump(std::uintptr_t to, std::uintptr_t back_to) {
                back(here(), back_to);
                if (direct(here(), to)) {
                    // direct() checked the reach.
                    u32(*encode_b(here(), to & ~std::uintptr_t {1}, thumb_));
                    return;
                }
                const abs_jump j = encode_abs_jump(here(), to, thumb_);
                if (j.size == k_abs_jump_max) {
                    // After the NOP that word-aligns the literal.
                    back(here() + k_t16_size, back_to);
                }
                bytes(std::span {j.bytes}.first(j.size));
            }

          private:
            [[nodiscard]] auto direct(std::uintptr_t from, std::uintptr_t to) const -> bool {
                const bool to_thumb = (to & k_t_bit) != 0;
                return to_thumb == thumb_ &&
                       encode_b(from, to & ~std::uintptr_t {1}, thumb_).has_value();
            }

            breakpoint_plan *p_;
            std::uintptr_t   base_;
            bool             thumb_;
            std::size_t      off_ {};
        };

        /// The relocated copy of `i` at `dest`.
        auto relocate_one(const decode::insn           &i,
                          std::uintptr_t                dest,
                          std::span<const std::uint8_t> literal_source)
            -> std::expected<relocated, error> {
            return relocate(std::span {&i, 1}, dest, literal_source);
        }

        /// The emulated call: lr loaded with the original return address, in the caller's
        /// state, then the callee. Writes only lr, which the call writes anyway. Every
        /// instruction maps back to the call, which re-runs it: lr is rewritten with the same
        /// value, and a call whose condition fails falls through either way. No literal lies on
        /// the path a failed condition falls through: there `LDR pc` would be followed by its
        /// literal, executed as an instruction, so a conditional call that needs it is the
        /// unconditional sequence behind `B<!c>`.
        void emit_call(emitter &e, const breakpoint_plan &p, const decode::insn &i, bool thumb) {
            const std::uintptr_t state = thumb ? k_t_bit : 0;
            const std::uintptr_t code  = i.target & ~std::uintptr_t {1};
            // A32 calls may be conditional; T32 calls never are outside an IT block.
            const bool cond = !thumb && i.cond != k_cond_al;
            // `LDR<c> lr; B<c> callee` when B reaches the callee from after the load.
            const bool direct = cond && (i.target & k_t_bit) == 0 &&
                                fits_b_a32(e.here() + k_a32_size, code);
            if (cond && !direct) {
                // Over the lr load and the jump to the callee; its pc reads 8 ahead, where the
                // jump starts.
                const std::size_t jump = e.jump_size(i.target, 2 * k_a32_size);
                e.back(e.here(), i.address);
                e.u32(a32_b(i.cond ^ 1U, static_cast<std::int64_t>(jump)));
            }
            const std::uint32_t load_cond = direct ? i.cond : k_cond_al;
            e.back(e.here(), i.address);
            const std::size_t    load    = e.offset();
            const std::uintptr_t load_at = e.here();
            e.u32(0);
            if (direct) {
                e.back(e.here(), i.address);
                e.u32(a32_b(i.cond, pc_delta(a32_pc(e.here()), code)));
            } else {
                e.jump(i.target, i.address);
            }
            e.jump(p.resume | state, p.resume);
            e.align_word();
            const std::uintptr_t literal = e.here();
            e.u32(static_cast<std::uint32_t>(p.resume | state));
            if (thumb) {
                const auto offset = static_cast<std::uint32_t>(literal - t32_literal_base(load_at));
                e.patch(load, t32_ldr_literal(k_lr, offset));
            } else {
                const auto offset = static_cast<std::uint32_t>(literal - a32_pc(load_at));
                e.patch(load, a32_ldr_literal(load_cond, k_lr, offset));
            }
        }

        /// A conditional branch, re-encoded to its original target: directly when its own
        /// form reaches, else its inverse over a jump there.
        void emit_cond(emitter &e, const decode::insn &i, bool thumb) {
            const std::uintptr_t to = i.target;
            e.back(e.here(), i.address);
            if (!thumb) {
                if (fits_b_a32(e.here(), to)) {
                    e.u32(a32_b(i.cond, pc_delta(a32_pc(e.here()), to)));
                } else {
                    // B<!c> over the jump, so a failed condition never runs into its literal.
                    // Its pc reads 8 ahead, 4 past the jump's start.
                    const std::size_t jump = e.jump_size(to, k_a32_size);
                    e.u32(a32_b(i.cond ^ 1U, static_cast<std::int64_t>(jump - k_a32_size)));
                    e.jump(to, to);
                }
                return;
            }
            if (!is_cbz(i) && fits_bcond_t32(e.here(), to)) {
                e.u32(t32_bcond(i.cond, pc_delta(t32_pc(e.here()), to)));
                return;
            }
            // The inverse skips the jump that follows it; its pc reads 4 ahead.
            const std::uintptr_t inverse = e.here();
            const std::size_t    skip    = e.jump_size(to | k_t_bit, k_t16_size);
            const auto           delta   = static_cast<std::int64_t>(k_t16_size + skip) -
                                           static_cast<std::int64_t>(t32_pc(inverse) - inverse);
            if (is_cbz(i)) {
                const bool nonzero = (i.raw & 0x0800U) != 0;
                e.u16(t16_cbz(!nonzero, i.reg, delta));
            } else {
                e.u16(t16_bcond(i.cond ^ 1U, delta));
            }
            e.jump(to | k_t_bit, to);
        }
    } // namespace

    auto analyze_breakpoint(const decode::insn &i, std::span<const std::uint8_t> literal_source)
        -> std::expected<breakpoint_analysis, error> {
        const std::uintptr_t state = i.thumb ? k_t_bit : 0;
        if ((!i.thumb && i.address % k_a32_size != 0) || i.address % k_t16_size != 0) {
            return make_error(errc::invalid_argument, i.address | state);
        }
        // An IT changes how the instructions after it execute, which a copy cannot; and the
        // decoder could not say what an unsupported instruction reads.
        if (i.it_mask != 0 || i.kind == kind::unsupported) {
            return make_error(errc::unsupported_instruction, i.address | state);
        }
        const shape s = shape_of(i);
        if (s == shape::relocated || s == shape::indirect_call) {
            // Whatever the relocator refuses, it refuses wherever the copy goes.
            if (auto r = relocate_one(i, i.address, literal_source); !r) {
                return std::unexpected {r.error()};
            }
        }
        breakpoint_analysis out {
            .target     = i.address | state,
            .insn       = i,
            .trap_size  = i.thumb ? k_t16_size : k_a32_size,
            .slot_range = alloc::anywhere,
            .slot_size  = k_slot_max,
        };
        // Within B (A32, +/-32 MiB) or B.W (T32, +/-16 MiB) reach of the way back and of a
        // branch's or call's target, nothing needs an LDR pc. The margin covers the slot's own
        // size and the pc offset.
        constexpr std::uintptr_t k_mib  = 0x10'0000;
        const std::uintptr_t     reach  = ((i.thumb ? 16 : 32) * k_mib) - k_slot_max - 8;
        const std::uintptr_t     resume = i.address + i.length;
        alloc::near_range        prefer = alloc::range_around(i.address, resume, reach);
        if (s == shape::call || s == shape::jump || s == shape::cond) {
            const std::uintptr_t to = i.target & ~std::uintptr_t {1};
            const auto           t  = alloc::range_around(to, to, reach);
            prefer.lo               = std::max(prefer.lo, t.lo);
            prefer.hi               = std::min(prefer.hi, t.hi);
        }
        out.preferred_range = prefer.lo < prefer.hi ? prefer : alloc::near_range {};
        return out;
    }

    auto plan_breakpoint(const breakpoint_analysis    &a,
                         const alloc::allocation      &slot,
                         std::span<const std::uint8_t> literal_source)
        -> std::expected<breakpoint_plan, error> {
        const decode::insn  &i     = a.insn;
        const bool           thumb = i.thumb;
        const std::uintptr_t state = thumb ? k_t_bit : 0;
        if (a.target == 0 || i.length == 0 || slot.exec == 0 ||
            slot.exec % (thumb ? k_t16_size : k_a32_size) != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        if (slot.size < k_slot_max) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        breakpoint_plan p {};
        p.trap_address = i.address;
        p.trap_size    = a.trap_size;
        // The 16-bit trap over a Thumb instruction's first halfword, so a 32-bit one keeps its
        // second halfword and the trap is one aligned store.
        const std::uint32_t trap = thumb ? k_trap_t16 : k_trap_a32;
        for (std::size_t n = 0; n < p.trap_size; ++n) {
            // Bounded by the 4-byte arrays.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.trap[n]     = static_cast<std::uint8_t>(trap >> (8 * n));
            p.original[n] = i.bytes[n];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        p.resume     = i.address + i.length;
        p.slot_entry = slot.exec | state;

        emitter e {p, slot.exec, thumb};
        switch (shape_of(i)) {
            case shape::call:
                emit_call(e, p, i, thumb);
                p.slot_size = e.offset();
                return p;
            case shape::jump:
                e.jump(i.target | state, i.target);
                break;
            case shape::cond:
                emit_cond(e, i, thumb);
                break;
            case shape::indirect_call:
            case shape::relocated: {
                const auto rel = relocate_one(i, slot.exec, literal_source);
                if (!rel) {
                    return std::unexpected {rel.error()};
                }
                e.bytes(std::span {rel->code}.first(rel->size));
                for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
                    e.back(m.from, m.to);
                }
                // Its return address is the slot's.
                p.slot_pinned = shape_of(i) == shape::indirect_call;
                // The way back goes in the gap relocate() left before the pool.
                e.jump(p.resume | state, p.resume);
                if (rel->pool_size != 0) {
                    e.fill_to(rel->pool_offset);
                    e.bytes(std::span {rel->pool}.first(rel->pool_size));
                }
                p.slot_size = e.offset();
                return p;
            }
        }
        // The way back, emitted even after an instruction that never falls through.
        e.jump(p.resume | state, p.resume);
        p.slot_size = e.offset();
        return p;
    }
} // namespace shng::detail::arm32
