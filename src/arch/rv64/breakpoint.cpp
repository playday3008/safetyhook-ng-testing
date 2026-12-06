#include "arch/rv64/breakpoint.hpp"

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

#include "arch/rv64/jumps.hpp"
#include "arch/rv64/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::rv64 {
    namespace {
        using decode::kind;

        /// How the planner treats the hooked instruction.
        enum class shape : std::uint8_t {
            /// Copied, or rewritten by the relocator (AUIPC).
            relocated,
            /// JALR and C.JALR with a link: copied, and the slot pinned.
            indirect_call,
            /// JAL with a link: emulated.
            call,
            /// JAL x0 and C.J.
            jump,
            /// BEQ..BGEU, C.BEQZ/C.BNEZ.
            cond,
        };

        // Bounds per shape, way back included. A trap is at most 14 bytes of padding and the
        // trap itself.
        constexpr std::size_t k_trap_max = (k_return_trap_align - 2) + k_return_trap_size;
        // Relocated: the relocator's widest single instruction that is not a branch, AUIPC
        // through a literal (12 bytes, up to 6 of padding, the literal), then the way back.
        constexpr std::size_t k_relocated_max = (3 * k_insn_size) + 6 + 8 + k_trap_max;
        // Call: AUIPC and LD, a trap to the callee, up to 4 bytes of padding, the literal.
        constexpr std::size_t k_call_max = (2 * k_insn_size) + k_trap_max + 4 + 8;
        // Jump: a trap, then the way back.
        constexpr std::size_t k_jump_max = 2 * k_trap_max;
        // Conditional: the inverse, a trap, the way back.
        constexpr std::size_t k_cond_max = k_insn_size + (2 * k_trap_max);
        constexpr std::size_t k_slot_max =
            std::max({k_relocated_max, k_call_max, k_jump_max, k_cond_max});
        static_assert(k_slot_max <= std::tuple_size_v<decltype(breakpoint_plan::slot)>);

        auto shape_of(const decode::insn &i) -> shape {
            switch (i.kind) {
                case kind::rel_call:
                    return shape::call;
                case kind::rel_jump:
                    return shape::jump;
                case kind::cond_jump:
                    return shape::cond;
                case kind::indirect_branch:
                    // `reg` is the link register: x0 for JALR x0 and C.JR, x1 for C.JALR.
                    return i.reg != k_x0 ? shape::indirect_call : shape::relocated;
                default:
                    return shape::relocated;
            }
        }

        /// A conditional branch as its 32-bit fields; C.BEQZ/C.BNEZ become BEQ/BNE rs1', x0.
        struct cond_fields {
            std::uint32_t funct3;
            std::uint32_t rs1;
            std::uint32_t rs2;
        };

        auto fields_of(const decode::insn &i) -> cond_fields {
            if (i.length == k_c_insn_size) {
                // C.BEQZ is funct3 110, C.BNEZ 111.
                return {.funct3 = (i.raw >> 13) & 1U, .rs1 = i.reg, .rs2 = 0};
            }
            return {.funct3 = (i.raw >> 12) & 7U,
                    .rs1    = (i.raw >> 15) & 0x1FU,
                    .rs2    = (i.raw >> 20) & 0x1FU};
        }

        /// Writes the slot of one plan and records its maps.
        class emitter {
          public:
            emitter(breakpoint_plan &p, std::uintptr_t base) : p_(&p), base_(base) {}

            [[nodiscard]] auto here() const -> std::uintptr_t { return base_ + off_; }
            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

            void u16(std::uint32_t v) {
                for (std::size_t i = 0; i < 2; ++i) {
                    // Bounded by k_slot_max, checked against the slot array above.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    p_->slot[off_++] = static_cast<std::uint8_t>(v >> (8 * i));
                }
            }

            void u32(std::uint32_t v) {
                u16(v);
                u16(v >> 16U);
            }

            void u64(std::uintptr_t v) {
                const auto wide = static_cast<std::uint64_t>(v);
                u32(static_cast<std::uint32_t>(wide));
                u32(static_cast<std::uint32_t>(wide >> 32U));
            }

            /// Overwrites the word at `off`.
            void patch(std::size_t off, std::uint32_t v) {
                for (std::size_t i = 0; i < k_insn_size; ++i) {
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

            /// A thread stopped at slot address `from` resumes at `to`.
            void back(std::uintptr_t from, std::uintptr_t to) {
                // At most eleven maps per slot (a conditional branch: itself, a padded trap
                // and a padded way back), below the array's size.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                p_->back_maps[p_->back_count++] = threads::ip_map {.from = from, .to = to};
            }

            /// NOPs up to a multiple of `align`, a C.NOP for an odd halfword (which only follows
            /// a compressed copy, so the C extension is there). When `to` is not 0 the padding
            /// runs, and each instruction of it is mapped there; otherwise it never runs.
            void pad(std::size_t align, std::uintptr_t to) {
                while (here() % align != 0) {
                    if (to != 0) {
                        back(here(), to);
                    }
                    if (here() % k_insn_size != 0 || (align - (here() % align)) < k_insn_size) {
                        u16(k_c_nop);
                    } else {
                        u32(k_nop);
                    }
                }
            }

            /// A trap whose handler continues at `to`, 16-aligned after padding that runs into
            /// it, all mapped there; returns the trap's address.
            auto trap(std::uintptr_t to) -> std::uintptr_t {
                pad(k_return_trap_align, to);
                const std::uintptr_t at = here();
                back(at, to);
                u32(k_ebreak);
                u32(k_return_marker);
                u64(to);
                return at;
            }

            /// `JAL x0, to` when it reaches, else a trap. Returns the trap's address, or 0 for
            /// the JAL.
            auto branch(std::uintptr_t to) -> std::uintptr_t {
                if (fits_jal(here(), to)) {
                    back(here(), to);
                    u32(jal(k_x0, pc_delta(here(), to)));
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

    auto analyze_breakpoint(const decode::insn &i, const decode::insn *next)
        -> std::expected<breakpoint_analysis, error> {
        if (i.address % k_c_insn_size != 0 ||
            (i.length != k_insn_size && i.length != k_c_insn_size)) {
            return make_error(errc::invalid_argument, i.address);
        }
        const shape s = shape_of(i);
        if (s == shape::relocated || s == shape::indirect_call) {
            // Whatever the relocator refuses, it refuses wherever the copy goes: an AUIPC whose
            // partner after it addresses the hooked instruction (which then holds the trap),
            // or an instruction kind it does not know. The plan relocates again without
            // `next`, which only this check needs.
            if (auto r = relocate(std::span {&i, 1}, next, i.address, k_x0); !r) {
                return std::unexpected {r.error()};
            }
        }
        breakpoint_analysis out {
            .target     = i.address,
            .insn       = i,
            .trap_size  = i.length,
            .slot_range = alloc::anywhere,
            .slot_size  = k_slot_max,
        };
        // Within JAL reach of the way back and of a branch's target nothing needs a trap. The
        // margin covers the slot's own size.
        const std::uintptr_t reach  = k_jal_reach - k_slot_max;
        const std::uintptr_t resume = i.address + i.length;
        alloc::near_range    prefer = alloc::range_around(i.address, resume, reach);
        if (s == shape::call || s == shape::jump || s == shape::cond) {
            const auto t = alloc::range_around(i.target, i.target, reach);
            prefer.lo    = std::max(prefer.lo, t.lo);
            prefer.hi    = std::min(prefer.hi, t.hi);
        }
        out.preferred_range = prefer.lo < prefer.hi ? prefer : alloc::near_range {};
        return out;
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        const decode::insn &i = a.insn;
        // A 32-bit instruction's slot is all 32-bit code, which a core without the C extension
        // runs only 4-byte aligned; a compressed copy proves the extension is there.
        const std::size_t align = i.length == k_insn_size ? k_insn_size : k_c_insn_size;
        if (a.target == 0 || (i.length != k_insn_size && i.length != k_c_insn_size) ||
            slot.exec == 0 || slot.exec % align != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        if (slot.size < k_slot_max) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        breakpoint_plan p {};
        p.trap_address = a.target;
        p.trap_size    = i.length;
        // C.EBREAK over a compressed instruction, so the trap never covers the next one.
        const std::uint32_t trap = i.length == k_c_insn_size ? k_c_ebreak : k_ebreak;
        for (std::size_t n = 0; n < i.length; ++n) {
            // Bounded by the 4-byte arrays.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.trap[n]     = static_cast<std::uint8_t>(trap >> (8 * n));
            p.original[n] = static_cast<std::uint8_t>(i.raw >> (8 * n));
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        p.resume     = a.target + i.length;
        p.slot_entry = slot.exec;

        emitter e {p, slot.exec};
        switch (shape_of(i)) {
            case shape::call: {
                // rd from a literal: the link the JAL would have left. Then to the callee,
                // which returns to the original code. Both instructions write only rd, which
                // the JAL writes anyway; a thread stopped after them is exactly at the callee's
                // entry after the JAL. The literal goes last, after the JAL or the trap.
                const std::uint32_t rd = i.reg;
                e.back(e.here(), a.target);
                e.u32(auipc(rd, 0));
                e.back(e.here(), a.target);
                const std::size_t load = e.offset();
                e.u32(0);
                p.branch_trap   = e.branch(i.target);
                p.branch_target = p.branch_trap != 0 ? i.target : 0;
                e.pad(8, 0);
                // From the AUIPC at the slot's start; at most k_call_max, so it fits imm12.
                e.patch(load, ld(rd, rd, static_cast<std::int32_t>(e.offset())));
                e.u64(p.resume);
                // Nothing falls through: the callee returns past the target.
                p.slot_size = e.offset();
                return p;
            }
            case shape::jump:
                p.branch_trap   = e.branch(i.target);
                p.branch_target = p.branch_trap != 0 ? i.target : 0;
                break;
            case shape::cond: {
                const cond_fields f = fields_of(i);
                e.back(e.here(), a.target);
                if (fits_branch(e.here(), i.target)) {
                    e.u32(branch(f.funct3, f.rs1, f.rs2, pc_delta(e.here(), i.target)));
                } else if (fits_jal(e.here() + k_insn_size, i.target)) {
                    // Over the JAL.
                    e.u32(branch(f.funct3 ^ 1U, f.rs1, f.rs2, 2 * k_insn_size));
                    e.branch(i.target);
                } else {
                    // Over the padding and the trap.
                    const std::size_t    at      = e.offset();
                    const std::uintptr_t start   = e.here() + k_insn_size;
                    const std::uintptr_t trap_at = (start + k_return_trap_align - 1) &
                                                   ~(k_return_trap_align - 1);
                    const auto           skip =
                        static_cast<std::int64_t>(trap_at + k_return_trap_size - e.here());
                    e.u32(0);
                    p.branch_trap   = e.trap(i.target);
                    p.branch_target = i.target;
                    e.patch(at, branch(f.funct3 ^ 1U, f.rs1, f.rs2, skip));
                }
                break;
            }
            case shape::indirect_call:
            case shape::relocated: {
                const auto rel = relocate(std::span {&i, 1}, nullptr, slot.exec, k_x0);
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
        p.return_trap = e.branch(p.resume);
        p.slot_size   = e.offset();
        return p;
    }
} // namespace shng::detail::rv64
