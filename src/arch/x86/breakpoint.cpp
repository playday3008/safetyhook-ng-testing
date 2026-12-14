#include "arch/x86/breakpoint.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/detail/engine.hpp>
#include <shng/error.hpp>
#include <shng/os.hpp>

#include "arch/x86/jumps.hpp"
#include "arch/x86/relocate.hpp"
#include "decode/decoder.hpp"
#include "engine/breakpoint_registry.hpp"
#include "engine/readable.hpp"

namespace shng::detail::x86 {
    namespace {
        using decode::kind;

        /// The longest x86 instruction.
        constexpr std::size_t k_max_insn = 15;
        /// Widest relocation of one branch (x64 call or jcc through an absolute jump).
        constexpr std::size_t k_max_branch_reloc = 16;
#ifdef SHNG_ARCH_X64
        constexpr std::size_t k_jump_back_max = k_abs_size;
#else
        constexpr std::size_t k_jump_back_max = k_rel32_size;
#endif

        /// `PUSH imm32` (x86) or `PUSH qword [rip + disp32]` (x64): the return address of an
        /// emulated call, pushed by one instruction that touches no register and no flag.
#ifdef SHNG_ARCH_X64
        constexpr std::size_t k_push_size = 6;
#else
        constexpr std::size_t k_push_size = 5;
#endif
        constexpr std::uint8_t k_call_rel32 = 0xE8;

        /// How the instruction transfers control while leaving a return address.
        enum class call_form : std::uint8_t {
            /// Not a call.
            none,
            /// `E8 rel32` with no prefix: emulated in the slot.
            relative,
            /// Any other call (through a register or memory, far, or prefixed): copied, so its
            /// return address is the slot's.
            other,
        };

        auto call_form_of(const decode::insn &i) -> call_form {
            const auto bytes = std::span {i.bytes}.first(i.length);
            if (i.kind == kind::rel_call) {
                return bytes.size() == k_rel32_size && bytes.front() == k_call_rel32
                           ? call_form::relative
                           : call_form::other;
            }
            std::size_t at        = 0;
            const auto  is_prefix = [](std::uint8_t b) -> bool {
                switch (b) {
                    case 0x26:
                    case 0x2E:
                    case 0x36:
                    case 0x3E:
                    case 0x64:
                    case 0x65:
                    case 0x66:
                    case 0x67:
                    case 0xF0:
                    case 0xF2:
                    case 0xF3:
                        return true;
                    default:
                        return false;
                }
            };
            // Index bounded by the loop conditions.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            while (at < bytes.size() && is_prefix(bytes[at])) {
                ++at;
            }
#ifdef SHNG_ARCH_X64
            // REX.
            if (at < bytes.size() && (static_cast<unsigned>(bytes[at]) & 0xF0U) == 0x40U) {
                ++at;
            }
#else
            // CALL ptr16:32.
            if (at < bytes.size() && bytes[at] == 0x9A) {
                return call_form::other;
            }
#endif
            // FF /2 is CALL r/m, FF /3 is CALL m16:32.
            if (at + 1 < bytes.size() && bytes[at] == 0xFF) {
                const unsigned op = (static_cast<unsigned>(bytes[at + 1]) >> 3U) & 7U;
                if (op == 2 || op == 3) {
                    return call_form::other;
                }
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return call_form::none;
        }

        auto relocated_bound(const decode::insn &i) -> std::size_t {
            switch (i.kind) {
                case kind::rel_jump:
                case kind::rel_call:
                case kind::cond_jump:
                    return std::max<std::size_t>(i.length, k_max_branch_reloc);
                default:
                    return i.length;
            }
        }

        /// Appends a jump to `to` at `p.slot[off]`, which will run at `slot_exec + off`:
        /// `JMP rel32`, else on x64 the `FF 25` absolute form.
        auto emit_jump(breakpoint_plan &p,
                       std::size_t     &off,
                       std::uintptr_t   slot_exec,
                       std::uintptr_t   to) -> std::expected<void, error> {
            const auto rel = encode_jmp_rel32(slot_exec + off, to);
            if (rel) {
                std::ranges::copy(*rel, p.slot.begin() + static_cast<std::ptrdiff_t>(off));
                off += rel->size();
                return {};
            }
#ifdef SHNG_ARCH_X64
            const auto abs = encode_jmp_abs(to);
            std::ranges::copy(abs, p.slot.begin() + static_cast<std::ptrdiff_t>(off));
            off += abs.size();
            return {};
#else
            return std::unexpected {rel.error()};
#endif
        }

        /// The slot of a relative call: push `p.resume`, jump to the callee. A thread stopped
        /// before the push is at the call; one stopped after it is at the callee's entry.
        auto plan_call(const breakpoint_analysis &a,
                       const alloc::allocation   &slot,
                       breakpoint_plan            p) -> std::expected<breakpoint_plan, error> {
            std::size_t off = k_push_size;
            if (auto r = emit_jump(p, off, slot.exec, a.insn.target); !r) {
                return std::unexpected {r.error()};
            }
            // Index bounded by the slot's capacity, far above this fixed layout.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
#ifdef SHNG_ARCH_X64
            // push qword [rip + disp32], the literal placed after the jump.
            const auto disp = static_cast<std::uint32_t>(off - k_push_size);
            p.slot[0]       = 0xFF;
            p.slot[1]       = 0x35;
            std::memcpy(&p.slot[2], &disp, sizeof(disp));
            std::memcpy(&p.slot[off], &p.resume, sizeof(p.resume));
            off += sizeof(p.resume);
#else
            // push imm32
            p.slot[0] = 0x68;
            std::memcpy(&p.slot[1], &p.resume, sizeof(p.resume));
#endif
            if (off > slot.size) {
                return make_error(errc::not_enough_space, slot.exec);
            }
            p.slot_size    = off;
            p.back_maps[0] = threads::ip_map {.from = slot.exec, .to = a.target};
            p.back_maps[1] = threads::ip_map {.from = slot.exec + k_push_size, .to = a.insn.target};
            p.back_count   = 2;
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return p;
        }
    } // namespace

    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        std::array<std::uint8_t, k_max_insn> window {};
        const std::size_t                    avail = readable(target, window.size());
        if (avail == 0) {
            return make_error(errc::failed_to_query, target);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(target), avail);

        auto dec = decode::decoder::open(decode::native_isa());
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        const auto i = dec->decode(target, std::span {window}.first(avail));
        if (!i) {
            return std::unexpected {i.error()};
        }

        breakpoint_analysis out {
            .target     = target,
            .insn       = *i,
            .trap_size  = 1,
            .slot_range = alloc::anywhere,
            .slot_size  = k_jump_back_max + relocated_bound(*i),
        };
#ifdef SHNG_ARCH_X64
        // A rip-relative operand is a rel32 from the copy; every branch and the way back have
        // an absolute form, so only operands constrain the slot.
        if (i->kind == kind::pc_rel_mem) {
            const std::uintptr_t reach = (std::uintptr_t {1} << 31) - out.slot_size;
            out.slot_range             = alloc::range_around(i->target, i->target, reach);
            if (out.slot_range.lo >= out.slot_range.hi) {
                return make_error(errc::ip_relative_out_of_range, target);
            }
        }
#endif
        return out;
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        if (a.target == 0 || a.insn.length == 0 || slot.exec == 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        breakpoint_plan p {};
        p.trap_address = a.target;
        p.trap_size    = a.trap_size;
        p.trap.fill(k_trap_opcode);
        std::memcpy(p.original.data(), reinterpret_cast<const void *>(a.target), p.trap_size);
        p.in_two_byte_int3 = bp::is_two_byte_int3_at(a.target);

        p.resume     = a.target + a.insn.length;
        p.slot_entry = slot.exec;

        const call_form call = call_form_of(a.insn);
        if (call == call_form::relative) {
            return plan_call(a, slot, p);
        }

        const auto rel = relocate(std::span {&a.insn, 1}, slot.exec);
        if (!rel) {
            return std::unexpected {rel.error()};
        }
        if (rel->size + k_jump_back_max > p.slot.size()) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        std::memcpy(p.slot.data(), rel->code.data(), rel->size);
        std::size_t off = rel->size;

        const std::uintptr_t jump_back = slot.exec + off;
        if (auto r = emit_jump(p, off, slot.exec, p.resume); !r) {
            return std::unexpected {r.error()};
        }
        if (off > slot.size) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        p.slot_size   = off;
        p.slot_pinned = call == call_form::other;

        // The relocator's maps plus the jump back's.
        if (rel->back_count + std::size_t {1} > p.back_maps.size()) {
            return make_error(errc::not_enough_space, slot.exec);
        }
        for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
            // Index bounded by the capacity guard above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.back_maps[p.back_count++] = m;
        }
        // Index bounded by the capacity guard above.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        p.back_maps[p.back_count++] = threads::ip_map {.from = jump_back, .to = p.resume};
        return p;
    }
} // namespace shng::detail::x86
