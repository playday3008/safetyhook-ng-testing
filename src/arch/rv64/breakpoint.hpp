#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "decode/decoder.hpp"

// Pure computation on instruction words, like the relocator: compiled on every host for the
// unit tests.
namespace shng::detail::rv64 {
    // The traps. Linux (v6.12) routes both EBREAK and C.EBREAK (scause 3, breakpoint) to
    // do_trap_break, which does not tell them apart; a user-mode one that no uprobe claims is
    // sent as SIGTRAP with si_code TRAP_BRKPT, and the saved pc (sepc) stays on the EBREAK.
    // While the process has uprobes installed (MMF_HAS_UPROBES), the uprobe breakpoint hook
    // claims every user EBREAK instead, and handle_swbp later sends a plain SIGTRAP with
    // si_code SI_KERNEL and no address, again with pc on the EBREAK; so the handler goes by
    // the saved pc and accepts both codes. The uprobes themselves are C.EBREAK (EBREAK on a
    // core without C), placed only at probed addresses, which a hook does not share. FreeBSD
    // (releng/15.1) sends SIGTRAP with TRAP_BRKPT and pc on the EBREAK, with no probe filter.
    //
    // EBREAK has no immediate, so there is no second encoding for the return trap. The handler
    // knows a return trap by its address: the trapping thread's own tracking entry holds the
    // return and branch traps of the slot it was last sent into (bp::return_destination). Only
    // for a thread with no matching entry does it look at the trap itself, which is an EBREAK
    // followed by k_return_marker and the destination as a literal, at a 16-aligned address
    // so the 16 bytes never cross a page (bp::return_literal checks the alignment before it
    // reads past the EBREAK).

    /// `EBREAK`.
    inline constexpr std::uint32_t k_ebreak = 0x0010'0073U;
    /// `C.EBREAK`.
    inline constexpr std::uint16_t k_c_ebreak = 0x9002U;

    /// The word after the EBREAK of a return trap: in the reserved encoding space for
    /// instructions of 192 bits and more (bits 6:0 all ones, bits 14:12 all ones), so never
    /// executed and never emitted by a compiler.
    inline constexpr std::uint32_t k_return_marker = 0x5352'707FU;

    /// A return trap: `EBREAK`, the marker, then the address the thread that takes it
    /// continues at, as a literal. Always 16-aligned.
    inline constexpr std::size_t k_return_trap_size  = 16;
    inline constexpr std::size_t k_return_trap_align = 16;

    /// Whether the halfword `h` begins an `EBREAK` (with `next` as its second halfword) or is
    /// a `C.EBREAK`.
    constexpr auto is_ebreak(std::uint16_t h, std::uint16_t next) -> bool {
        return h == k_c_ebreak ||
               (h == (k_ebreak & 0xFFFFU) && next == static_cast<std::uint16_t>(k_ebreak >> 16));
    }

    /// What a breakpoint at `i` needs. `next` is the instruction right after it, or null if
    /// it could not be decoded; it is only looked at as the `%pcrel_lo` partner of an AUIPC,
    /// which the relocator refuses when the pair addresses the hooked instruction itself.
    /// Fails with errc::invalid_argument for an odd address and with
    /// errc::unsupported_instruction for an instruction the relocator refuses. `slot_range` is
    /// the whole address space; `preferred_range` is where the way back (and a jump's,
    /// branch's or call's target) is within `JAL` reach, so no return trap is needed.
    auto analyze_breakpoint(const decode::insn &i, const decode::insn *next)
        -> std::expected<breakpoint_analysis, error>;

    /// Lays out the slot at `slot.exec` (see detail::plan_breakpoint). Reads nothing: the
    /// original bytes are the analysis' instruction. Fails with errc::invalid_argument for a slot
    /// that is not 4-byte aligned under a 32-bit instruction (2-byte under a compressed one).
    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error>;
} // namespace shng::detail::rv64
