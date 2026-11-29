#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "decode/decoder.hpp"

namespace shng::detail::arm64 {
    inline constexpr std::size_t k_max_reloc_insns = 16;
    /// Every input instruction expands to at most 20 bytes.
    inline constexpr std::size_t k_max_reloc = k_max_reloc_insns * 20;

    struct relocated {
        std::array<std::uint8_t, k_max_reloc> code {};
        std::size_t                           size {};
        /// Original instruction start -> relocated start, one entry per input instruction.
        std::array<threads::ip_map, k_max_reloc_insns> maps {};
        std::uint8_t                                   map_count {};
        /// Every instruction boundary in the copy -> the original address a thread stopped
        /// there resumes at. An expansion emits at most three instructions per input instruction
        /// (literal words are never executed and get no entry).
        std::array<threads::ip_map, k_max_reloc_insns * 3> back_maps {};
        std::uint8_t                                       back_count {};
    };

    /// Relocates `insns`, the contiguous stolen range [first.address, end), so the copy runs at
    /// `dest` (4-byte aligned). Every instruction is re-encoded from its bits:
    ///   - B/BL, B.cond/BC.cond, CBZ/CBNZ, TBZ/TBNZ keep their direct form when the field still
    ///     reaches. Otherwise B becomes `LDR x16, #8; BR x16; .quad`, BL becomes
    ///     `LDR x16, #12; BLR x16; B #12; .quad`, and a conditional branch becomes its inverted
    ///     form skipping 20 bytes, then `LDR x16, #8; BR x16; .quad` (B.AL/B.NV as plain B).
    ///     x16 is only clobbered on the path that leaves the stolen bytes, as by a veneer.
    ///   - ADR/ADRP Xd: `LDR Xd, #8; B #12; .quad value`, the value ADRP computed at its
    ///     original address.
    ///   - LDR Wt/Xt/LDRSW (literal): direct when reachable, else
    ///     `LDR Xt, #12; LDR{W,X,SW} t, [Xt]; B #12; .quad address`, which uses only Xt.
    ///   - LDR St/Dt/Qt (literal): direct when reachable, else, only with
    ///     `allow_scratch_clobber`, `LDR x17, #12; LDR {S,D,Q}t, [x17]; B #12; .quad address`.
    ///   - PRFM (literal) becomes NOP.
    /// Literals are 4-byte aligned only; LDR (literal) and LDR (register) accept that in normal
    /// memory. Branches into the stolen range are retargeted to their relocated copy; nothing is
    /// appended after the last instruction (the caller adds the jump back).
    ///
    /// On the back maps, every emitted instruction maps to the start of its original
    /// instruction, which re-executes it, except for two places where the original has already
    /// taken effect: the `B #12` after a far BL maps to the instruction after the BL, and the
    /// taken path of a far conditional branch maps to the branch target.
    ///
    /// Fails with errc::invalid_argument for an empty span or an unaligned `dest`,
    /// errc::unsupported_instruction for any other pc-relative instruction, for an S/D/Q literal
    /// out of reach without `allow_scratch_clobber`, for an out-of-reach literal load into
    /// WZR/XZR, and for a branch into the middle of the stolen range, and
    /// errc::not_enough_space for more than 16 instructions.
    auto relocate(std::span<const decode::insn> insns,
                  std::uintptr_t                dest,
                  bool allow_scratch_clobber) -> std::expected<relocated, error>;
} // namespace shng::detail::arm64
