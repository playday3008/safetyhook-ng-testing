#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "decode/decoder.hpp"

namespace shng::detail::rv64 {
    inline constexpr std::size_t k_max_reloc_insns = 16;
    /// The largest expansion of one input instruction: 30 bytes, either a far call
    /// (`AUIPC; LD; JALR; JAL; pad 0..6; .quad`) or a conditional branch beyond +/-2 GiB (an
    /// inverted branch over the 20..26-byte absolute jump).
    inline constexpr std::size_t k_max_insn_expansion = 30;
    inline constexpr std::size_t k_max_reloc          = k_max_reloc_insns * k_max_insn_expansion;
    /// At most four executed instructions per input instruction; padding and literal words are
    /// never executed.
    inline constexpr std::size_t k_max_back_per_insn = 4;

    struct relocated {
        std::array<std::uint8_t, k_max_reloc> code {};
        std::size_t                           size {};
        /// Original instruction start -> relocated start, one entry per input instruction.
        std::array<threads::ip_map, k_max_reloc_insns> maps {};
        std::uint8_t                                   map_count {};
        /// Every executed instruction boundary in the copy -> the original address a thread
        /// stopped there resumes at.
        std::array<threads::ip_map, k_max_reloc_insns * k_max_back_per_insn> back_maps {};
        std::uint8_t                                                         back_count {};
    };

    /// The jump-back scratch register for `insns`: `preferred` (t1 for inline hooks, or
    /// `options::scratch_register`), then, with `allow_fallbacks`, t3, t4, t5, t6, skipping every
    /// register in the union of the instructions' `regs`. 0 when none is free. A `preferred` of
    /// 0 names no register. `allow_fallbacks` is for function entries (inline hooks), where the
    /// psABI makes the temporaries dead; a mid hook passes false, since nothing is known dead
    /// at an arbitrary address beyond the user's `scratch_register`. `preferred` is 0..31; a
    /// larger value is treated as referenced.
    auto pick_scratch(std::span<const decode::insn> insns,
                      std::uint8_t                  preferred,
                      bool                          allow_fallbacks) -> std::uint8_t;

    /// Relocates `insns`, the contiguous stolen range [first.address, end), so the copy runs at
    /// `dest` (2-byte aligned). `next` is the instruction at `end`, the first one past the
    /// range, or null when it is unknown (it could not be decoded); it is only inspected as the
    /// possible partner of a final AUIPC. `scratch` is the register R that the stolen instructions
    /// do not reference and that is dead after them (from pick_scratch, or the user's
    /// `scratch_register`), or 0 for none. Every instruction is re-encoded from its bits;
    /// compressed pc-relative ones are first widened to their 32-bit form:
    ///   - AUIPC rd != x0, value V: `AUIPC rd, hi; ADDI rd, rd, lo` rebuilding V when it is within
    ///     +/-2 GiB of the copy, else `AUIPC rd, 0; LD rd, 12+pad(rd); JAL x0, 12+pad; pad;
    ///     .quad V`. Both write rd only, so a `%pcrel_lo` partner left in the original code still
    ///     computes its address. The address the code uses is V plus the partner's low bits, so
    ///     the hook is refused when the instruction right after the AUIPC (in the range, or
    ///     `next`) takes rd as its base and V plus its offset lies inside the stolen range.
    ///     Partners recognised: ADDI, the integer and scalar FP loads and stores (LB..LD, LBU..LWU,
    ///     SB..SD, FLH..FLQ, FSH..FSQ), JALR, and with rd as base C.ADDI, C.LW/C.LD/C.FLD,
    ///     C.SW/C.SD/C.FSD, C.JR and C.JALR. Any other next instruction means no partner, and
    ///     the AUIPC is accepted. AUIPC x0 (a hint, or Zicfilp `lpad`) is copied.
    ///   - JAL rd != x0: direct when it reaches, else `AUIPC rd, hi; JALR rd, lo(rd)`, else
    ///     `AUIPC rd, 0; LD rd, 16+pad(rd); JALR rd, 0(rd); JAL x0, 12+pad; pad; .quad`. Only rd,
    ///     which receives the link anyway, is written.
    ///   - JAL x0 and C.J: direct (always 32-bit) when JAL reaches, else `AUIPC R, hi;
    ///     JALR x0, lo(R)`, else the encode_abs_jump form through R.
    ///   - BEQ..BGEU, C.BEQZ/C.BNEZ (widened to BEQ/BNE rs1', x0): direct when the 12-bit field
    ///     reaches; else the inverted branch skipping over `JAL x0, target` while JAL reaches
    ///     from there; else over `AUIPC R, hi; JALR x0, lo(R)`; else over the absolute jump
    ///     through R. Conditional targets are usually inside the function, so R is used only
    ///     where no JAL reaches.
    ///   - JALR, C.JR, C.JALR (including `ret`), and every other instruction: copied as is;
    ///     compressed ones stay 2 bytes.
    /// Every 8-byte literal is 8-aligned, padded with NOP and C.NOP that never run. Branches into
    /// the stolen range are retargeted to their relocated copy and always keep their direct
    /// form, which reaches since the copy is at most k_max_reloc bytes. Nothing is appended after
    /// the last instruction (the caller adds the jump back).
    ///
    /// On the back maps, every emitted instruction maps to the start of its original
    /// instruction, which re-executes it, except where the original has already taken effect:
    /// the taken path of an expanded conditional branch maps to the branch target, and the JAL
    /// after a far call's JALR maps to the instruction after the call.
    ///
    /// Fails with errc::invalid_argument for an empty span or an odd `dest`,
    /// errc::ip_relative_out_of_range for a jump or branch that needs R when `scratch` is 0,
    /// errc::unsupported_instruction for an AUIPC whose partner addresses the stolen range, a
    /// branch into the middle of a stolen instruction, or an instruction kind RV64 does not
    /// produce, and errc::not_enough_space for more than 16 instructions.
    auto relocate(std::span<const decode::insn> insns,
                  const decode::insn           *next,
                  std::uintptr_t                dest,
                  std::uint8_t                  scratch) -> std::expected<relocated, error>;
} // namespace shng::detail::rv64
