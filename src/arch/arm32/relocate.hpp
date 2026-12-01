#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "arch/arm32/jumps.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::arm32 {
    inline constexpr std::size_t k_max_reloc_insns = 16;
    /// The largest expansion of one input instruction: 16 bytes, an A32 `BL<c>` out of reach
    /// (`B<!c>; ADD lr, pc, #4; LDR pc, [pc, #-4]; .word`). The largest T32 one is 14 bytes, a
    /// `BL` out of reach at a 2-mod-4 address (`ADR.W lr; NOP; LDR.W pc; .word`).
    inline constexpr std::size_t k_max_insn_expansion = 16;
    inline constexpr std::size_t k_max_reloc          = k_max_reloc_insns * k_max_insn_expansion;
    /// At most three executed instructions per input instruction; literal words never execute.
    inline constexpr std::size_t k_max_back_per_insn = 3;
    /// One pool slot per instruction at most, 4 or 8 bytes.
    inline constexpr std::size_t k_max_pool = k_max_reloc_insns * 8;
    /// Bytes reserved between the code and the pool for the caller's jump back: the longest
    /// encode_abs_jump.
    inline constexpr std::size_t k_jump_back_max = k_abs_jump_max;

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
        /// Literal pool, to be placed at `dest + pool_offset` (4-aligned): the bytes of every
        /// literal a load reads and every ADR value, each slot 4-aligned. The code's loads
        /// address it there.
        std::array<std::uint8_t, k_max_pool> pool {};
        std::size_t                          pool_size {};
        /// Offset of the pool from `dest`: the code, then k_jump_back_max bytes for the jump
        /// back, then up to 3 bytes that align the pool.
        std::size_t pool_offset {};
    };

    /// The original memory relocate reads literal bytes from.
    struct literal_window {
        std::uintptr_t address {};
        std::size_t    size {};
    };

    /// [lowest, highest) byte any literal load in `insns` reads (PLD/PLI read none); size 0 when
    /// there is no literal load.
    auto literal_window_of(std::span<const decode::insn> insns) -> literal_window;

    /// Relocates `insns`, the contiguous stolen range [first.address, end), all in one state,
    /// so the copy runs at `dest` (4-aligned for A32, 2-aligned for T32), with its literal pool
    /// at `dest + pool_offset`. `literal_source` holds the original bytes of
    /// literal_window_of(insns): `literal_source[k]` is the byte at `window.address + k` as it
    /// was when the hook was created, the stolen bytes included (so a caller relocating before
    /// it patches can view live memory over the window). It may be empty when there is no
    /// literal load. Every instruction is re-encoded from its bits; "far form" is the
    /// encode_abs_jump of the instruction's state:
    ///   - A32 `B<c>`: direct when it reaches, else the far form, behind `B<!c>` when
    ///     conditional. T32 `B` (T2, T4): `B.W` when it reaches, else the far form. T32 `B<c>`
    ///     (T1, T3): `B<c>.W` when it reaches, else a 16-bit `B<!c>` over `B.W` while that
    ///     reaches, else over the far form.
    ///   - `CBZ`/`CBNZ`: kept when the forward offset still fits (only internal targets can),
    ///     else the inverted `CBNZ`/`CBZ` over `B.W` while that reaches, else over the far form.
    ///   - A32 `BL<c>`/`BLX imm`, T32 `BL`/`BLX imm`: `BL`, or `BLX imm` across states, when
    ///     encode_bl reaches; else `ADD lr, pc, #4; LDR pc, [pc, #-4]; .word callee` (A32, behind
    ///     `B<!c>` when conditional) or `ADR.W lr, ret + 1` followed by the far form (T32), the
    ///     literal carrying the callee's state bit. Only lr, which the call writes anyway, is
    ///     written.
    ///   - Literal loads (`LDR`, `LDRB`, `LDRH`, `LDRSB`, `LDRSH`, `LDRD`, `VLDR`, `LDR pc`):
    ///     the same instruction (Rt, Rt2, condition, width) loading from a pool slot that holds
    ///     a copy of the literal's bytes; a 16-bit T32 `LDR` becomes `LDR.W`.
    ///   - `PLD`/`PLI` (literal): a NOP of the same length.
    ///   - `ADR`, A32 `ADD`/`SUB rd, pc, #imm`: `LDR rd` (condition kept) from a pool slot holding
    ///     the value. With rd = pc, the far form to the value (A32, interworking as the original
    ///     does, behind `B<!c>` when conditional) or to the value with bit 0 set (T32). A value
    ///     inside the stolen range is refused: those bytes hold the patch once it is enabled.
    ///   - PIC pair: a word literal `LDR rX, [pc, #imm]` (unconditional, outside IT) immediately
    ///     followed by T16 `ADD rX, pc`, or A32 `ADD rX, pc, rX` or `ADD rX, rX, pc` (register,
    ///     no shift, no S, AL), becomes one `LDR rX` from a pool slot holding the literal plus
    ///     the ADD's pc (its address + 4 in T32, not word-aligned as a literal load's base is;
    ///     + 8 in A32). The ADD emits nothing, and its ip map points at that load. Without the
    ///     partner, `ADD rX, pc` is refused.
    ///   - An `IT` and the instructions of its block are copied verbatim and contiguously when
    ///     none of them is pc-relative.
    ///   - Every other plain, return or indirect-branch instruction is copied as is.
    /// Branches into the stolen range are retargeted to their relocated copy. Nothing is
    /// appended after the last instruction (the caller adds the jump back).
    ///
    /// On the back maps, every emitted instruction maps to the start of its original
    /// instruction, which re-executes it, except the taken path of an expanded conditional
    /// branch or CBZ (the `B.W`, or the far form after the inverted branch), which maps to the
    /// branch target. A far call's `LDR pc` maps to the call itself, since the call has not
    /// happened yet; control returns to the next instruction's copy.
    ///
    /// Fails with errc::invalid_argument for an empty span, instructions in both states, a
    /// misaligned `dest`, or a `literal_source` smaller than the window;
    /// errc::unsupported_instruction for `TBB`/`TBH`, any other instruction that reads pc, a
    /// pc-relative instruction inside an IT block, a span that ends inside an IT block, an ADR
    /// value inside the stolen range, a branch to the ADD of a PIC pair, and a branch into the
    /// middle of a stolen instruction;
    /// errc::not_enough_space for more than 16 instructions. Every load reaches its pool slot
    /// within that limit (static_assert in relocate.cpp).
    auto relocate(std::span<const decode::insn> insns,
                  std::uintptr_t                dest,
                  std::span<const std::uint8_t> literal_source) -> std::expected<relocated, error>;
} // namespace shng::detail::arm32
