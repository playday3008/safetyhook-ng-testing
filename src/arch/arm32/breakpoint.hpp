#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "decode/decoder.hpp"

// Pure computation on instruction words, like the relocator: compiled on every host for the
// unit tests.
namespace shng::detail::arm32 {
    // The traps are permanently undefined encodings (UDF), which reach the process as SIGILL
    // unless a kernel undef hook claims them:
    //
    // - Linux (arch/arm/kernel/traps.c do_undefinstr, v6.12): an undefined instruction is
    //   offered to the hooks registered with register_undef_hook, matched on the instruction
    //   (a 32-bit word in A32; in Thumb the halfword, composed as hw1 << 16 | hw2 when it is
    //   32 bits wide) and on cpsr. A hook that matches decides everything; with none, the
    //   thread gets SIGILL with ILL_ILLOPC, si_addr and the saved pc on the instruction. The
    //   user-mode hooks that claim UDF encodings are ptrace's breakpoints (ptrace.c, registered
    //   unconditionally and taken whether or not the task is traced: A32 X7F001F0 with any
    //   condition, T16 DE01, T32 F7F0 A000, all sent as SIGTRAP) and uprobes' (uprobes.c, with
    //   CONFIG_UPROBES: A32 X7F001F9 and X7F001FA, claimed even in a process without uprobes,
    //   which then re-executes them forever). kgdb (E7FFDEFE, E7FFDEFF, Thumb DEFE, DEFF) and
    //   kprobes (X7F001F8, DE18, F7F0 A018) match only in SVC mode. The BUG instruction
    //   (E7F001F2, DE02) is no hook. The VFP, iWMMXt, SWP and hw_breakpoint hooks match no UDF.
    // - FreeBSD (sys/arm/arm/undefined.c, releng/15.1): gdb_trapper claims the A32 words
    //   E6000011 and E7FFDEFE (SIGTRAP) and, in A32 state, E7FFFFF0 (PTRACE_BREAKPOINT,
    //   SIGTRAP with TRAP_TRACE, traced or not); E7FFFFFF is acted on only in kernel mode, and
    //   no Thumb encoding is claimed. The rest is SIGILL with ILL_ILLOPC at the instruction.
    //   An arm64 kernel running a freebsd32 process (undefined.c of arm64) claims only
    //   E6000011 and E7FFDEFE, read as a 32-bit word whatever the state.
    // - Compilers: GCC's __builtin_trap is UDF #0 (E7F000F0, Thumb DEFF), clang's E7FFDEFE
    //   (Thumb DEFE).
    //
    // A32 `UDF #0x5348` ("SH", E7F534F8) and T16 `UDF #0x53` (DE53) are none of these. BKPT is
    // no option: Linux has no user handler for its prefetch abort (SIGBUS, or a loop or an oops
    // when hw_breakpoint takes the debug event).
    //
    // A Thumb target gets the 16-bit trap over its first halfword, so a 32-bit instruction's
    // second halfword is never executed while the trap is there and the trap is one aligned
    // 2-byte store; an A32 target gets a 4-byte aligned store. The slot never needs a return
    // trap: its way back is `B`/`B.W` when that reaches, else `LDR pc` from a literal, which
    // clobbers nothing.

    /// The trap over an A32 instruction: `UDF #0x5348`.
    inline constexpr std::uint32_t k_trap_a32 = 0xE7F5'34F8U;
    /// The trap over a Thumb instruction: T16 `UDF #0x53`.
    inline constexpr std::uint16_t k_trap_t16 = 0xDE53U;

    /// Whether the A32 word `w` is in the permanently undefined space (UDF, whatever the
    /// condition field).
    constexpr auto is_udf_a32(std::uint32_t w) -> bool {
        return (w & 0x0FF0'00F0U) == 0x07F0'00F0U;
    }

    /// Whether the halfword `h` is a T16 `UDF`.
    constexpr auto is_udf_t16(std::uint16_t h) -> bool {
        return (h & 0xFF00U) == 0xDE00U;
    }

    /// Whether the halfwords `hw1`, `hw2` are a T32 `UDF.W`.
    constexpr auto is_udf_t32(std::uint16_t hw1, std::uint16_t hw2) -> bool {
        return (hw1 & 0xFFF0U) == 0xF7F0U && (hw2 & 0xF000U) == 0xA000U;
    }

    /// What a breakpoint at `i`, decoded in its state, needs. `literal_source` holds the bytes
    /// of literal_window_of(i) as relocate() takes them. `target` keeps the Thumb bit. Fails
    /// with errc::invalid_argument for an A32 instruction that is not 4-byte aligned, with
    /// errc::unsupported_instruction for an `IT` or an instruction the decoder cannot classify,
    /// and with the relocator's error for one it refuses. `slot_range` is the whole address
    /// space; `preferred_range` is where the way back (and a branch's or call's target) is
    /// within `B`/`B.W` reach, so the slot needs no `LDR pc`.
    auto analyze_breakpoint(const decode::insn &i, std::span<const std::uint8_t> literal_source)
        -> std::expected<breakpoint_analysis, error>;

    /// Lays out the slot at `slot.exec` (see detail::plan_breakpoint), with `literal_source`
    /// as for analyze_breakpoint(). Reads nothing else: the original bytes are the analysis'
    /// instruction.
    auto plan_breakpoint(const breakpoint_analysis    &a,
                         const alloc::allocation      &slot,
                         std::span<const std::uint8_t> literal_source)
        -> std::expected<breakpoint_plan, error>;
} // namespace shng::detail::arm32
