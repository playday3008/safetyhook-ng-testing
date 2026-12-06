#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "decode/decoder.hpp"

// Pure computation on instruction words, like the relocator: compiled on every host for the
// unit tests.
namespace shng::detail::arm64 {
    // The BRK immediates. A user BRK reaches the process as follows:
    //
    // - Linux (arch/arm64/kernel/debug-monitors.c brk_handler, v6.12): a BRK from EL0 is
    //   offered to the user break hooks, of which the only one is uprobes on #0x005
    //   (UPROBES_BRK_IMM, and only while the mm has uprobes); every other immediate is sent
    //   as SIGTRAP with si_code TRAP_BRKPT and the saved pc on the BRK itself. The immediates
    //   the kernel claims (asm/brk-imm.h: 0x004-0x007 kprobes/uprobes, 0x100 fault, 0x400/0x401
    //   kgdb, 0x800 BUG, 0x900-0x9ff KASAN, 0x5500-0x55ff UBSAN, 0x8000-0x83ff CFI) are
    //   matched only for EL1 traps, and #0x005 is avoided anyway. Compilers use #0 (debuggers),
    //   #1 (clang's __builtin_trap), #0x3e8 (GCC's __builtin_trap) and #0xF000
    //   (__builtin_debugtrap). 0x5348 and 0x5349 ("SH", "SI") are none of these.
    // - FreeBSD (sys/arm64/arm64/trap.c do_el0_sync, releng/15.1): an EL0 BRK (EXCP_BRK) is
    //   sent as SIGTRAP with TRAP_BRKPT and the saved pc on the BRK, whatever its immediate.
    // - Windows ARM64: only BRK #0xF000 (__debugbreak) raises EXCEPTION_BREAKPOINT, with the
    //   context's Pc and the exception address on the BRK; #0xF001, #0xF003 (__fastfail, which
    //   no handler sees) and #0xF004 raise other codes, and every other immediate, per Wine's
    //   emulation of Windows, EXCEPTION_ILLEGAL_INSTRUCTION (not verified on Windows). So both
    //   traps are #0xF000 there, and a return trap is told apart by the marker after it.

#ifdef SHNG_OS_WINDOWS
    inline constexpr std::uint32_t k_trap_imm   = 0xF000;
    inline constexpr std::uint32_t k_return_imm = 0xF000;
#else
    inline constexpr std::uint32_t k_trap_imm   = 0x5348;
    inline constexpr std::uint32_t k_return_imm = 0x5349;
#endif

    /// `BRK #imm`.
    constexpr auto brk(std::uint32_t imm) -> std::uint32_t {
        return 0xD420'0000U | ((imm & 0xFFFFU) << 5U);
    }

    /// Whether `w` is a `BRK`, whatever its immediate.
    constexpr auto is_brk(std::uint32_t w) -> bool {
        return (w & 0xFFE0'001FU) == 0xD420'0000U;
    }

    /// The word after the `BRK` of a return trap: `UDF #0x5352`, which is never executed and
    /// which no compiler emits after a `BRK`.
    inline constexpr std::uint32_t k_return_marker = 0x0000'5352U;

    /// A return trap: `BRK #k_return_imm`, the marker, then the address the thread that takes
    /// it continues at, as a literal.
    inline constexpr std::size_t k_return_trap_size = 16;

    /// What a breakpoint at `i` needs. Fails with errc::invalid_argument for an address that
    /// is not 4-byte aligned and with errc::unsupported_instruction for a pc-relative
    /// instruction the relocator cannot move. `slot_range` is the whole address space except
    /// for an S/D/Q literal load, which needs its literal within LDR reach; `preferred_range`
    /// is where the way back (and a branch's target) is within `B` reach, so no return trap is
    /// needed.
    auto analyze_breakpoint(const decode::insn &i) -> std::expected<breakpoint_analysis, error>;

    /// Lays out the slot at `slot.exec` (see detail::plan_breakpoint). Reads nothing: the
    /// original word is the analysis' instruction.
    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error>;
} // namespace shng::detail::arm64
