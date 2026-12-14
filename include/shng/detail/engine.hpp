#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <shng/config.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/detail/insn.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/patch.hpp>
#include <shng/policy/threads.hpp>

namespace shng::detail {
    /// Where an inline patch goes, which decides on RV64 which registers the patch and the jump
    /// back may clobber. x86, x64 and ARM64 ignore it.
    enum class patch_site : std::uint8_t {
        /// A function entry (inline_hook, batch). The psABI makes t1 dead there, so RV64 patches
        /// through t1 (or options::scratch_register) and the jump back may fall back to t3..t6.
        function_entry,
        /// An arbitrary address (mid_hook). Nothing is known dead but
        /// options::scratch_register; without it RV64 patches and jumps back with `JAL x0`.
        any_address,
    };

    /// What one jump form needs at `target`, found by decoding alone, before anything is
    /// allocated.
    struct inline_analysis {
        std::uintptr_t              target {};
        jump_form                   form {};
        std::array<decode::insn, 8> insns {};
        std::uint8_t                insn_count {};
        /// Bytes that must be covered by whole instructions at `target`. x86/x64: 5 for rel32,
        /// 14 for abs_indirect, 2 for hot_patch (whose jump also uses the 5 bytes before
        /// `target`). ARM64: 4 for rel32, 16 for abs_indirect, 4 more when the target is
        /// `PACIASP`/`PACIBSP`; after a `BTI c`/`j`/`jc` at the target they are counted from
        /// target + 4. RV64: 8 for rel32 with a scratch register, 4 without (`JAL x0`), and
        /// rv64::abs_jump_size(target), 20 to 26, for abs_indirect. ARM32: 4 for rel32, 8 for
        /// abs_indirect, 10 for it at a 2-mod-4 Thumb target; an IT block among the instructions
        /// extends the stolen range to its end.
        std::size_t patch_size {};
        /// Where the trampoline must live so every rel32 (ARM64: imm26; RV64: AUIPC pair, or
        /// JAL without a scratch register) field in it and in the patch reaches.
        alloc::near_range trampoline_range {};
        /// Upper bound on the trampoline, whatever address it ends up at.
        std::size_t trampoline_size {};
        /// options::allow_scratch_clobber, for the relocation of the stolen instructions.
        bool allow_scratch_clobber {};
        /// RV64: the register the patch and the destination thunk load, t1 or
        /// options::scratch_register; 0 when there is none and the patch is `JAL x0`.
        std::uint8_t scratch {};
        /// RV64: the jump-back register R, which the stolen instructions do not reference; 0
        /// when there is no scratch register.
        std::uint8_t resume_scratch {};
        /// RV64: the instruction right after the stolen ones, the possible `%pcrel_lo` partner
        /// of a final AUIPC; `length` 0 when it could not be decoded.
        decode::insn next {};
    };

    /// Everything needed to write, enable and disable one inline hook.
    struct inline_plan {
        /// `target`, `target - 5` for hot_patch, or `target + 4` after an ARM64 BTI pad.
        std::uintptr_t                patch_address {};
        std::size_t                   patch_size {};
        std::array<std::uint8_t, 32>  patch {};
        std::array<std::uint8_t, 32>  original {};
        std::array<std::uint8_t, 256> trampoline {};
        std::size_t                   trampoline_size {};
        /// Address in the trampoline that runs the original function.
        std::uintptr_t original_entry {};
        /// Start of each stolen instruction -> its relocated copy, used on enable.
        std::array<threads::ip_map, 16> maps {};
        std::uint8_t                    map_count {};
        /// Every instruction boundary in the trampoline -> the original address a thread stopped
        /// there resumes at, used on disable: each emitted instruction of a relocated copy, the
        /// jump back (-> end of the stolen bytes), the x64/ARM64 destination thunk and the ARM64
        /// `BTI jc` at original_entry (-> the first stolen instruction: the target, or target + 4
        /// after a kept ARM64 BTI pad). On ARM64 it also maps each word of the patch itself that
        /// runs before its branch, other than the first, back to patch_address: the `BR x16` of
        /// abs_indirect and the word after a `BTI c` pad. For hot_patch it maps the rel32 jump at
        /// target - 5 back to the target.
        std::array<threads::ip_map, 34> back_maps {};
        std::uint8_t                    back_count {};
    };

    /// Decodes the instructions at `target` that `form` would overwrite. Fails with
    /// errc::not_enough_space if the function ends (ret, indirect branch or jmp) or needs more
    /// than 8 instructions before enough bytes are covered, or if hot_patch has no CC or 90
    /// padding or a first instruction shorter than 2 bytes; with errc::invalid_argument for a
    /// null target, a form this architecture lacks (hot_patch on ARM64, abs_indirect on x86) or,
    /// on ARM64, a target that is not 4-byte aligned; with errc::ip_relative_out_of_range for
    /// abs_indirect on ARM64 without `o.allow_scratch_clobber`, and on x64 when no address is in
    /// reach of every rip-relative operand. Only `o.allow_scratch_clobber` is read.
    ///
    /// RV64 reads `o.scratch_register` and `site` instead (rv64::analyze): a target that is not
    /// 2-byte aligned or a scratch_register of 2, 3, 4 or above 31 fails with
    /// errc::invalid_argument; with no scratch register (any_address without scratch_register)
    /// abs_indirect fails with errc::ip_relative_out_of_range; and when the stolen instructions
    /// reference every jump-back candidate, errc::unsupported_instruction.
    SHNG_API auto
        analyze_inline(std::uintptr_t target, jump_form form, const options &o, patch_site site)
            -> std::expected<inline_analysis, error>;

    /// Lays out the trampoline at `trampoline.exec` and encodes the patch that jumps from the
    /// target to `destination`. Reads the original bytes at the target; writes nothing.
    ///
    /// ARM64 trampoline layout: `LDR x16, #8; BR x16; .quad destination` only when rel32 is used
    /// and `destination` is beyond B reach of the target, then `BTI jc` (original_entry, since
    /// original() is called through BLR), the relocated instructions, then `B target + stolen`
    /// (with allow_scratch_clobber and the trampoline beyond B reach, `LDR x16, #8; BR x16;
    /// .quad target + stolen`). The rel32 patch is `B destination` when that reaches, else
    /// `B` to the thunk; abs_indirect is `LDR x16, #8; BR x16; .quad destination`. A target that
    /// starts with a BTI landing pad keeps it: on `BTI c`/`j`/`jc` the patch and the stolen
    /// instructions start at target + 4, and on `PACIASP`/`PACIBSP` (an implicit `BTI c`) the
    /// patch is `BTI c` followed by the jump, and the PACIxSP is stolen and runs in the
    /// trampoline, so the destination is entered with LR unsigned.
    ///
    /// RV64 trampoline layout: `AUIPC s, 0; LD s, off(s); JALR x0, 0(s); pad; .quad destination`
    /// through the scratch register s only when rel32 is used and `destination` is beyond
    /// AUIPC reach of the target, then the relocated instructions (original_entry), then the jump
    /// back to target + stolen: `JAL x0` when it reaches, else `AUIPC R, hi; JALR x0, lo(R)`,
    /// else (abs_indirect, trampoline anywhere) the absolute form through R. The rel32 patch is
    /// `AUIPC s, hi; JALR x0, lo(s)` to the destination or the thunk, or `JAL x0, destination`
    /// with no scratch register; abs_indirect is the absolute form through s. Stolen bytes past
    /// the patch are filled with NOP and, for an odd halfword, C.NOP.
    ///
    /// ARM32 trampoline layout (arm32::plan): `LDR pc` to `destination` in the target's state
    /// only when rel32 is used and `destination` is beyond B/B.W reach of the target or in the
    /// other state, then the relocated instructions (original_entry, with bit 0 set for a Thumb
    /// target), the jump back to target + stolen (`B`/`B.W`, else `LDR pc` with bit 0 set for
    /// Thumb), then the literal pool of the relocated loads. The rel32 patch is `B`/`B.W` to the
    /// destination or the thunk; abs_indirect is `LDR pc` to the destination. Thumb stolen bytes
    /// past the patch are filled with the 16-bit NOP.
    SHNG_API auto plan_inline(const inline_analysis   &a,
                              std::uintptr_t           destination,
                              const alloc::allocation &trampoline)
        -> std::expected<inline_plan, error>;

    /// What a breakpoint hook needs at `target`, found by decoding alone, before anything is
    /// allocated.
    struct breakpoint_analysis {
        std::uintptr_t target {};
        /// The one instruction at `target`, which runs out of line in the slot.
        decode::insn insn {};
        /// Bytes of the trap written over the start of the instruction.
        std::size_t trap_size {};
        /// Where the slot must live so every pc-relative field in the copy reaches.
        alloc::near_range slot_range {};
        /// Where the slot is tried first, inside slot_range: ARM64 within `B` reach (RV64: `JAL`
        /// reach) of the way back and of a branch's target, so the slot needs no return trap
        /// (ARM32: `B`/`B.W` reach, so it needs no `LDR pc`). Empty
        /// (hi <= lo) when slot_range is the only choice.
        alloc::near_range preferred_range {};
        /// Upper bound on the slot, whatever address it ends up at.
        std::size_t slot_size {};
    };

    /// Everything needed to write, enable and disable one software breakpoint, and to run the
    /// hooked instruction out of line.
    struct breakpoint_plan {
        std::uintptr_t                trap_address {};
        std::size_t                   trap_size {};
        std::array<std::uint8_t, 4>   trap {};
        std::array<std::uint8_t, 4>   original {};
        std::array<std::uint8_t, 128> slot {};
        std::size_t                   slot_size {};
        /// Where a resumed thread enters the slot; bit 0 is set for a Thumb target.
        std::uintptr_t slot_entry {};
        /// `target + length`, where the slot's way back continues.
        std::uintptr_t resume {};
        /// Address of the trap that ends the slot when no branch reaches `resume`, 0 when the
        /// slot ends in a branch.
        std::uintptr_t return_trap {};
        /// ARM64 and RV64: address of the trap in the slot that stands for the hooked branch
        /// being taken when no `B` (`JAL`) from the slot reaches its target, 0 if there is none;
        /// and that target.
        std::uintptr_t branch_trap {};
        std::uintptr_t branch_target {};
        /// Every instruction boundary in the slot -> the original address a thread stopped there
        /// resumes at: the target for the copy, `resume` for the way back.
        std::array<threads::ip_map, 16> back_maps {};
        std::uint8_t                    back_count {};
        /// The instruction leaves an address inside the slot behind (x86: a call that is not
        /// relative, whose return address is the slot's), so the slot must outlive the hook.
        bool slot_pinned {};
        /// x86: the target is the second byte of a two-byte `INT 3` in the code as planned: the
        /// byte the trap replaces is `03`, and the byte before it, on the same 4 KiB page, is
        /// `CD`.
        bool in_two_byte_int3 {};
    };

    /// Decodes the instruction at `target`. Fails with errc::invalid_argument for a null target,
    /// errc::failed_to_query if it is unreadable, the decoder's error, and
    /// errc::ip_relative_out_of_range on x64 when no address is in reach of a rip-relative
    /// operand; ARM64 fails with errc::invalid_argument for a target that is not 4-byte
    /// aligned, RV64 for an odd one; ARM32 (bit 0 of `target` selects Thumb) for an A32 target
    /// that is not 4-byte aligned, and with errc::unsupported_instruction for an `IT`, and
    /// with the relocator's error for an instruction it refuses. Architectures without a
    /// breakpoint planner fail with
    /// errc::not_supported.
    SHNG_API auto analyze_breakpoint(std::uintptr_t target)
        -> std::expected<breakpoint_analysis, error>;

    /// Lays out the slot at `slot.exec`: the instruction relocated alone, then the way back to
    /// `target + length`. x86/x64: `JMP rel32`, else on x64 the 14-byte `FF 25` form; the trap is
    /// `INT3` over the first byte. A relative call is not copied: the slot pushes
    /// `target + length` and jumps to the callee (x86 `PUSH imm32`, x64 `PUSH [rip + literal]`,
    /// then `JMP`), so the callee returns to the original code and no slot address is ever on
    /// a stack. Reads the original bytes at the target; writes nothing.
    ///
    /// ARM64: the trap is `BRK` (arm64::k_trap_imm) over the instruction. The way back is
    /// `B resume` when it reaches, else a return trap (arm64::k_return_trap_size bytes:
    /// `BRK #k_return_imm`, a marker word, `resume` as a literal), whose handler sets pc to
    /// `resume`; no register is clobbered either way. Branches are re-encoded to their
    /// original targets: `B` directly or, beyond reach, as a trap like the return trap
    /// (branch_trap); a conditional branch directly, as its inverse skipping a `B`, or as its
    /// inverse skipping such a trap. `BL` is not copied: the slot loads `resume` into x30
    /// from a literal and branches (or traps) to the callee, so the callee returns to the
    /// original code and no slot address is ever in x30 or on a stack. Any `BLR` is copied,
    /// its return address is the slot's, and the slot is pinned. ADR, ADRP and literal loads
    /// go through the relocator without its x16/x17 forms.
    ///
    /// RV64: the trap is `EBREAK` over a 32-bit instruction and `C.EBREAK` over a compressed
    /// one, so it never covers the next instruction. The way back is `JAL x0, resume` when it
    /// reaches, else a return trap (rv64::k_return_trap_size bytes, 16-aligned after NOPs
    /// that run into it: `EBREAK`, a marker word, `resume` as a literal). Branches are
    /// re-encoded to their original targets as on ARM64 (`JAL x0` directly or, beyond reach,
    /// a branch trap; a conditional branch, compressed ones widened, directly or as its
    /// inverse over a `JAL x0` or over such a trap). `JAL` with a link is not copied: the slot
    /// loads `resume` into the link register (`AUIPC rd, 0; LD rd, literal(rd)`) and jumps or
    /// traps to the callee, writing nothing but rd. `JALR` and `C.JALR` with a link are copied
    /// and the slot pinned. AUIPC goes through the relocator, which rebuilds its value from
    /// the slot (`AUIPC; ADDI`, or a literal beyond +/-2 GiB) and refuses one whose partner
    /// after it addresses the hooked instruction.
    ///
    /// ARM32: the trap is A32 `UDF #0x5348`, or T16 `UDF #0x53` over the first halfword of a
    /// Thumb instruction (arm32::k_trap_a32, k_trap_t16), and the slot runs in the target's
    /// state (`slot_entry` has bit 0 set for Thumb). The way back is `B`/`B.W` when it reaches,
    /// else `LDR pc` from a literal holding `resume` with the state bit; there is no return
    /// trap. Branches are re-encoded to their original targets: A32 `B<c>` or `LDR<c> pc`; T32
    /// `B<c>.W`, or the inverse condition (`CBZ`/`CBNZ` inverted) over `B.W` or `LDR.W pc`. `BL`
    /// and `BLX` (immediate) are not copied: the slot loads lr from a literal with `resume`
    /// (bit 0 set for a Thumb caller), then branches to the callee or loads it into pc with its
    /// state, keeping an A32 call's condition, and every instruction of that maps back to the
    /// call. `BLX` (register) is copied and the slot pinned. Literal loads and ADR go through
    /// the relocator, whose pool follows the way back.
    /// Fails with the relocator's errors, and errc::not_enough_space if the slot is too small.
    SHNG_API auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error>;

    namespace bp {
        /// The trap address of a published breakpoint hook, of either kind, in [lo, hi), or 0 if
        /// there is none. A snapshot: a hook published or retracted meanwhile may or may not be
        /// seen. Hooks that write code call it once their patch range is final, and refuse to
        /// patch over a breakpoint hook.
        SHNG_API auto published_in(std::uintptr_t lo, std::uintptr_t hi) -> std::uintptr_t;
    } // namespace bp

    /// Whether `e` is the refusal of a patch over a breakpoint hook, which every other jump form
    /// would meet as well.
    inline auto is_breakpoint_refusal(const error &e) -> bool {
        return e.code == errc::invalid_argument && e.address != 0 &&
               bp::published_in(e.address, e.address + 1) != 0;
    }

    /// Makes `e` the reported error of `total` and appends one attempt for `form`; attempts past
    /// the fourth are dropped but still replace the reported error.
    inline void record_attempt(error &total, jump_form form, const error &e) {
        total.code    = e.code;
        total.address = e.address;
        total.os_code = e.os_code;
        if (total.attempt_count < total.attempts.size()) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            total.attempts[total.attempt_count++] =
                attempt {.form = form, .code = e.code, .address = e.address};
        }
    }
} // namespace shng::detail
