#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/detail/insn.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>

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
