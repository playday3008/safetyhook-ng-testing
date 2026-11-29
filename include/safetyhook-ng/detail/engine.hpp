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
        /// target + 4.
        std::size_t patch_size {};
        /// Where the trampoline must live so every rel32 (ARM64: imm26) field in it and in the
        /// patch reaches.
        alloc::near_range trampoline_range {};
        /// Upper bound on the trampoline, whatever address it ends up at.
        std::size_t trampoline_size {};
        /// options::allow_scratch_clobber, for the relocation of the stolen instructions.
        bool allow_scratch_clobber {};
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
    SHNG_API auto analyze_inline(std::uintptr_t target, jump_form form, const options &o)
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
