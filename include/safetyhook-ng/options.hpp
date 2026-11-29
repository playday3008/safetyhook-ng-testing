#pragma once

#include <cstdint>

namespace shng {
    class arena;

    struct options {
        bool start_disabled = false;
        /// Used by freezing thread policies.
        std::uint32_t freeze_timeout_ms = 1000;
        /// Bounds the wait for the process-wide freeze lock when another install is in
        /// progress; freeze_timeout_ms keeps bounding the freeze itself.
        std::uint32_t lock_timeout_ms = 30000;
        /// Used by alloc::user.
        arena *user_arena = nullptr;
        /// ARM64 only; ignored on x86 and x64. Lets generated code clobber the intra-procedure
        /// scratch registers in three places that are otherwise refused:
        ///   - x16 at the target, for jump_form::abs_indirect (`LDR x16, #8; BR x16; .quad`,
        ///     which also lets its trampoline lie anywhere). x16 must be dead on entry.
        ///   - x16 on the jump from the trampoline back to the target when the trampoline is
        ///     beyond the reach of a direct `B`. That jump runs after the stolen instructions,
        ///     so x16 must also be dead at target + stolen bytes, not only on entry. GCC's large
        ///     frame setup breaks this: `mov x16, #N` among the stolen instructions and
        ///     `sub sp, sp, x16` after them would subtract the resume address instead of N. The
        ///     jump is a `BR x16` into the original code, which has no landing pad at
        ///     target + stolen, so in a page mapped with PROT_BTI it faults; keep the trampoline
        ///     within B reach (alloc::nearby, alloc::pool) for BTI-guarded code.
        ///   - x17 to relocate an out-of-reach `LDR St/Dt/Qt (literal)` from the stolen
        ///     instructions. x17 is overwritten where that load was, so it must be dead from
        ///     there on (not read again before it is written).
        /// x16 and x17 are not preserved across a call under AAPCS64, but code inside a function
        /// may still hold values in them, so set this only for targets known not to.
        bool allow_scratch_clobber = false;
    };
} // namespace shng
