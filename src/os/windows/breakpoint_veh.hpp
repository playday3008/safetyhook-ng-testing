#pragma once

#include <cstddef>
#include <cstdint>

#include <atomic>

#include "engine/breakpoint_registry.hpp"

/// The Windows trap handler's way out, which settle() has to see through.
///
/// The handler is a vectored exception handler. When it returns
/// EXCEPTION_CONTINUE_EXECUTION, the thread is not back yet: the system still runs code of
/// its own (and any vectored continue handler) before it resumes the context the handler
/// left, and nothing about the thread's instruction pointer says how far that has got.
/// So the handler never resumes a thread at its destination directly. Each tracked thread
/// has a landing: two instructions that touch no register, no flag and no stack,
///
///     mov byte ptr [in_tail], 0
///     jmp [dest]
///
/// with `in_tail` and `dest` the thread's own. The handler stores the destination, sets
/// `in_tail` and resumes the thread at its landing. `in_tail` is therefore set exactly
/// from the handler's tail until the thread itself, resumed by the system, has run the
/// landing's first instruction.
// The landing is x86 code: AArch64 has no store without a base register and no branch to an
// address in memory, so a landing there would have to clobber a register.
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
// Selects code at preprocessing time.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define SHNG_DETAIL_BP_LANDINGS 1
#endif

namespace shng::detail::bp {
#ifdef SHNG_DETAIL_BP_LANDINGS
    /// The landing of one tracking entry.
    struct landing_view {
        /// Its first instruction, where the handler resumes the thread.
        std::uintptr_t entry {};
        /// Its jump to `*dest`, the only other place a thread in the landing can be.
        std::uintptr_t jump {};
        /// Non-zero from the handler's tail until the landing's first instruction has run.
        std::atomic<std::uint8_t> *in_tail {};
        /// Where the thread resumes after the landing.
        std::uintptr_t *dest {};
    };

    /// The landing of tracking entry `index`, which is below k_max_threads. Valid once
    /// ensure_handler() has succeeded.
    auto landing_of(std::size_t index) -> landing_view;
#endif

    /// The handler's tail, after the callback of `r` and while `r` is still counted: marks the
    /// calling thread as leaving toward the slot of `r` and makes `native` resume at the
    /// thread's landing, which then takes it to where `native` resumed before. A thread that
    /// cannot be tracked, or that is itself between a handler and its landing (the trap came
    /// from code the system ran on the way back), is left to resume directly and `r` is
    /// marked untracked instead.
    ///
    /// ARM64 has no landing: the thread resumes at its destination directly, keeping only the
    /// slot's return and branch traps for return_destination(), and `r` is marked untracked,
    /// so its slot is leaked at reset instead of freed.
    void depart(record &r, native_context &native);
} // namespace shng::detail::bp
