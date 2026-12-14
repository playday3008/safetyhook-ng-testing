#pragma once

#include <cstdint>

#include <windows.h>

/// The trap handler's side of the hardware breakpoints on Windows x86 and x64: the debug
/// registers DR0-DR3, one per hook, the same one on every thread, enabled locally in DR7 as an
/// execute breakpoint of length 1.
namespace shng::detail::bp {
    /// Whether the single-step exception at `address`, with the context `ctx` the system saved,
    /// was raised by a debug register the library armed for `address`, now or before it was
    /// freed (among the last few addresses freed from that register). Never when Dr6 says it
    /// was a trap flag step (BS) or `ctx` carries no debug registers. It is when the register
    /// holds `address` and its Dr6 bit is set. Otherwise, as a freeze can leave the context
    /// between the hit and its dispatch, `address` being the library's decides, unless an
    /// enabled register at a nonzero address has its Dr6 bit set or holds `address` as
    /// somebody else's; a register enabled at 0 is nobody's. Reads only the constinit slot
    /// table.
    auto is_own_dr_hit(std::uintptr_t address, const CONTEXT &ctx) -> bool;

    /// Brings the library's debug registers in `ctx`, if it carries debug registers, in line
    /// with the slots as they are now, in each slot that is not enabled in `ctx`, is enabled at
    /// 0, or holds an address of the library's for that slot: an armed slot is set to its
    /// address, enabled; a freed one is cleared. A slot somebody else enabled at a nonzero
    /// address is left as it is. The system resumes a thread from an exception with the debug
    /// registers of that context, which it saved before any arming or disarming that ran while
    /// the thread was in the handlers. Reads only the constinit slot table.
    void sync_debug_registers(CONTEXT &ctx);

    /// Clears Dr6's breakpoint bits B0-B3 in `ctx`, which the handler has answered.
    void clear_dr_hits(CONTEXT &ctx);

    /// Sets RF in `ctx`, so that the instruction it resumes at runs once without raising the
    /// execute breakpoint on it again. An execute breakpoint is a fault: without RF a thread
    /// resumed at the address of the hit takes it again at once.
    void set_resume_flag(CONTEXT &ctx);
} // namespace shng::detail::bp
