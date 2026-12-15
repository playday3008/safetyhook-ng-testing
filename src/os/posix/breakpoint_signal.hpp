#pragma once

#include <csignal>
#include <cstdint>

#include <optional>
#include <ucontext.h>

#include <shng/config.hpp>

/// What the POSIX trap handler needs from each OS and architecture.
namespace shng::detail::bp {
    /// The address of the trap instruction if the signal `info` describes can be a software
    /// breakpoint trap taken at the context `uc`, else 0. The kernel's siginfo is told apart
    /// from a signal a process sent; whether the trap is a breakpoint hook's is for the
    /// registry to say. On ARM32 bit 0 is set when the trap was taken in Thumb state
    /// (trap_code() clears it).
    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t;

#if defined(SHNG_OS_LINUX) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)
    /// A hardware breakpoint hook's trap, as the kernel reports it.
    struct perf_hit {
        /// Where the breakpoint is: the hook's trap address.
        std::uintptr_t address {};
        /// Delivered after the thread unblocked SIGTRAP, which it had blocked at the hit (Linux
        /// 5.19 and later), so the context is not where the hit was.
        bool late {};
    };

    /// The hit `info` reports if it is the trap of a hardware breakpoint hook, of this process,
    /// at any time: SIGTRAP with TRAP_PERF from a breakpoint event that carries the sig_data
    /// hw_arm() gives the address it reports. Nothing for any other signal. Async-signal-safe.
    auto perf_hit_of(const siginfo_t &info) -> std::optional<perf_hit>;

    /// Sets `uc` to resume at `slot_entry`, a slot's entry as the record holds it: on ARM32 at
    /// its address without bit 0, in the state bit 0 names, as store() resumes at a context's
    /// pc; elsewhere at the address itself.
    void resume_at_slot(ucontext_t &uc, std::uintptr_t slot_entry);
#endif

#if defined(SHNG_OS_FREEBSD) && defined(SHNG_ARCH_ARM32)
    /// Whether this 32-bit process runs under an arm64 kernel's freebsd32 layer rather than a
    /// native arm kernel. Read from the system on the first call; async-signal-safe after it.
    auto under_freebsd32() -> bool;
#endif

#if defined(SHNG_OS_FREEBSD) && (defined(SHNG_ARCH_ARM32) || defined(SHNG_ARCH_RV64))
    /// Makes the live registers that FreeBSD's sigreturn takes from the thread rather than from
    /// the frame match `uc`, the context the handler returns: under freebsd32 the APSR flags,
    /// which set_mcontext32 compares with the frame's; on RV64 the FP registers, which sigreturn
    /// does not load. The last thing a handler that may return a changed context does.
    void sync_live_registers(const ucontext_t &uc);
#endif
} // namespace shng::detail::bp
