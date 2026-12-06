#pragma once

#include <csignal>
#include <cstdint>

#include <ucontext.h>

/// What the POSIX trap handler needs from each OS and architecture.
namespace shng::detail::bp {
    /// The address of the trap instruction if the signal `info` describes can be a software
    /// breakpoint trap taken at the context `uc`, else 0. The kernel's siginfo is told apart
    /// from a signal a process sent; whether the trap is a breakpoint hook's is for the
    /// registry to say. On ARM32 bit 0 is set when the trap was taken in Thumb state
    /// (trap_code() clears it).
    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t;
} // namespace shng::detail::bp
