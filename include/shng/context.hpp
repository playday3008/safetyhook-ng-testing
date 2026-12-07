#pragma once

#include <shng/config.hpp>

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_X86)
#    include <shng/arch/x86/context.hpp>
#elifdef SHNG_ARCH_ARM64
#    include <shng/arch/arm64/context.hpp>
#elifdef SHNG_ARCH_RV64
#    include <shng/arch/rv64/context.hpp>
#elifdef SHNG_ARCH_ARM32
#    include <shng/arch/arm32/context.hpp>
#endif

namespace shng {
#ifdef SHNG_ARCH_X64
    /// Register context a mid-hook callback receives on this architecture.
    using context = x86::context64;
#elifdef SHNG_ARCH_X86
    /// Register context a mid-hook callback receives on this architecture.
    using context = x86::context32;
#elifdef SHNG_ARCH_ARM64
    /// Register context a mid-hook callback receives on this architecture.
    using context = arm64::context;
#elifdef SHNG_ARCH_RV64
    /// Register context a mid-hook callback receives on this architecture.
    using context = rv64::context;
#elifdef SHNG_ARCH_ARM32
    /// Register context a mid-hook callback receives on this architecture.
    using context = arm32::context;
#endif
} // namespace shng
