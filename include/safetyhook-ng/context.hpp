#pragma once

#include <safetyhook-ng/config.hpp>

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_X86)
#    include <safetyhook-ng/arch/x86/context.hpp>
#endif

namespace shng {
#if defined(SHNG_ARCH_X64)
    /// Register context a mid-hook callback receives on this architecture.
    using context = x86::context64;
#elif defined(SHNG_ARCH_X86)
    /// Register context a mid-hook callback receives on this architecture.
    using context = x86::context32;
#endif
} // namespace shng
