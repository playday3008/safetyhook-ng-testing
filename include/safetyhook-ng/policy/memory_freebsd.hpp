#pragma once

/// FreeBSD memory policies. memory::posix_mprotect, the default, is declared in
/// memory_posix.hpp.

#include <safetyhook-ng/config.hpp>
// Only reached from memory.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/memory.hpp>
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/memory_posix.hpp>
