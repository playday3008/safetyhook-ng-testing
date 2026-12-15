#pragma once

/// Memory policies shared by the POSIX systems.

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/os.hpp>
// Only reached from memory.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <shng/policy/memory.hpp>

namespace shng::memory {
    /// `mprotect` from libc plus memcpy. The default on Linux and FreeBSD.
    struct posix_mprotect {
        /// Runs the lazy initialisation that protect() and write() depend on, so none of it
        /// happens while other threads are frozen.
        SHNG_API static void prepare();
        /// Records the protection of every page run in the range, then applies `prot` to all of it.
        /// On AArch64 Linux, executable pages with the BTI guard (`bt` in /proc/self/smaps) keep
        /// PROT_BTI, both under `prot` and once restored. A kernel without smaps or without the
        /// `bt` flag reads every page as unguarded, so there the guard is dropped as by a plain
        /// mprotect. Fails with errc::failed_to_protect if the range has unmapped pages or more
        /// than four runs (pages with and without the guard count as separate runs).
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Puts back the exact protection each run had, PROT_NONE and PROT_BTI included.
        SHNG_API static void restore(const restore_token &token);
        /// Makes the range RWX, copies `bytes`, restores the old protection and flushes the
        /// instruction cache.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    static_assert(memory_policy<posix_mprotect>);
} // namespace shng::memory
