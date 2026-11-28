#pragma once

/// Linux memory policies.

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

namespace shng::memory {
    /// `mprotect` from libc plus memcpy. The Linux default.
    struct posix_mprotect {
        /// Records the protection of every page run in the range, then applies `prot` to all of it.
        /// Fails with errc::failed_to_protect if the range has unmapped pages or more than four
        /// runs.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Puts back the exact protection each run had, PROT_NONE included.
        SHNG_API static void restore(const restore_token &token);
        /// Makes the range RWX, copies `bytes`, restores the old protection and flushes the
        /// instruction cache.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// `mprotect` issued with an inline `syscall` (x64) or `int $0x80` (x86) instead of libc, so
    /// an interposed `mprotect` or `syscall()` never sees it.
    struct linux_raw_syscall {
        /// Same contract as posix_mprotect::protect.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Same contract as posix_mprotect::restore.
        SHNG_API static void restore(const restore_token &token);
        /// Same contract as posix_mprotect::write.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// Protects through posix_mprotect, but writes with `pwrite` on `/proc/self/mem`, which
    /// ignores page protection, so a write never changes it. The descriptor is opened on first
    /// use and kept for the life of the process.
    struct linux_proc_self_mem {
        /// Forwards to posix_mprotect::protect.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Forwards to posix_mprotect::restore.
        SHNG_API static void restore(const restore_token &token);
        /// Writes `bytes` through `/proc/self/mem`, then flushes the instruction cache.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    static_assert(memory_policy<posix_mprotect>);
    static_assert(memory_policy<linux_raw_syscall>);
    static_assert(memory_policy<linux_proc_self_mem>);
} // namespace shng::memory
