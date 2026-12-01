#pragma once

/// FreeBSD memory policies. memory::posix_mprotect, the default, is declared in
/// memory_posix.hpp.

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
// Only reached from memory.hpp, whose include guard makes this a no-op.
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/memory.hpp>
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <safetyhook-ng/policy/memory_posix.hpp>

namespace shng::memory {
    /// `mprotect` (`SYS_mprotect`, 74) issued with an inline `syscall` (x64), `int $0x80`
    /// (x86), `svc #0` (ARM64 and ARM32) or `ecall` (RV64) instead of libc, so an interposed
    /// `mprotect` or `syscall()` never sees it. FreeBSD reports a failed call with the carry
    /// flag (t0 on RV64) set and a positive errno in the result register, which becomes the
    /// error's os_code as with posix_mprotect. On ARM32 the same trap serves a native arm kernel
    /// and a 32-bit process under an arm64 kernel.
    struct freebsd_raw_syscall {
        /// Same contract as posix_mprotect::prepare.
        SHNG_API static void prepare();
        /// Same contract as posix_mprotect::protect.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Same contract as posix_mprotect::restore.
        SHNG_API static void restore(const restore_token &token);
        /// Same contract as posix_mprotect::write.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// Protects through posix_mprotect, but writes with `pwrite` on `/proc/curproc/mem`, which
    /// ignores page protection, so a write never changes it. Needs procfs mounted at `/proc`.
    /// The descriptor is opened on first use, kept for the life of the process, and reopened
    /// after fork().
    struct freebsd_procfs_mem {
        /// Like posix_mprotect::prepare, and also opens the `/proc/curproc/mem` descriptor, or
        /// reopens it in a forked child. A failure to open, such as procfs not being mounted,
        /// is reported by the next write().
        SHNG_API static void prepare();
        /// Forwards to posix_mprotect::protect.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Forwards to posix_mprotect::restore.
        SHNG_API static void restore(const restore_token &token);
        /// Writes `bytes` through `/proc/curproc/mem`, then flushes the instruction cache.
        /// Fails with errc::failed_to_write and the errno of the open if the file cannot be
        /// opened, or of the write if it stops short.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    static_assert(memory_policy<freebsd_raw_syscall>);
    static_assert(memory_policy<freebsd_procfs_mem>);
} // namespace shng::memory
