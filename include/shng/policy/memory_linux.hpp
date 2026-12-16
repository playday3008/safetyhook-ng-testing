#pragma once

/// Linux memory policies.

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
// NOLINTNEXTLINE(misc-header-include-cycle)
#include <shng/policy/memory_posix.hpp>

namespace shng::memory {
    /// `mprotect` issued with an inline `syscall` (x64), `int $0x80` (x86) or `svc #0` (ARM64)
    /// instead of libc, so an interposed `mprotect` or `syscall()` never sees it.
    struct linux_raw_syscall {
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

    /// Protects through posix_mprotect, but writes with `pwrite` on `/proc/thread-self/mem`
    /// (`/proc/self/mem` on kernels without it), so a write never changes page protection. The
    /// descriptor is opened on first use, kept for the life of the process, and reopened after
    /// fork().
    ///
    /// Such a write ignores page protection only where the kernel forces it, and only on private
    /// memory it can copy on write, which is where code lives. A kernel built with
    /// CONFIG_PROC_MEM_FORCE_PTRACE or CONFIG_PROC_MEM_NO_FORCE, or booted with
    /// `proc_mem.force_override=ptrace` or `proc_mem.force_override=never`, refuses a process's
    /// write through this file to its own pages without write permission, code among them. On
    /// such a kernel, write() to those pages fails with errc::not_supported, and writes to
    /// writable pages still work. The policy never changes protection to get around the
    /// refusal; pick another memory policy to patch code there.
    struct linux_proc_self_mem {
        /// Like posix_mprotect::prepare, and also opens the `/proc/self/mem` descriptor, or
        /// reopens it in a forked child, and, once per process, checks whether the kernel forces
        /// writes through it. A failure to open is reported by the next write().
        SHNG_API static void prepare();
        /// Forwards to posix_mprotect::protect.
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        /// Forwards to posix_mprotect::restore.
        SHNG_API static void restore(const restore_token &token);
        /// Writes `bytes` through `/proc/self/mem`, then flushes the instruction cache.
        ///
        /// Once prepare() has found that the kernel refuses forced writes, reaching a page that
        /// lacks write permission in a private mapping, other than an I/O, PFN-map or hugetlb
        /// one, fails with errc::not_supported, os_code EIO and the address of the first byte
        /// not written. Every other failure is errc::failed_to_write with the errno at that
        /// address: an unmapped page, a shared or I/O or PFN-map mapping without write
        /// permission, which no kernel writes through this file, a hugetlb mapping without write
        /// permission, which kernels since 6.2 do not write through this file, and any failure
        /// before prepare() has run in the process, or where /proc/self/smaps cannot be read.
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    static_assert(memory_policy<linux_raw_syscall>);
    static_assert(memory_policy<linux_proc_self_mem>);
} // namespace shng::memory
