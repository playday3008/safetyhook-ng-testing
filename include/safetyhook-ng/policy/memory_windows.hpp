#pragma once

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

/// Windows memory policies.

namespace shng::memory {
    /// VirtualProtect plus memcpy.
    struct win_virtual {
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        SHNG_API static void restore(const restore_token &token);
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// NtProtectVirtualMemory (resolved from ntdll once) plus memcpy. Protects through a real
    /// handle to the current process, opened once and never closed, rather than the
    /// pseudo-handle, so a hook on NtProtectVirtualMemory that denies pseudo-handle calls
    /// (VMProtect's does for its own pages) does not stop it.
    struct win_nt {
        /// Resolves ntdll entry points outside any thread freeze. Call before freezing threads.
        SHNG_API static void prepare();
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        SHNG_API static void restore(const restore_token &token);
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// Nt first, VirtualProtect when the Nt path is unavailable or fails. Platform default.
    struct win_nt_fallback {
        /// Resolves ntdll entry points outside any thread freeze. Call before freezing threads.
        SHNG_API static void prepare();
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        SHNG_API static void restore(const restore_token &token);
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// Protection through win_nt_fallback, bytes through WriteProcessMemory on the current process.
    struct win_write_process_memory {
        /// Resolves ntdll entry points outside any thread freeze. Call before freezing threads.
        SHNG_API static void prepare();
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        SHNG_API static void restore(const restore_token &token);
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    /// Protection through win_nt_fallback, bytes through NtWriteVirtualMemory.
    struct win_nt_write {
        /// Resolves ntdll entry points outside any thread freeze. Call before freezing threads.
        SHNG_API static void prepare();
        SHNG_API static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error>;
        SHNG_API static void restore(const restore_token &token);
        SHNG_API static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error>;
    };

    static_assert(memory_policy<win_virtual>);
    static_assert(memory_policy<win_nt>);
    static_assert(memory_policy<win_nt_fallback>);
    static_assert(memory_policy<win_write_process_memory>);
    static_assert(memory_policy<win_nt_write>);
} // namespace shng::memory
