#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng::os {
    /// Page protection as a bit set.
    enum class access : std::uint8_t {
        none    = 0,
        read    = 1,
        write   = 2,
        execute = 4,
    };

    constexpr auto operator|(access a, access b) noexcept -> access {
        // The value is a combination of the flag bits, which the enum range check does not model.
        // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
        return static_cast<access>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b));
    }

    constexpr auto operator&(access a, access b) noexcept -> access {
        return static_cast<access>(static_cast<std::uint8_t>(a) & static_cast<std::uint8_t>(b));
    }

    constexpr auto operator~(access a) noexcept -> access {
        return static_cast<access>(static_cast<std::uint8_t>(~static_cast<std::uint8_t>(a)) & 7U);
    }

    /// True if every bit of `bit` is set in `set`.
    constexpr auto has(access set, access bit) noexcept -> bool {
        return (set & bit) == bit;
    }

    struct region {
        std::uintptr_t base;
        std::size_t    size;
        access         prot;
        bool           free;
    };

    struct system_info {
        std::size_t    page_size;
        std::size_t    allocation_granularity;
        std::uintptr_t min_address;
        std::uintptr_t max_address;
    };

    SHNG_API auto info() -> const system_info &;

    /// Describes the run of pages around `address` that share state and protection.
    SHNG_API auto query(std::uintptr_t address) -> std::expected<region, error>;

    SHNG_API auto allocate(std::size_t size, access prot) -> std::expected<std::uintptr_t, error>;

    /// Exact placement: fails with errc::no_memory_in_range unless the mapping lands at `address`.
    SHNG_API auto allocate_at(std::uintptr_t address, std::size_t size, access prot)
        -> std::expected<std::uintptr_t, error>;

    SHNG_API void free(std::uintptr_t address, std::size_t size);

    /// Makes instructions written to `[address, address + size)` visible to instruction fetch on
    /// every core. On RV64 that takes the kernel: Linux has the `riscv_flush_icache` system call.
    /// FreeBSD has none, so this maps a read-execute page and reads it, and the fault has the
    /// kernel's pmap run FENCE.I on every hart (`pmap_sync_icache`). That costs an mmap, a page
    /// fault, an SBI request to every other hart and a munmap per call, and rests on how the
    /// riscv pmap enters executable mappings, not on a documented interface. If the page cannot
    /// be mapped, only the calling hart is flushed.
    SHNG_API void flush_icache(std::uintptr_t address, std::size_t size);
} // namespace shng::os
