#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <concepts>
#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::memory {
    /// Previous protection of up to four page runs, handed back to restore().
    struct restore_token {
        struct entry {
            std::uintptr_t base;
            std::size_t    size;
            std::uint32_t  native;
        };

        std::array<entry, 4> entries {};
        std::uint8_t         count {};
    };

    /// A memory policy changes page protection and writes code bytes.
    template<class P>
    concept memory_policy = requires(std::uintptr_t                a,
                                     std::size_t                   n,
                                     os::access                    p,
                                     const restore_token          &t,
                                     std::span<const std::uint8_t> b) {
        { P::protect(a, n, p) } -> std::same_as<std::expected<restore_token, error>>;
        { P::restore(t) } -> std::same_as<void>;
        /// Protects, copies, restores and flushes the instruction cache.
        { P::write(a, b) } -> std::same_as<std::expected<void, error>>;
    };

    namespace detail {
        /// Declaration-only memory_policy, used to state concepts over other policies.
        /// Never instantiated and never defined.
        struct archetype {
            static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
                -> std::expected<restore_token, error>;
            static void restore(const restore_token &token);
            static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
                -> std::expected<void, error>;
        };
    } // namespace detail

    static_assert(memory_policy<detail::archetype>);
} // namespace shng::memory

#ifdef SHNG_OS_WINDOWS
#    include <safetyhook-ng/policy/memory_windows.hpp>
#else
#    include <safetyhook-ng/policy/memory_posix.hpp>
#endif

#ifdef SHNG_OS_LINUX
#    include <safetyhook-ng/policy/memory_linux.hpp>
#elifdef SHNG_OS_FREEBSD
#    include <safetyhook-ng/policy/memory_freebsd.hpp>
#endif
