#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>

#include <safetyhook-ng/error.hpp>

namespace shng::detail::elf {
    /// One PT_LOAD segment as mapped: `start` is rounded down to a page.
    struct segment {
        std::uintptr_t start {};
        std::uintptr_t end {};
        /// Every page of the segment was mapped and readable when the module was looked up.
        bool readable {};
    };

    /// Segments beyond this many are left out, so pointers into them are rejected.
    inline constexpr std::size_t max_segments = 16;

    /// A loaded module, copied out of dl_iterate_phdr.
    struct module_view {
        /// The load bias (l_addr): what is added to a link-time address.
        std::uintptr_t bias {};
        /// dlpi_name: the path the module was loaded from, empty for the main executable.
        const char *name {};
        /// True for the main executable, the first entry dl_iterate_phdr reports.
        bool                              main {};
        std::uintptr_t                    dynamic {};
        std::size_t                       dynamic_size {};
        std::array<segment, max_segments> segments {};
        std::size_t                       segment_count {};
    };

    /// The loaded module with a PT_LOAD segment containing `address`. Each segment's
    /// readability comes from os::query. Fails with errc::invalid_argument if there is none.
    auto find_module(std::uintptr_t address) -> std::expected<module_view, error>;

    /// True if `[address, address + size)` lies in one of the module's segments, and, with
    /// `need_read`, one that is readable.
    auto contains(const module_view &m, std::uintptr_t address, std::size_t size, bool need_read)
        -> bool;

    /// A d_ptr value of the dynamic section as an address of `size` readable bytes. glibc
    /// relocates most d_ptr values in place by the load bias and other loaders do not, so the
    /// value is taken as is if that lies in the module, else biased. 0 if neither does.
    auto dyn_address(const module_view &m, std::uintptr_t value, std::size_t size)
        -> std::uintptr_t;
} // namespace shng::detail::elf
