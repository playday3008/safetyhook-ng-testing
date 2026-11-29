#pragma once

#include <cstdint>

#include <algorithm>
#include <bit>
#include <expected>
#include <sys/mman.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::detail {
    /// PROT_* bits for an access set.
    constexpr auto to_prot(os::access a) noexcept -> int {
        int prot = PROT_NONE;
        if (os::has(a, os::access::read)) {
            prot |= PROT_READ;
        }
        if (os::has(a, os::access::write)) {
            prot |= PROT_WRITE;
        }
        if (os::has(a, os::access::execute)) {
            prot |= PROT_EXEC;
        }
        return prot;
    }

    /// The highest address the library uses on AArch64 Linux, given the end of the highest
    /// mapping of the process (0 if none is known): a user address space of the next power of
    /// two at or above that end, at most 48 bits, less a page. TASK_SIZE is a power of two set
    /// by the kernel's VA_BITS (39 on some 4 KiB-page kernels, 48 on most) and the stack is
    /// mapped just below it. A kernel with 52-bit addresses maps nothing above 48 bits without
    /// an address hint there, and the library never passes one.
    constexpr auto arm64_max_address(std::uint64_t highest_end, std::uint64_t page) noexcept
        -> std::uint64_t {
        constexpr std::uint64_t cap = std::uint64_t {1} << 48;
        if (highest_end == 0 || highest_end > cap) {
            return cap - page;
        }
        return std::min(cap, std::bit_ceil(highest_end)) - page;
    }
} // namespace shng::detail

namespace shng::detail::maps {
    /// The proc files a query reads: `self`, or `thread` if `self` cannot be opened or lists
    /// nothing, which happens once the thread-group leader has exited as a zombie while other
    /// threads run. A read error after `self` opened is reported and `thread` is not tried, as
    /// part of `self` may already have been seen. `thread` may be null.
    struct sources {
        const char *self;
        const char *thread;
    };

    /// /proc/self first: qemu-user emulates only that one, and its /proc/thread-self/maps lists
    /// the emulator's host mappings, where guest code is not executable. /proc/thread-self
    /// needs Linux 3.17.
    inline constexpr sources k_maps {.self = "/proc/self/maps", .thread = "/proc/thread-self/maps"};
    inline constexpr sources k_smaps {.self   = "/proc/self/smaps",
                                      .thread = "/proc/thread-self/smaps"};

    /// Describes the mapping that contains `address`, merged with neighbouring mappings that
    /// touch it and share its protection, or the gap around `address` as a free region.
    /// Streams the maps file through a stack buffer and never touches the heap.
    auto find(std::uintptr_t address, const sources &from = k_maps)
        -> std::expected<os::region, error>;

    /// The end of the highest mapping of the process, or 0 if it lists none. Reads the maps
    /// file as find() does.
    auto highest_end() -> std::expected<std::uintptr_t, error>;

    /// Whether the mapping that contains an address has the AArch64 BTI guard (PROT_BTI, listed
    /// as `bt` in the VmFlags of /proc/<pid>/smaps), and the end of the run of touching mappings
    /// that all have it or all lack it.
    struct guard_run {
        bool           guarded;
        std::uintptr_t end;
    };

    /// The guard_run at `address`, streamed from the smaps file as find() streams the maps file.
    /// An address in no mapping, or a kernel without smaps (CONFIG_PROC_PAGE_MONITOR=n), gives
    /// an unguarded run that never ends. qemu-user lists no `bt` flag, so under it every
    /// mapping reads unguarded.
    auto bti_guard(std::uintptr_t address, const sources &from = k_smaps)
        -> std::expected<guard_run, error>;
} // namespace shng::detail::maps
