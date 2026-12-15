#pragma once

#include <cstdint>

#include <algorithm>
#include <bit>
#include <expected>

#include <shng/error.hpp>
#include <shng/os.hpp>

#include "os/posix/regions.hpp"

namespace shng::detail {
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

    /// Where an ARM kernel and the compat layer of an arm64 kernel map the vectors page (the kuser
    /// helpers): at 0xFFFF0000, above the stack.
    inline constexpr std::uintptr_t k_arm_vectors = 0xFFFF'0000U;

    /// The highest address the library uses on ARM32 Linux, given the end of the highest
    /// mapping of the process other than the vectors page (0 if none is known): that end
    /// rounded up to a GiB, at most 4 GiB, less a page. TASK_SIZE follows the kernel's
    /// VMSPLIT (3 GiB less the 16 MiB module area by default, or 2 GiB or 1 GiB less it) and
    /// the stack is mapped just below it; under an arm64 kernel it is 4 GiB (less a page with
    /// 4 KiB pages). With nothing known it is 4 GiB less a page, as on x86.
    constexpr auto arm32_max_address(std::uint64_t highest_end, std::uint64_t page) noexcept
        -> std::uint64_t {
        constexpr std::uint64_t gib = std::uint64_t {1} << 30;
        constexpr std::uint64_t cap = std::uint64_t {1} << 32;
        if (highest_end == 0) {
            return cap - page;
        }
        return std::min(cap, (highest_end + gib - 1) / gib * gib) - page;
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

    /// /proc/self comes first because every kernel has it. /proc/thread-self (Linux 3.17) is
    /// read when self cannot be opened or lists nothing, as once the thread-group leader is a
    /// zombie.
    inline constexpr sources k_maps {.self = "/proc/self/maps", .thread = "/proc/thread-self/maps"};
    inline constexpr sources k_smaps {
        .self   = "/proc/self/smaps",
        .thread = "/proc/thread-self/smaps",
    };

    /// Calls `fn` for each mapping listed in the maps file `from` until it returns false.
    /// Streams the file through a stack buffer and never touches the heap.
    auto for_each_mapping(const sources &from, regions::mapping_fn fn)
        -> std::expected<void, error>;

    /// regions::find over the maps file `from`.
    auto find(std::uintptr_t address, const sources &from = k_maps)
        -> std::expected<os::region, error>;

    /// regions::highest_end, which reads k_maps.
    using regions::highest_end;

    /// Whether the mapping that contains an address has the AArch64 BTI guard (PROT_BTI, listed
    /// as `bt` in the VmFlags of /proc/<pid>/smaps), and the end of the run of touching mappings
    /// that all have it or all lack it.
    struct guard_run {
        bool           guarded;
        std::uintptr_t end;
    };

    /// The guard_run at `address`, streamed from the smaps file as find() streams the maps file.
    /// An address in no mapping, or a kernel without smaps (CONFIG_PROC_PAGE_MONITOR=n), gives
    /// an unguarded run that never ends. A kernel that lists no `bt` flag reads every mapping as
    /// unguarded, so there the run ends at the first gap.
    auto bti_guard(std::uintptr_t address, const sources &from = k_smaps)
        -> std::expected<guard_run, error>;

    /// Whether the mapping that contains `address` is private memory the kernel copies on
    /// write: `p` in its permissions and none of the `io`, `pf` or `ht` VmFlags (VM_IO,
    /// VM_PFNMAP, VM_HUGETLB) in the smaps file `from`. A forced write (FOLL_FORCE) to a page
    /// without write permission can reach only such a mapping. False for an address in no
    /// mapping, or where smaps lists no VmFlags; fails with errc::failed_to_query if the smaps
    /// file cannot be opened or read. Streams the file as find() does.
    auto private_memory(std::uintptr_t address, const sources &from = k_smaps)
        -> std::expected<bool, error>;
} // namespace shng::detail::maps
