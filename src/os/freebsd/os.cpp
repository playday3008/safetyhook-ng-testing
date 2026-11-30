#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <sys/mman.h>
#include <unistd.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/posix/regions.hpp"

namespace shng::os {
    namespace {
        // security.bsd.map_at_zero is 0 by default; the same floor as on Linux.
        constexpr std::uintptr_t min_mappable = 0x10000;
    } // namespace

    auto info() -> const system_info & {
        static const system_info i = []() -> system_info {
            const auto page = static_cast<std::size_t>(::sysconf(_SC_PAGESIZE));
#ifdef SHNG_ARCH_X64
            // Without LA57 and an address hint above it, the kernel never maps past 47 bits,
            // and the library never passes one.
            const std::uintptr_t top = (std::uintptr_t {1} << 47) - page;
#elifdef SHNG_ARCH_ARM64
            const std::uintptr_t top = (std::uintptr_t {1} << 48) - page;
#elifdef SHNG_ARCH_RV64
            // Sv39, the FreeBSD riscv default.
            const std::uintptr_t top = (std::uintptr_t {1} << 38) - page;
#elifdef SHNG_ARCH_X86
            // The user limit of a native i386 kernel; a 32-bit process on amd64 has a higher
            // one, so this is safe for both.
            const std::uintptr_t top = 0xFFC00000 - page;
#else
#    error "safetyhook-ng: no address space limit for this architecture"
#endif
            return system_info {
                .page_size              = page,
                .allocation_granularity = page,
                .min_address            = min_mappable,
                .max_address            = top,
            };
        }();
        return i;
    }

    auto allocate_at(std::uintptr_t address, std::size_t size, access prot)
        -> std::expected<std::uintptr_t, error> {
        // MAP_EXCL refuses an occupied range instead of replacing it.
        // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
        const void *p = ::mmap(reinterpret_cast<void *>(address),
                               size,
                               detail::to_prot(prot),
                               MAP_PRIVATE | MAP_ANON | MAP_FIXED | MAP_EXCL,
                               -1,
                               0);
        if (p == MAP_FAILED) {
            return make_error(errc::no_memory_in_range, address, static_cast<std::uint32_t>(errno));
        }
        return address;
    }
} // namespace shng::os
