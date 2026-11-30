#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <sys/mman.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/posix/regions.hpp"

namespace shng::os {
    auto query(std::uintptr_t address) -> std::expected<region, error> {
        return detail::regions::find(address);
    }

    auto allocate(std::size_t size, access prot) -> std::expected<std::uintptr_t, error> {
        // The caller picks the protection, and a library that places code needs RWX at times.
        // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
        void *p = ::mmap(nullptr, size, detail::to_prot(prot), MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return make_error(errc::bad_allocation, 0, static_cast<std::uint32_t>(errno));
        }
        return reinterpret_cast<std::uintptr_t>(p);
    }

    void free(std::uintptr_t address, std::size_t size) {
        ::munmap(reinterpret_cast<void *>(address), size);
    }

#if !defined(SHNG_ARCH_RV64) && !(defined(SHNG_ARCH_ARM32) && defined(SHNG_OS_LINUX))
    // RV64 has its own per OS, in src/os/linux/os.cpp and src/os/freebsd/os.cpp, and ARM32
    // Linux in src/os/linux/os.cpp.
    void flush_icache(std::uintptr_t address, std::size_t size) {
        __builtin___clear_cache(reinterpret_cast<char *>(address),
                                reinterpret_cast<char *>(address + size));
    }
#endif
} // namespace shng::os
