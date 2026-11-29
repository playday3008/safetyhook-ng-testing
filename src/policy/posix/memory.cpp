#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>
#include <sys/mman.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "policy/posix/mprotect_core.hpp"

namespace shng::memory {
    namespace {
        auto libc_mprotect(std::uintptr_t address, std::size_t size, int prot) -> int {
            // The caller picks the protection, and a library that places code needs RWX at times.
            // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
            if (::mprotect(reinterpret_cast<void *>(address), size, prot) == 0) {
                return 0;
            }
            return errno;
        }
    } // namespace

    void posix_mprotect::prepare() {
        // info() is a function-local static: its first call may take the guard lock.
        static_cast<void>(os::info());
    }

    auto posix_mprotect::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return shng::detail::mprotect_core::protect_with<&libc_mprotect>(address, size, prot);
    }

    void posix_mprotect::restore(const restore_token &token) {
        shng::detail::mprotect_core::restore_with<&libc_mprotect>(token);
    }

    auto posix_mprotect::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return shng::detail::mprotect_core::write_with<&libc_mprotect>(address, bytes);
    }
} // namespace shng::memory
