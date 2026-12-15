#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>

#ifdef SHNG_OS_LINUX

namespace shng::test {
    /// Whether this kernel lets a process write through /proc/self/mem to its own pages that
    /// lack write permission (FOLL_FORCE). CONFIG_PROC_MEM_FORCE_PTRACE and
    /// CONFIG_PROC_MEM_NO_FORCE refuse such a write with EIO. Probed once with raw calls,
    /// independently of the library.
    inline auto kernel_forces_proc_mem_writes() -> bool {
        static const bool forces = [] -> bool {
            const int fd = ::open("/proc/self/mem", O_RDWR | O_CLOEXEC);
            REQUIRE(fd >= 0);
            const auto page = static_cast<std::size_t>(::sysconf(_SC_PAGESIZE));
            void      *m    = ::mmap(nullptr, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED) {
                ::close(fd);
                FAIL("mmap of the probe page failed");
            }
            const std::uint8_t zero = 0;
            const auto         at   = reinterpret_cast<std::uintptr_t>(m);
            // The offset is the address, which overflows a 32-bit off_t; musl's is always 64-bit.
#    ifdef __GLIBC__
            const ssize_t n = ::pwrite64(fd, &zero, 1, static_cast<off64_t>(at));
#    else
            static_assert(sizeof(off_t) == 8);
            const ssize_t n = ::pwrite(fd, &zero, 1, static_cast<off_t>(at));
#    endif
            const int err = errno;
            ::munmap(m, page);
            ::close(fd);
            if (n != 1) {
                INFO("pwrite to a read-only page through /proc/self/mem returned "
                     << n << ", errno " << err);
                REQUIRE(err == EIO);
            }
            return n == 1;
        }();
        return forces;
    }
} // namespace shng::test

#endif
