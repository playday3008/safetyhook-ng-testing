#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/linux/maps.hpp"
#include "os/posix/regions.hpp"

// glibc 2.28 and musl 1.1.20 define it; the value is part of the kernel ABI.
#ifndef MAP_FIXED_NOREPLACE
#    define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace shng::os {
    namespace {
        // Default vm.mmap_min_addr on x86 distributions.
        constexpr std::uintptr_t min_mappable = 0x10000;

        auto errno_code() -> std::uint32_t {
            return static_cast<std::uint32_t>(errno);
        }
    } // namespace

    auto info() -> const system_info & {
        static const system_info i = []() -> system_info {
            const auto page = static_cast<std::size_t>(::sysconf(_SC_PAGESIZE));
#ifdef SHNG_ARCH_X64
            // Without an address hint above it, the kernel never maps past 47 bits, and the
            // library never passes one.
            const std::uintptr_t top = (std::uintptr_t {1} << 47) - page;
#elifdef SHNG_ARCH_ARM64
            // The user address space follows the kernel's VA_BITS, so it is read off the
            // highest mapping.
            const auto           end = detail::regions::highest_end();
            const std::uintptr_t top = detail::arm64_max_address(end ? *end : 0, page);
#elifdef SHNG_ARCH_RV64
            // Sv39, Sv48 or Sv57; read off the highest mapping like ARM64.
            const auto           end = detail::regions::highest_end();
            const std::uintptr_t top = detail::rv64_max_address(end ? *end : 0, page);
#elifdef SHNG_ARCH_X86
            const std::uintptr_t top = 0xFFFFF000;
#elifdef SHNG_ARCH_ARM32
            // TASK_SIZE is 3 GiB by default and 4 GiB under an arm64 kernel; the 4 GiB value is
            // a bound every process stays under, and a mapping above the real limit just fails.
            const std::uintptr_t top = 0xFFFFF000;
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
        void *want = reinterpret_cast<void *>(address);
        // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
        void *p = ::mmap(want,
                         size,
                         detail::to_prot(prot),
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                         -1,
                         0);
        if (p == MAP_FAILED) {
            return make_error(errc::no_memory_in_range, address, errno_code());
        }
        if (p != want) {
            // Kernels before 4.17 ignore the flag and treat the address as a hint.
            ::munmap(p, size);
            return make_error(errc::no_memory_in_range, address);
        }
        return address;
    }

#ifdef SHNG_ARCH_RV64
    // A local FENCE.I would not reach harts running other threads of the process, frozen or not;
    // riscv_flush_icache with flags 0 makes the kernel flush every hart the process runs on.
    // libgcc's and compiler-rt's __clear_cache reach it through a libc symbol musl may lack.
    // libc's syscall() is used because the raw system call helpers live in the memory policy,
    // above this layer.
    void flush_icache(std::uintptr_t address, std::size_t size) {
        // The generic syscall table number, part of the kernel ABI.
        constexpr std::int64_t k_riscv_flush_icache = 259;
#    ifdef SYS_riscv_flush_icache
        static_assert(SYS_riscv_flush_icache == k_riscv_flush_icache);
#    endif
        if (::syscall(k_riscv_flush_icache, address, address + size, 0UL) != 0) {
            // A kernel before 4.15 or a seccomp filter that denies it: the local hart at least.
            __asm__ __volatile__("fence.i" ::: "memory");
        }
    }
#endif
} // namespace shng::os
