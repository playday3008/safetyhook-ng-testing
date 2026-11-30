#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <algorithm>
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
            // TASK_SIZE depends on the kernel's split; read off the highest mapping like ARM64,
            // passing over the vectors page that sits above it.
            std::uintptr_t end = 0;
            const auto     walk =
                detail::regions::for_each_mapping([&](const detail::regions::mapping &m) -> bool {
                    if (m.base != detail::k_arm_vectors) {
                        end = std::max(end, m.end);
                    }
                    return true;
                });
            const auto top =
                static_cast<std::uintptr_t>(detail::arm32_max_address(walk ? end : 0, page));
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

#ifdef SHNG_ARCH_ARM32
    // The ARM private cacheflush system call, made directly rather than through libgcc's or
    // compiler-rt's __clear_cache. An ARM kernel runs v7_coherent_user_range
    // (arch/arm/mm/cache-v7.S): DCCMVAU and ICIMVAU per line, which the multiprocessing
    // extensions broadcast to the inner shareable domain, so every core sees the new code. An
    // arm64 kernel runs it through compat_arm_syscall as caches_clean_inval_user_pou, whose DC
    // CVAU and IC IVAU ARMv8 broadcasts the same way.
    void flush_icache(std::uintptr_t address, std::size_t size) {
        // __ARM_NR_BASE + 2, part of the kernel ABI.
        constexpr std::uintptr_t k_cacheflush = 0x0F'0002;
#    ifdef __ARM_NR_cacheflush
        static_assert(__ARM_NR_cacheflush == k_cacheflush);
#    endif
        // The number travels in r7, the range and flags (0) in r0-r2 and the result comes back
        // in r0; the kernel preserves every other register. r7 is the frame pointer in Thumb
        // code, so it is parked in r12 around the trap instead of being named as an operand.
        // NOLINTBEGIN(misc-const-correctness)
        register std::uintptr_t r0 __asm__("r0") = address;
        register std::uintptr_t r1 __asm__("r1") = address + size;
        register std::uintptr_t r2 __asm__("r2") = 0;
        // NOLINTEND(misc-const-correctness)
        __asm__ __volatile__("mov r12, r7\n\t"
                             "mov r7, %[nr]\n\t"
                             "svc #0\n\t"
                             "mov r7, r12"
                             : "+r"(r0)
                             : [nr] "r"(k_cacheflush), "r"(r1), "r"(r2)
                             : "r12", "memory");
        if (r0 != 0) {
            // A seccomp filter that denies it. User mode has no instruction-cache maintenance
            // on ARMv7, so the most this core can do is complete the writes and refetch.
            __asm__ __volatile__("dsb ish\n\t"
                                 "isb" ::
                                     : "memory");
        }
    }
#endif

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
