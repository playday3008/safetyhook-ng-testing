#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <expected>
#include <sys/mman.h>
#include <unistd.h>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#ifdef SHNG_ARCH_ARM32
#    include <machine/sysarch.h>
#endif

#include "os/freebsd/vmmap.hpp"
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
            // Sv39 by default, Sv48 with vm.pmap.mode=1; read off the highest mapping.
            const auto           end = detail::regions::highest_end();
            const std::uintptr_t top = detail::rv64_max_address(end ? *end : 0, page);
#elifdef SHNG_ARCH_X86
            // The user limit of a native i386 kernel; a 32-bit process on amd64 has a higher
            // one, so this is safe for both.
            const std::uintptr_t top = 0xFFC00000 - page;
#elifdef SHNG_ARCH_ARM32
            // An arm kernel or the freebsd32 layer of an arm64 one; read off the highest mapping.
            const auto end = detail::regions::highest_end();
            const auto top = static_cast<std::uintptr_t>(
                detail::freebsd_arm32_max_address(end ? *end : 0, page));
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

#ifdef SHNG_ARCH_RV64
    // A local FENCE.I would not reach harts that run, or later run, other threads of the
    // process, and FreeBSD has no system call for this: sysarch() on riscv is ENOTSUP and
    // compiler-rt's __clear_cache aborts there. But the riscv pmap_enter() calls
    // pmap_sync_icache() for every executable mapping it enters, which runs FENCE.I on this hart
    // and has the SBI run it on every other hart of the system (sys/riscv/riscv/pmap.c). So the
    // flush maps a fresh read-execute page and reads it: the fault enters it with
    // VM_PROT_EXECUTE. The whole instruction cache is flushed, whatever the range.
    void flush_icache(std::uintptr_t /*address*/, std::size_t /*size*/) {
        const std::size_t page = info().page_size;
        void *p = ::mmap(nullptr, page, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) {
            // Out of memory: the local hart at least.
            __asm__ __volatile__("fence.i" ::: "memory");
            return;
        }
        static_cast<void>(*static_cast<volatile const std::uint8_t *>(p));
        ::munmap(p, page);
    }
#endif

#ifdef SHNG_ARCH_ARM32
    // ARMv7 user mode has no instruction-cache maintenance (ICIMVAU is PL1 only), so the kernel
    // does it. An arm kernel's sysarch runs sync_icache (sys/arm/arm/sys_machdep.c): DCCMVAC
    // and ICIMVAU per line, then BPIALLIS. An SMP kernel maps normal memory shareable
    // (pmap_set_tex in sys/arm/arm/pmap-v6.c), so the multiprocessing extensions broadcast these
    // to every core. An arm64 kernel's freebsd32_sysarch (sys/arm64/arm64/freebsd32_machdep.c)
    // runs arm64_icache_sync_range_checked (cpufunc_asm.S): DC CVAU per line, then IC IALLUIS,
    // which reaches every core of the inner shareable domain. libc's sysarch() is a bare system
    // call stub.
    void flush_icache(std::uintptr_t address, std::size_t size) {
        arm_sync_icache_args args {.addr = address, .len = size};
        if (::sysarch(ARM_SYNC_ICACHE, &args) != 0) {
            // The most this core can do on its own: complete the writes and refetch.
            __asm__ __volatile__("dsb ish\n\t"
                                 "isb" ::
                                     : "memory");
        }
    }
#endif
} // namespace shng::os
