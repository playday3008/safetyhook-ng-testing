#include <cstddef>
#include <cstdint>
#include <cstring>

#include <span>

#include <windows.h>

#include <shng/os.hpp>

#include "engine/breakpoint_registry.hpp"
#include "engine/readable.hpp"

namespace shng::os {
    namespace {
        auto make_info() -> system_info {
            SYSTEM_INFO si {};
            GetSystemInfo(&si);
            return system_info {
                .page_size              = si.dwPageSize,
                .allocation_granularity = si.dwAllocationGranularity,
                .min_address = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress),
                .max_address = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress),
            };
        }

        auto from_native(DWORD native) -> access {
            if ((native & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
                return access::none;
            }
            switch (native & 0xFFU) {
                case PAGE_READONLY:
                    return access::read;
                case PAGE_READWRITE:
                case PAGE_WRITECOPY:
                    return access::read | access::write;
                case PAGE_EXECUTE:
                    return access::execute;
                case PAGE_EXECUTE_READ:
                    return access::read | access::execute;
                case PAGE_EXECUTE_READWRITE:
                case PAGE_EXECUTE_WRITECOPY:
                    return access::read | access::write | access::execute;
                default:
                    return access::none;
            }
        }

        auto to_native(access prot) -> DWORD {
            const bool x = has(prot, access::execute);
            const bool w = has(prot, access::write);
            const bool r = has(prot, access::read);
            if (x) {
                if (w) {
                    return PAGE_EXECUTE_READWRITE;
                }
                return r ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
            }
            if (w) {
                return PAGE_READWRITE;
            }
            return r ? PAGE_READONLY : PAGE_NOACCESS;
        }
    } // namespace

    auto info() -> const system_info & {
        static const system_info cached = make_info();
        return cached;
    }

    auto query(std::uintptr_t address) -> std::expected<region, error> {
        MEMORY_BASIC_INFORMATION mbi {};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) {
            return make_error(errc::failed_to_query, address, GetLastError());
        }
        const bool is_free = mbi.State == MEM_FREE;
        return region {
            .base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress),
            .size = mbi.RegionSize,
            .prot = is_free ? access::none : from_native(mbi.Protect),
            .free = is_free,
        };
    }

    auto allocate(std::size_t size, access prot) -> std::expected<std::uintptr_t, error> {
        void *p = VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, to_native(prot));
        if (p == nullptr) {
            return make_error(errc::bad_allocation, 0, GetLastError());
        }
        return reinterpret_cast<std::uintptr_t>(p);
    }

    auto allocate_at(std::uintptr_t address, std::size_t size, access prot)
        -> std::expected<std::uintptr_t, error> {
        if (address % info().allocation_granularity != 0) {
            return make_error(errc::no_memory_in_range, address);
        }
        void *p = VirtualAlloc(reinterpret_cast<void *>(address),
                               size,
                               MEM_RESERVE | MEM_COMMIT,
                               to_native(prot));
        if (p == nullptr) {
            return make_error(errc::no_memory_in_range, address, GetLastError());
        }
        return reinterpret_cast<std::uintptr_t>(p);
    }

    void free(std::uintptr_t address, std::size_t /*size*/) {
        VirtualFree(reinterpret_cast<void *>(address), 0, MEM_RELEASE);
    }

    void flush_icache(std::uintptr_t address, std::size_t size) {
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(address), size);
    }
} // namespace shng::os

namespace shng::detail::bp {
    auto peek(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t {
        const std::size_t n = readable(address, out.size());
        std::memcpy(out.data(), reinterpret_cast<const void *>(address), n);
        return n;
    }
} // namespace shng::detail::bp
