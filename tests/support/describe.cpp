#include "support/describe.hpp"

#include <cstdint>

#include <format>
#include <string>

#ifdef __linux__
#    include <charconv>
#    include <fstream>
#    include <system_error>
#elifdef _WIN32
#    include <windows.h>
#endif

namespace shng::test {
    auto maps_near([[maybe_unused]] std::uintptr_t address, [[maybe_unused]] std::uintptr_t radius)
        -> std::string {
        std::string out;
#ifdef __linux__
        const std::uintptr_t lo = address > radius ? address - radius : 0;
        const std::uintptr_t hi = address + radius < address ? UINTPTR_MAX : address + radius;
        std::ifstream        maps {"/proc/self/maps"};
        for (std::string line; std::getline(maps, line);) {
            std::uintptr_t start = 0;
            std::uintptr_t end   = 0;
            const char    *p     = line.data();
            const char    *last  = p + line.size();
            const auto     first = std::from_chars(p, last, start, 16);
            if (first.ec != std::errc {} || first.ptr == last ||
                std::from_chars(first.ptr + 1, last, end, 16).ec != std::errc {} || end <= lo ||
                start >= hi) {
                continue;
            }
            out += line;
            out += '\n';
        }
#elifdef _WIN32
        const std::uintptr_t     lo = address > radius ? address - radius : 0;
        const std::uintptr_t     hi = address + radius < address ? UINTPTR_MAX : address + radius;
        MEMORY_BASIC_INFORMATION mbi {};
        for (std::uintptr_t at = lo;
             at < hi && VirtualQuery(reinterpret_cast<const void *>(at), &mbi, sizeof(mbi)) != 0;) {
            const auto base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            out += std::format("{:#x}-{:#x} state {:#x} type {:#x} protect {:#x}\n",
                               base,
                               base + mbi.RegionSize,
                               mbi.State,
                               mbi.Type,
                               mbi.Protect);
            if (base + mbi.RegionSize <= at) {
                break;
            }
            at = base + mbi.RegionSize;
        }
#endif
        return out;
    }
} // namespace shng::test
