#pragma once

#include <cstdint>

#include <charconv>
#include <expected>
#include <format>
#include <span>
#include <string>

#include <shng/error.hpp>

#ifdef __linux__
#    include <fstream>
#endif

namespace shng::test {
    /// The mappings of this process that start or end within `radius` of `address`, one
    /// /proc/self/maps line each. Empty off Linux.
    inline auto maps_near([[maybe_unused]] std::uintptr_t address,
                          [[maybe_unused]] std::uintptr_t radius) -> std::string {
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
#endif
        return out;
    }

    /// Everything an error records, for INFO. A failure to find memory in range also lists the
    /// mappings within 32 MiB of its address.
    inline auto describe(const error &e) -> std::string {
        std::string out =
            std::format("{} at {:#x}, os_code {}", to_string(e.code), e.address, e.os_code);
        for (const attempt &a : std::span {e.attempts}.first(e.attempt_count)) {
            out += std::format("\n  tried {}: {} at {:#x}",
                               to_string(a.form),
                               to_string(a.code),
                               a.address);
        }
        bool near_miss = e.code == errc::no_memory_in_range;
        for (const attempt &a : std::span {e.attempts}.first(e.attempt_count)) {
            near_miss = near_miss || a.code == errc::no_memory_in_range;
        }
        if (near_miss && e.address != 0) {
            out += "\nmappings near the address:\n";
            out += maps_near(e.address, std::uintptr_t {32} << 20U);
        }
        return out;
    }

    /// describe() of a failed result, or "ok".
    template<typename T>
    auto describe(const std::expected<T, error> &r) -> std::string {
        return r ? std::string {"ok"} : describe(r.error());
    }
} // namespace shng::test
