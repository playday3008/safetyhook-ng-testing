#pragma once

#include <cstdint>

#include <expected>
#include <format>
#include <span>
#include <string>

#include <shng/error.hpp>

namespace shng::test {
    /// The mappings of this process that start or end within `radius` of `address`, one
    /// /proc/self/maps line each on Linux, one VirtualQuery region (base, end, state, type,
    /// protection) each on Windows. Empty elsewhere.
    auto maps_near(std::uintptr_t address, std::uintptr_t radius) -> std::string;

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
