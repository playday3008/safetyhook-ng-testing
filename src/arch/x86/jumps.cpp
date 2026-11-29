#include "arch/x86/jumps.hpp"

#include <limits>

namespace shng::detail::x86 {
    namespace {
        auto rel32(std::uintptr_t from_next, std::uintptr_t to) -> std::uint32_t {
            return static_cast<std::uint32_t>(to - from_next);
        }
    } // namespace

    auto fits_rel32(std::uintptr_t from_next, std::uintptr_t to) -> bool {
#ifdef SHNG_ARCH_X64
        const auto delta = static_cast<std::int64_t>(to - from_next);
        return delta >= std::numeric_limits<std::int32_t>::min() &&
               delta <= std::numeric_limits<std::int32_t>::max();
#else
        static_cast<void>(from_next);
        static_cast<void>(to);
        return true;
#endif
    }

    auto encode_jmp_rel32(std::uintptr_t at, std::uintptr_t to)
        -> std::expected<std::array<std::uint8_t, k_rel32_size>, error> {
        if (!fits_rel32(at + k_rel32_size, to)) {
            return make_error(errc::ip_relative_out_of_range, at);
        }
        const std::uint32_t rel = rel32(at + k_rel32_size, to);
        return std::array<std::uint8_t, k_rel32_size> {0xE9,
                                                       static_cast<std::uint8_t>(rel),
                                                       static_cast<std::uint8_t>(rel >> 8),
                                                       static_cast<std::uint8_t>(rel >> 16),
                                                       static_cast<std::uint8_t>(rel >> 24)};
    }

#ifdef SHNG_ARCH_X64
    auto encode_jmp_abs(std::uintptr_t to) -> std::array<std::uint8_t, k_abs_size> {
        std::array<std::uint8_t, k_abs_size> out {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        for (std::size_t i = 0; i < 8; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            out[6 + i] = static_cast<std::uint8_t>(to >> (8 * i));
        }
        return out;
    }
#endif

    auto encode_short_jmp(std::int8_t rel) -> std::array<std::uint8_t, k_hot_patch_size> {
        return {0xEB, static_cast<std::uint8_t>(rel)};
    }
} // namespace shng::detail::x86
