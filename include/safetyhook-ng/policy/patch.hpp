#pragma once

#include <cstdint>

#include <array>
#include <concepts>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng {
    enum class jump_form : std::uint8_t {
        /// `E9 rel32` at the target; the trampoline must lie within +/-2 GiB.
        rel32,
        /// x64 `FF 25` absolute jump, 14 bytes; the trampoline may lie anywhere.
        abs_indirect,
        /// `EB F9` at the target and `E9 rel32` in the 5 bytes of CC or 90 padding before it.
        hot_patch,
    };

    namespace patch {
        /// A patch policy lists the jump forms it may try, in order.
        template<class P>
        concept patch_policy = requires {
            { P::forms } -> std::convertible_to<std::span<const jump_form>>;
        };

        /// rel32, then (x64) the absolute form when no memory is in rel32 reach. The default.
        struct prefer_rel32 {
#if defined(SHNG_ARCH_X64)
            static constexpr std::array forms {jump_form::rel32, jump_form::abs_indirect};
#else
            static constexpr std::array forms {jump_form::rel32};
#endif
        };

        struct rel32_only {
            static constexpr std::array forms {jump_form::rel32};
        };

#if defined(SHNG_ARCH_X64)
        struct abs_only {
            static constexpr std::array forms {jump_form::abs_indirect};
        };
#endif

        /// hot_patch where the target has padding before it, otherwise as prefer_rel32.
        struct hot_patch_first {
#if defined(SHNG_ARCH_X64)
            static constexpr std::array forms {
                jump_form::hot_patch, jump_form::rel32, jump_form::abs_indirect};
#else
            static constexpr std::array forms {jump_form::hot_patch, jump_form::rel32};
#endif
        };

        static_assert(patch_policy<prefer_rel32>);
        static_assert(patch_policy<rel32_only>);
        static_assert(patch_policy<hot_patch_first>);
    } // namespace patch
} // namespace shng
