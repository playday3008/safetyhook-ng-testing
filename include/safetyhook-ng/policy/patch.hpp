#pragma once

#include <cstdint>

#include <concepts>
#include <span>

#include <safetyhook-ng/error.hpp>

namespace shng {
    enum class jump_form : std::uint8_t {
        rel32,
        abs_indirect,
        hot_patch,
    };

    namespace patch {
        /// A patch policy lists the jump forms it may try, in order.
        template<class P>
        concept patch_policy = requires {
            { P::forms } -> std::convertible_to<std::span<const jump_form>>;
        };
    } // namespace patch
} // namespace shng
