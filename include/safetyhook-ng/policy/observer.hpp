#pragma once

#include <cstdint>

#include <concepts>
#include <span>

namespace shng {
    enum class patch_kind : std::uint8_t {
        inline_hook,
        mid_hook,
        vmt_slot,
    };

    namespace observer {
        /// Receives the bytes before and after every patch, and the bytes restored on unpatch.
        template<class O>
        concept observer_policy =
            requires(std::uintptr_t a, std::span<const std::uint8_t> b, patch_kind k) {
                { O::on_patch(a, b, b, k) } -> std::same_as<void>;
                { O::on_unpatch(a, b, k) } -> std::same_as<void>;
            };
    } // namespace observer
} // namespace shng
