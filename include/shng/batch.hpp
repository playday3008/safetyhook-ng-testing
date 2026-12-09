#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>
#include <shng/inline_hook.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/threads.hpp>

namespace shng {
    /// Enables or disables up to `capacity` inline hooks under one thread freeze, all or none.
    /// The batch refers to the hooks it is given: each must stay in place (not moved, reset or
    /// destroyed) while it is in the batch.
    template<policy_pack Policies = default_policies>
    class batch {
      public:
        static constexpr std::size_t capacity = 64;

        /// Adds `hook`, which should be created with options::start_disabled. Adding more than
        /// `capacity` hooks is a precondition violation.
        template<class Sig>
        void add(inline_hook<Sig, Policies> &hook) {
            assert(count_ < capacity); // NOLINT(misc-static-assert)
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            hooks_[count_++] = &hook.hook_;
        }

        /// Writes every patch inside a single Policies::threads::run_frozen. Fails without
        /// freezing with errc::invalid_argument if a hook is empty or errc::already_enabled if
        /// one is enabled. If a write fails, the patches already written are removed inside the
        /// same freeze and that write's error is returned. The freeze uses the options of the
        /// first hook. An empty batch succeeds without freezing.
        [[nodiscard]] auto enable() -> std::expected<void, error> { return apply(true); }

        /// Writes back the original bytes of every hook inside a single run_frozen, the reverse
        /// of enable(): errc::not_enabled if a hook is not enabled, and on a failed write the
        /// patches already removed are put back.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return apply(false); }

      private:
        using hook_type = detail::basic_inline_hook<Policies>;

        static auto patch_of(const hook_type &h) -> std::span<const std::uint8_t> {
            return {h.s_.patch.data(), h.s_.patch_size};
        }

        // One freeze covers the validation, the writes and the rollback, and the rollback reads
        // state the writes set, so the steps stay in one body.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto apply(bool enabling) -> std::expected<void, error> {
            if (count_ == 0) {
                return {};
            }
            std::size_t map_count = 0;
            for (const hook_type *h : std::span {hooks_}.first(count_)) {
                if (h->s_.target == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (h->s_.enabled == enabling) {
                    return make_error(enabling ? errc::already_enabled : errc::not_enabled,
                                      h->s_.target);
                }
                if (const auto trap =
                        detail::bp::published_in(h->s_.patch_address,
                                                 h->s_.patch_address + h->s_.patch_size);
                    enabling && trap != 0) {
                    return make_error(errc::invalid_argument, trap);
                }
                map_count += enabling ? h->s_.map_count : h->s_.back_count;
            }

            // Up to 64 * 34 maps is too much for the stack. Nothing is frozen yet, so the heap is
            // safe to use.
            const heap &hp   = current_heap();
            auto       *maps = static_cast<threads::ip_map *>(
                hp.allocate(map_count * sizeof(threads::ip_map), alignof(threads::ip_map)));
            if (maps == nullptr) {
                return make_error(errc::bad_allocation);
            }
            std::size_t at = 0;
            for (const hook_type *h : std::span {hooks_}.first(count_)) {
                const auto &s = h->s_;
                const auto  m = enabling ? std::span {s.maps}.first(s.map_count)
                                         : std::span {s.back_maps}.first(s.back_count);
                for (const threads::ip_map &e : m) {
                    maps[at++] = e;
                }
            }

            // Whether hook k now holds the bytes this call writes.
            std::array<bool, capacity> written {};
            auto                       write = [&] -> std::expected<void, error> {
                for (std::size_t k = 0; k < count_; ++k) {
                    // Index bounded by the loop or capacity guard.
                    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    const hook_type &h = *hooks_[k];
                    const auto       r =
                        Policies::memory::write(h.s_.patch_address,
                                                enabling ? patch_of(h) : h.original_bytes());
                    if (!r) {
                        for (std::size_t j = k; j-- > 0;) {
                            const hook_type &u = *hooks_[j];
                            if (Policies::memory::write(u.s_.patch_address,
                                                        enabling ? u.original_bytes()
                                                                 : patch_of(u))) {
                                written[j] = false;
                            }
                        }
                        return r;
                    }
                    written[k] = true;
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                }
                return {};
            };

            if constexpr (requires { Policies::memory::prepare(); }) {
                Policies::memory::prepare();
            }
            const auto result = Policies::threads::template run_frozen<typename Policies::memory>(
                std::span<const threads::ip_map> {maps, map_count},
                write,
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                hooks_[0]->s_.opts);
            hp.deallocate(maps, map_count * sizeof(threads::ip_map), alignof(threads::ip_map));

            // A hook whose rollback failed still holds the new bytes, so its state follows them.
            for (std::size_t k = 0; k < count_; ++k) {
                if (!written[k]) {
                    continue;
                }
                hook_type &h = *hooks_[k];
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                h.s_.enabled = enabling;
                if (enabling) {
                    Policies::observer::on_patch(h.s_.patch_address,
                                                 h.original_bytes(),
                                                 patch_of(h),
                                                 patch_kind::inline_hook);
                } else {
                    Policies::observer::on_unpatch(h.s_.patch_address,
                                                   h.original_bytes(),
                                                   patch_kind::inline_hook);
                }
            }
            return result;
        }

        std::array<hook_type *, capacity> hooks_ {};
        std::size_t                       count_ {};
    };
} // namespace shng
