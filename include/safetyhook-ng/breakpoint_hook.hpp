#pragma once

#include <cstddef>
#include <cstdint>

#include <concepts>
#include <expected>
#include <span>
#include <utility>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

namespace shng {
    /// How a breakpoint hook traps execution at its target.
    enum class breakpoint_kind : std::uint8_t {
        /// A trap instruction written over the start of the target.
        software,
        /// A CPU debug register; no code is written.
        hardware,
    };

    /// Runs a callback, with the mid-hook contract (shng::context, pc redirect), when execution
    /// reaches an instruction, by trapping on it. The hooked instruction runs out of line in a
    /// slot, so the target is never overwritten by more than the trap.
    ///
    /// Move-only. create validates its arguments; installing the trap is not implemented yet and
    /// fails with errc::not_supported.
    template<policy_pack Policies = default_policies>
    class breakpoint_hook {
      public:
        breakpoint_hook()                                            = default;
        breakpoint_hook(const breakpoint_hook &)                     = delete;
        auto operator=(const breakpoint_hook &) -> breakpoint_hook & = delete;
        breakpoint_hook(breakpoint_hook &&other) noexcept
            : target_(std::exchange(other.target_, {})),
              kind_(std::exchange(other.kind_, {})) {}
        auto operator=(breakpoint_hook &&other) noexcept -> breakpoint_hook & {
            if (this != &other) {
                reset();
                target_ = std::exchange(other.target_, {});
                kind_   = std::exchange(other.kind_, {});
            }
            return *this;
        }
        ~breakpoint_hook() { reset(); }

        /// Fails with errc::invalid_argument for a null `target` or `fn`.
        [[nodiscard]] static auto create(void           *target,
                                         mid_fn          fn,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            return create_checked(target, fn != nullptr, o, kind);
        }

        /// As above, with `user` passed to `fn` on every call.
        [[nodiscard]] static auto create(void           *target,
                                         mid_user_fn     fn,
                                         void           *user,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            static_cast<void>(user);
            return create_checked(target, fn != nullptr, o, kind);
        }

        /// As above, with a callable (such as a capturing lambda).
        template<class F>
            requires std::invocable<F &, context &>
        [[nodiscard]] static auto create(void           *target,
                                         F             &&callable,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            static_cast<void>(callable);
            return create_checked(target, true, o, kind);
        }

        [[nodiscard]] auto target() const -> std::uintptr_t { return target_; }
        [[nodiscard]] auto kind() const -> breakpoint_kind { return kind_; }
        /// Software: the bytes the trap replaced. Hardware: empty.
        [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t> { return {}; }
        /// errc::already_enabled if the breakpoint is armed.
        [[nodiscard]] auto enable() -> std::expected<void, error> {
            return make_error(errc::not_supported, target_);
        }
        /// errc::not_enabled if the breakpoint is not armed.
        [[nodiscard]] auto disable() -> std::expected<void, error> {
            return make_error(errc::not_enabled, target_);
        }
        [[nodiscard]] auto enabled() const -> bool { return false; }
        /// Windows: re-arms a hardware breakpoint on every current thread. Elsewhere a no-op.
        [[nodiscard]] auto refresh() -> std::expected<void, error> { return {}; }
        /// Disables, frees everything and leaves an empty hook.
        void reset() {
            target_ = 0;
            kind_   = breakpoint_kind::software;
        }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return target_ != 0; }

      private:
        static auto
            create_checked(void *target, bool has_callback, const options &, breakpoint_kind)
                -> std::expected<breakpoint_hook, error> {
            const auto t = reinterpret_cast<std::uintptr_t>(target);
            if (t == 0 || !has_callback) {
                return make_error(errc::invalid_argument, t);
            }
            return make_error(errc::not_supported, t);
        }

        std::uintptr_t  target_ {};
        breakpoint_kind kind_ {};
    };
} // namespace shng
