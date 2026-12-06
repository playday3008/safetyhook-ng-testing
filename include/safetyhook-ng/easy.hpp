#pragma once

#include <expected>
#include <utility>

#include <safetyhook-ng/breakpoint_hook.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

namespace shng {
    /// inline_hook<R(A...)>::create with default_policies, the signature deduced from the two
    /// function pointers. Use inline_hook directly for other calling conventions or policies.
    template<class R, class... A>
    [[nodiscard]] auto hook(R (*target)(A...), R (*destination)(A...), const options &o = {})
        -> std::expected<inline_hook<R(A...)>, error> {
        return inline_hook<R(A...)>::create(target, destination, o);
    }

    /// mid_hook<>::create(target, callback, o): `callback` is a mid_fn or any callable invocable
    /// with `context &`.
    [[nodiscard]] auto hook_mid(void *target, auto &&callback, const options &o = {})
        -> std::expected<mid_hook<>, error> {
        return mid_hook<>::create(target, std::forward<decltype(callback)>(callback), o);
    }

    /// breakpoint_hook<>::create(target, callback, o, kind): `callback` is a mid_fn or any
    /// callable invocable with `context &`.
    [[nodiscard]] auto hook_breakpoint(void           *target,
                                       auto          &&callback,
                                       const options  &o    = {},
                                       breakpoint_kind kind = breakpoint_kind::software)
        -> std::expected<breakpoint_hook<>, error> {
        return breakpoint_hook<>::create(target,
                                         std::forward<decltype(callback)>(callback),
                                         o,
                                         kind);
    }
} // namespace shng
