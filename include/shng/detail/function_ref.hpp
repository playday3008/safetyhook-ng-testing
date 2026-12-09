#pragma once

#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

namespace shng::detail {
    template<class Sig>
    class function_ref;

    /// Non-owning reference to a callable. The caller guarantees the callable outlives every call.
    /// Never allocates and never throws.
    template<class R, class... Args>
    class function_ref<R(Args...)> {
      public:
        template<class F>
            requires(!std::is_same_v<std::remove_cvref_t<F>, function_ref> &&
                     !std::is_function_v<std::remove_reference_t<F>> &&
                     !(std::is_pointer_v<std::remove_cvref_t<F>> &&
                       std::is_function_v<std::remove_pointer_t<std::remove_cvref_t<F>>>) &&
                     std::is_invocable_r_v<R, std::remove_reference_t<F> &, Args...>)
        // Implicit so a callable can be passed straight to a function_ref parameter. The object is
        // only addressed here, never forwarded, and is called through its own constness.
        // NOLINTNEXTLINE(google-explicit-constructor,misc-explicit-constructor,cppcoreguidelines-explicit-constructor,cppcoreguidelines-missing-std-forward)
        function_ref(F &&f) noexcept
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
            : object_(const_cast<void *>(static_cast<const void *>(std::addressof(f)))),
              thunk_([](void *object, Args... args) -> R {
                  return std::invoke(*static_cast<std::remove_reference_t<F> *>(object),
                                     std::forward<Args>(args)...);
              }) {}

        // NOLINTNEXTLINE(google-explicit-constructor,misc-explicit-constructor,cppcoreguidelines-explicit-constructor)
        function_ref(R (*fn)(Args...)) noexcept
            : object_(reinterpret_cast<void *>(fn)),
              thunk_([](void *object, Args... args) -> R {
                  return reinterpret_cast<R (*)(Args...)>(object)(std::forward<Args>(args)...);
              }) {}

        auto operator()(Args... args) const -> R {
            return thunk_(object_, std::forward<Args>(args)...);
        }

      private:
        void *object_;
        R (*thunk_)(void *, Args...);
    };
} // namespace shng::detail
