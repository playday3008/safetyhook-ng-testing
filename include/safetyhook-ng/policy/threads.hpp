#pragma once

#include <cstdint>

#include <concepts>
#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/memory.hpp>

namespace shng::threads {
    /// Remaps an instruction pointer sitting inside overwritten bytes to its relocated copy.
    struct ip_map {
        std::uintptr_t from;
        std::uintptr_t to;
    };

    /// A thread policy runs `fn` with other threads frozen (or not) and fixes up their
    /// instruction pointers using `maps`. Every policy declares:
    ///   template<memory::memory_policy M>
    ///   static auto run_frozen(std::span<const ip_map>,
    ///                          detail::function_ref<std::expected<void, error>()>,
    ///                          const options &) -> std::expected<void, error>;
    template<class T>
    concept thread_policy = requires(std::span<const ip_map>                            maps,
                                     detail::function_ref<std::expected<void, error>()> fn,
                                     const options                                     &o) {
        {
            T::template run_frozen<memory::detail::archetype>(maps, fn, o)
        } -> std::same_as<std::expected<void, error>>;
    };

    /// Runs `fn` directly: no thread is frozen, no instruction pointer is remapped and no lock is
    /// taken. Gives no thread safety, so another thread executing the target while it is patched,
    /// or another install running at the same time, is a race the caller must rule out.
    struct none {
        template<memory::memory_policy M>
        static auto run_frozen(std::span<const ip_map> /*maps*/,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options & /*opts*/) -> std::expected<void, error> {
            return fn();
        }
    };

    static_assert(thread_policy<none>);
} // namespace shng::threads

#if defined(SHNG_OS_WINDOWS)
#    include <safetyhook-ng/policy/threads_windows.hpp>
#elif defined(SHNG_OS_LINUX)
#    include <safetyhook-ng/policy/threads_linux.hpp>
#endif
