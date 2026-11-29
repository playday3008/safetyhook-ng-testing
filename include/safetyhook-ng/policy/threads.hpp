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
    /// instruction pointers using `maps`.
    ///
    /// The freezing policies serialise on a freeze lock that belongs to one copy of the
    /// library. Two modules in one process that each link safetyhook-ng statically have a lock
    /// each, so their installs are not serialised against each other; on Windows two
    /// concurrent win_suspend_all installers can then suspend each other and hang. Link the
    /// shared build, or install every hook from one module.
    ///
    /// Every policy declares:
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

#ifdef SHNG_OS_WINDOWS
#    include <safetyhook-ng/policy/threads_windows.hpp>
#elifdef SHNG_OS_LINUX
#    include <safetyhook-ng/policy/threads_linux.hpp>
#elifdef SHNG_OS_FREEBSD
#    include <safetyhook-ng/policy/threads_freebsd.hpp>
#endif
