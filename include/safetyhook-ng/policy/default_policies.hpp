#pragma once

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/observer.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng {
    /// The policy pack every hook uses unless told otherwise.
    struct default_policies {
#ifdef SHNG_OS_WINDOWS
        using memory = shng::memory::win_nt_fallback;
#else
        using memory = shng::memory::posix_mprotect;
#endif
        /// threads::win_suspend_all<> on Windows (threads::win_trap is opt-in),
        /// threads::linux_signal_stop<> on Linux, threads::freebsd_signal_stop<> on FreeBSD.
        using threads  = shng::threads::platform_default;
        using alloc    = shng::alloc::nearby;
        using patch    = shng::patch::prefer_rel32;
        using observer = shng::observer::none;
    };

    /// `Base` with its memory policy replaced by `M`.
    template<class Base, class M>
    struct with_memory : Base {
        using memory = M;
    };

    /// `Base` with its thread policy replaced by `T`.
    template<class Base, class T>
    struct with_threads : Base {
        using threads = T;
    };

    /// `Base` with its allocation policy replaced by `A`.
    template<class Base, class A>
    struct with_alloc : Base {
        using alloc = A;
    };

    /// `Base` with its patch policy replaced by `P`.
    template<class Base, class P>
    struct with_patch : Base {
        using patch = P;
    };

    /// `Base` with its observer policy replaced by `O`.
    template<class Base, class O>
    struct with_observer : Base {
        using observer = O;
    };

    /// A type naming one policy for each of the five axes.
    template<class P>
    concept policy_pack =
        memory::memory_policy<typename P::memory> && threads::thread_policy<typename P::threads> &&
        alloc::alloc_policy<typename P::alloc> && patch::patch_policy<typename P::patch> &&
        observer::observer_policy<typename P::observer>;

    static_assert(policy_pack<default_policies>);
} // namespace shng
