// Policy packs: how a hook changes protection and writes code, freezes threads, places its
// trampoline, picks a jump form and reports patches. Each of those five axes is a type, and a
// pack names one type per axis. The pack is a template argument of the hook, so the choice costs
// nothing at run time and hooks with different packs are different types.
//
// Use a custom pack when the defaults do not fit the process you are in: a raw system call
// because something interposes mprotect, /proc/self/mem or WriteProcessMemory because
// something watches page protection, no thread freezing in a single-threaded tool, or an
// observer that logs every patch. A memory policy may also define a static prepare(), which the
// hooks call before they freeze threads: the library's own policies use it to do one-time setup
// (resolving a function, opening a file) while no thread is stopped holding a lock it needs.
//
// Options (shng::options) are the other half: they carry per-hook data such as
// start_disabled or a timeout, and the same hook type accepts any options value. Policies
// choose code paths at compile time; options only feed values into them.
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include <optional>
#include <print>
#include <span>
#include <type_traits>
#include <utility>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/observer.hpp>
#include <shng/policy/patch.hpp>
#include <shng/policy/threads.hpp>

#ifdef SHNG_OS_FREEBSD
#    include <unistd.h>
#endif

namespace {
    volatile int g_sink;

    // The hook target. noinline (noipa on GCC, which also stops cloning and identical code
    // folding) keeps it a real function, and the stores to g_sink give it a body long enough for
    // a patch on every architecture.
#ifdef _MSC_VER
    __declspec(noinline)
#elifdef __clang__
    [[gnu::noinline]]
#else
    [[gnu::noipa]]
#endif
    auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    // Calls go through a volatile pointer, so the compiler can neither inline add at the call
    // site nor fold the result to a constant: every call really runs the (possibly hooked) code.
    int (*volatile g_add)(int, int) = &add;

    // Each hook type gets its own global hook object and destination, so the destination, a
    // plain function, can reach original() of the hook that diverted it.
    template<class Hook>
    struct route {
        static inline Hook hook;

        static auto times_ten(int a, int b) -> int { return hook.original()(a, b) * 10; }
    };

    void print_error(const char *what, const shng::error &e) {
        std::println(stderr, "{}: {} (os code {})", what, shng::to_string(e.code), e.os_code);
    }

    /// Checks that `hook` diverts calls and that the original still runs, then removes the hook
    /// and checks that calls are back to normal.
    template<class Hook>
    auto check_diverts(const char *name, Hook &hook) -> bool {
        const int hooked   = g_add(2, 3);
        const int original = hook.original()(2, 3);
        std::println("{}: {}", name, shng::to_string(hook.form()));
        hook.reset();
        const int restored = g_add(2, 3);

        if (hooked != 50 || original != 5 || restored != 5) {
            std::println(stderr,
                         "{}: expected 50, 5, 5 but got {}, {}, {}",
                         name,
                         hooked,
                         original,
                         restored);
            return false;
        }
        return true;
    }

    /// Hooks add with pack `Pack` and checks the hook. If creation fails with `skip_on`, the pack
    /// cannot work in this environment: that prints `why` and counts as a pass.
    template<shng::policy_pack Pack>
    auto check_pack(const char               *name,
                    std::optional<shng::errc> skip_on = std::nullopt,
                    const char               *why     = "") -> bool {
        using hook_t = shng::inline_hook<int(int, int), Pack>;
        auto &hook   = route<hook_t>::hook;

        auto created = hook_t::create(&add, &route<hook_t>::times_ten);
        if (!created && created.error().code == skip_on) {
            std::println("{}: skipped, {}", name, why);
            return true;
        }
        if (!created) {
            print_error(name, created.error());
            return false;
        }
        hook = std::move(*created);
        return check_diverts(name, hook);
    }

    /// Prints the jump forms a patch policy tries, in order. They differ per architecture: x86
    /// has no absolute form and only x86 and x64 have a hot patch. prefer_rel32 leaves the
    /// absolute form out on ARM64, where it clobbers x16 and needs
    /// options::allow_scratch_clobber, and on RV64, where the 2 GiB reach of rel32 nearly always
    /// finds memory.
    template<shng::patch::patch_policy P>
    void print_forms(const char *name) {
        std::print("  {:<16}", name);
        for (const shng::jump_form form : std::span<const shng::jump_form> {P::forms}) {
            std::print(" {}", shng::to_string(form));
        }
        std::println("");
    }

    /// Observer policy that counts patches. Its functions are static: a policy is a type, never
    /// an object, so any state it keeps is static too.
    struct patch_counter {
        static inline int patches   = 0;
        static inline int unpatches = 0;

        static void on_patch(std::uintptr_t /*address*/,
                             std::span<const std::uint8_t> /*original*/,
                             std::span<const std::uint8_t> /*replacement*/,
                             shng::patch_kind /*kind*/) {
            ++patches;
        }
        static void on_unpatch(std::uintptr_t /*address*/,
                               std::span<const std::uint8_t> /*restored*/,
                               shng::patch_kind /*kind*/) {
            ++unpatches;
        }
    };

    /// A pack written out by hand: derive from default_policies and replace the axes you care
    /// about. This program never runs a second thread, so there is nothing to freeze;
    /// threads::none is only safe under that condition.
    struct single_threaded_pack : shng::default_policies {
        using threads  = shng::threads::none;
        using patch    = shng::patch::rel32_only;
        using observer = patch_counter;
    };

    static_assert(shng::policy_pack<single_threaded_pack>);

    // The same pack built with the with_* helpers, which replace one axis each and nest.
    using nested_pack = shng::with_observer<
        shng::with_patch<shng::with_threads<shng::default_policies, shng::threads::none>,
                         shng::patch::rel32_only>,
        patch_counter>;
    static_assert(std::is_same_v<nested_pack::threads, single_threaded_pack::threads> &&
                  std::is_same_v<nested_pack::patch, single_threaded_pack::patch> &&
                  std::is_same_v<nested_pack::observer, single_threaded_pack::observer>);

    // with_alloc swaps where trampolines go; 15_alloc shows alloc::pool and alloc::user at work.
    using pooled_pack = shng::with_alloc<shng::default_policies, shng::alloc::pool>;
    static_assert(shng::policy_pack<pooled_pack>);

    // A hook's type includes its pack. Two hooks on the same signature with different packs
    // cannot be stored in the same variable or container. The pack is compared by name, not by
    // its axes: nested_pack picks the same policies as single_threaded_pack and is still a
    // different type.
    static_assert(!std::is_same_v<shng::inline_hook<int(int, int)>,
                                  shng::inline_hook<int(int, int), single_threaded_pack>>);
    static_assert(!std::is_same_v<shng::inline_hook<int(int, int), single_threaded_pack>,
                                  shng::inline_hook<int(int, int), nested_pack>>);

    template<class Memory>
    using memory_pack = shng::with_memory<shng::default_policies, Memory>;

    /// Hooks add once with each memory policy this OS has.
    auto check_memory_policies() -> bool {
        namespace mem = shng::memory;
        bool ok       = true;
#ifdef SHNG_OS_WINDOWS
        // win_nt_fallback, the default, tries NtProtectVirtualMemory and falls back to
        // VirtualProtect. The write variants protect the same way but copy the bytes with
        // WriteProcessMemory or NtWriteVirtualMemory instead of memcpy.
        ok = check_pack<memory_pack<mem::win_nt_fallback>>("win_nt_fallback") && ok;
        ok = check_pack<memory_pack<mem::win_virtual>>("win_virtual") && ok;
        ok = check_pack<memory_pack<mem::win_nt>>("win_nt") && ok;
        ok = check_pack<memory_pack<mem::win_nt_write>>("win_nt_write") && ok;
        ok = check_pack<memory_pack<mem::win_write_process_memory>>("win_write_process_memory") &&
             ok;
#else
        // posix_mprotect, the default, calls mprotect from libc and copies with memcpy.
        ok = check_pack<memory_pack<mem::posix_mprotect>>("posix_mprotect") && ok;
#endif
#ifdef SHNG_OS_LINUX
        // The same mprotect as an inline system call, invisible to an interposed libc mprotect.
        ok = check_pack<memory_pack<mem::linux_raw_syscall>>("linux_raw_syscall") && ok;
        // Writes through /proc/self/mem, which most kernels let ignore page protection, so the
        // code page is never made writable. A kernel built with CONFIG_PROC_MEM_FORCE_PTRACE or
        // CONFIG_PROC_MEM_NO_FORCE refuses that write to a page without write permission, and
        // the policy reports errc::not_supported rather than make the page writable.
        ok = check_pack<memory_pack<mem::linux_proc_self_mem>>(
                 "linux_proc_self_mem",
                 shng::errc::not_supported,
                 "this kernel refuses forced writes through /proc/self/mem") &&
             ok;
#elifdef SHNG_OS_FREEBSD
        ok = check_pack<memory_pack<mem::freebsd_raw_syscall>>("freebsd_raw_syscall") && ok;
        // /proc/curproc/mem exists only when procfs is mounted, which FreeBSD does not do by
        // default. Without it every write of this policy fails with errc::failed_to_write.
        if (::access("/proc/curproc/mem", F_OK) == 0) {
            ok = check_pack<memory_pack<mem::freebsd_procfs_mem>>("freebsd_procfs_mem") && ok;
        } else {
            std::println("freebsd_procfs_mem: skipped, procfs is not mounted at /proc");
        }
#endif
        return ok;
    }

    /// Hooks add with patch policies other than the default and prints the form each one chose.
    auto check_patch_policies() -> bool {
        bool ok = true;
        // hot_patch_first uses the hot patch only when the 5 bytes before the target are all CC
        // or all 90, which depends on the compiler and linker. Otherwise it falls back to
        // prefer_rel32's forms, so the form printed here varies by build; every one of them works.
        ok = check_pack<shng::with_patch<shng::default_policies, shng::patch::hot_patch_first>>(
                 "hot_patch_first") &&
             ok;
#ifdef SHNG_ARCH_X64
        // abs_only forces the 14-byte absolute jump, which lets the trampoline lie anywhere.
        // A target shorter than that cannot take it: MSVC's incremental linking, for one, makes
        // &add a 5-byte jump thunk. That is a property of the target, not a failure, so report it
        // and go on, as a real caller choosing abs_only would.
        using hook_t =
            shng::inline_hook<int(int, int),
                              shng::with_patch<shng::default_policies, shng::patch::abs_only>>;
        auto &hook    = route<hook_t>::hook;
        auto  created = hook_t::create(&add, &route<hook_t>::times_ten);
        if (!created && created.error().code == shng::errc::not_enough_space) {
            std::println("abs_only: {}, the target is too short for the 14-byte jump",
                         shng::to_string(created.error().code));
        } else if (!created) {
            print_error("abs_only", created.error());
            ok = false;
        } else {
            hook = std::move(*created);
            if (hook.form() != shng::jump_form::abs_indirect) {
                std::println(stderr,
                             "abs_only: expected abs_indirect, got {}",
                             shng::to_string(hook.form()));
                ok = false;
            }
            ok = check_diverts("abs_only", hook) && ok;
        }
#endif
        return ok;
    }

    /// Options carry data. The hook type is the default one throughout; only the value changes.
    auto check_options() -> bool {
        using hook_t = shng::inline_hook<int(int, int)>;
        auto &hook   = route<hook_t>::hook;

        shng::options opts {};
        opts.start_disabled = true; // create the hook but write no patch yet
        auto created        = hook_t::create(&add, &route<hook_t>::times_ten, opts);
        if (!created) {
            print_error("start_disabled hook", created.error());
            return false;
        }
        hook = std::move(*created);

        const int before = g_add(2, 3);
        if (auto r = hook.enable(); !r) {
            print_error("enable", r.error());
            return false;
        }
        const int after = g_add(2, 3);
        hook.reset();

        std::println("start_disabled: {} before enable(), {} after", before, after);
        if (before != 5 || after != 50) {
            std::println(stderr, "start_disabled: expected 5 and 50");
            return false;
        }
        return true;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    std::println("jump forms each patch policy tries on this architecture:");
    print_forms<shng::patch::prefer_rel32>("prefer_rel32");
    print_forms<shng::patch::rel32_only>("rel32_only");
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
    print_forms<shng::patch::abs_only>("abs_only");
#endif
    print_forms<shng::patch::hot_patch_first>("hot_patch_first");

    bool ok = check_memory_policies();
    ok      = check_patch_policies() && ok;

    if (!check_pack<single_threaded_pack>("single_threaded_pack")) {
        ok = false;
    } else if (patch_counter::patches != 1 || patch_counter::unpatches != 1) {
        std::println(stderr,
                     "patch_counter saw {} patches and {} unpatches, expected 1 and 1",
                     patch_counter::patches,
                     patch_counter::unpatches);
        ok = false;
    }

    ok = check_options() && ok;

    if (!ok) {
        std::println(stderr, "some policy checks failed");
        return 1;
    }
    std::println("ok");
    return 0;
}
