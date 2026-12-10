// Error handling.
//
// Nothing in the library throws. Every operation that can fail returns std::expected: a value
// on success, or a shng::error saying what went wrong. A shng::error is a flat struct:
//   code           a shng::errc category, printable with shng::to_string;
//   address        the instruction or memory region the failure is about, 0 if none;
//   os_code        errno on Linux and FreeBSD, GetLastError or an NTSTATUS on Windows, 0 if
//                  the OS was not involved;
//   attempts       when a hook tried several patch forms and every one failed, one entry per
//                  form (the form, its errc and address), attempt_count of them. Any other
//                  failure, including one from enable() or disable() on a hook that was created
//                  fine, has attempt_count 0.
//
// The codes, roughly by where they come from:
//   invalid_argument          the call itself was wrong (null target, bad option, a site that
//                             is not the expected instruction); fix the caller
//   not_enabled, already_enabled
//                             enable()/disable() on a hook already in that state
//   not_supported             the OS or CPU cannot do it here (hardware breakpoints under a VM,
//                             an emulator or Wine); report it and carry on without the feature
//   bad_allocation, no_memory_in_range
//                             no memory at all, or none close enough to the target for a jump
//   failed_to_query, failed_to_protect, failed_to_write
//                             the OS refused to describe, unprotect or write memory; os_code
//                             says why
//   thread_freeze_failed      other threads could not be suspended in time (see the
//                             freeze_timeout_ms and lock_timeout_ms options)
//   failed_to_decode, unsupported_instruction, ip_relative_out_of_range
//                             the target's first instructions cannot be decoded or moved into
//                             a trampoline; often the address is not where you think
//   not_enough_space          too little room: the function ends before the patch fits, a
//                             buffer you passed is too small, or no debug register is free
//
// This example provokes four failures that happen the same way on every platform, prints
// them, and shows how a program reacts: give up, fix the cause and retry, or ignore an error
// that only says the work was already done.
#include <cstddef>
#include <cstdint>
#include <cstdio>

#include <bit>
#include <expected>
#include <print>
#include <span>
#include <string_view>

#include <shng/easy.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/os.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>

// See 01_inline_hook for why the target is built this way.
#ifdef _MSC_VER
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    using add_fn = int (*)(int, int);

    volatile int g_sink;

    EXAMPLE_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    add_fn volatile g_add = &add;

    auto subtract_instead(int a, int b) -> int {
        return a - b;
    }

    int g_failures = 0;

    void fail(std::string_view what) {
        std::println(stderr, "MISMATCH {}", what);
        ++g_failures;
    }

    void print_error(std::string_view what, const shng::error &e) {
        std::println("{}: {} at {:#x}", what, shng::to_string(e.code), e.address);
        if (e.os_code != 0) {
            std::println("  os_code {}", e.os_code);
        }
        for (const shng::attempt &a : std::span {e.attempts}.first(e.attempt_count)) {
            std::println("  tried {}: {} at {:#x}",
                         shng::to_string(a.form),
                         shng::to_string(a.code),
                         a.address);
        }
    }

    // A null target is a programming error: the hook is refused before anything is touched.
    // Such errors carry no attempts, because no patch form was ever tried.
    void invalid_argument() {
        const auto h = shng::hook(static_cast<add_fn>(nullptr), &subtract_instead);
        if (h) {
            fail("a null target was hooked");
            return;
        }
        print_error("null target", h.error());
        if (h.error().code != shng::errc::invalid_argument || h.error().attempt_count != 0) {
            fail("null target: want invalid_argument and no attempts");
        }
    }

    // A hook tries each jump form of its patch policy in order (rel32, then on x64 and ARM32 an
    // absolute jump) until one works. Each form needs a trampoline, so an allocator that has no
    // memory makes every form fail, and the error lists all of them.
    //
    // alloc::pool only hands out memory pinned in advance with alloc::reserve_pool (for
    // programs that must not map memory while hooking), so before any reservation it fails
    // with errc::no_memory_in_range. The reaction is to fix the cause and try again.
    void every_form_fails() {
        using pool_policies = shng::with_alloc<shng::default_policies, shng::alloc::pool>;
        using pool_hook     = shng::inline_hook<int(int, int), pool_policies>;

        auto h = pool_hook::create(&add, &subtract_instead);
        if (h) {
            fail("pool allocation succeeded with nothing reserved");
            return;
        }
        const shng::error &e = h.error();
        print_error("empty pool", e);
        const std::span forms {pool_policies::patch::forms};
        if (e.code != shng::errc::no_memory_in_range || e.attempt_count != forms.size()) {
            fail("empty pool: want no_memory_in_range once per form");
            return;
        }
        for (std::size_t i = 0; const shng::jump_form form : forms) {
            const shng::attempt &a = e.attempts.at(i++);
            if (a.form != form || a.code != shng::errc::no_memory_in_range) {
                fail("empty pool: attempt does not match the policy's form");
            }
        }

        // Pin memory near the target, then retry. The window stays within direct-branch reach
        // of the target: half of Thumb's +/-16 MiB on ARM32, and 64 MiB elsewhere, which leaves
        // room for a chunk even where the stack sits right next to the executable, as under
        // qemu-user. Pinned chunks stay mapped for the rest of the process, even after every
        // hook using them is gone, so reserve once, up front, for all the hooks you plan.
#ifdef SHNG_ARCH_ARM32
        constexpr std::uintptr_t reach = std::uintptr_t {8} * 1024 * 1024;
#else
        constexpr std::uintptr_t reach = std::uintptr_t {64} * 1024 * 1024;
#endif
        const auto target = std::bit_cast<std::uintptr_t>(&add);
        if (const auto r =
                shng::alloc::reserve_pool(shng::alloc::range_around(target, target, reach), 1);
            !r) {
            print_error("reserve_pool", r.error());
            fail("reserve_pool failed");
            return;
        }
        h = pool_hook::create(&add, &subtract_instead);
        if (!h) {
            print_error("retry", h.error());
            fail("hook failed after reserving the pool");
            return;
        }
        std::println("after reserve_pool: hooked with {}, add(5, 3) = {}",
                     shng::to_string(h->form()),
                     g_add(5, 3));
        if (g_add(5, 3) != 2) {
            fail("pool hook does not redirect");
        }
    }

    // enable() and disable() report a hook that is already in the asked-for state. That is
    // often harmless, so a caller may check the code and carry on. std::expected's and_then
    // chains steps that each may fail, stopping at the first error.
    //
    // Whether a second enable is a bug depends on the program. When it is not, compare the
    // code and treat already_enabled as success, as at the end of this function.
    void wrong_state() {
        auto h = shng::hook(&add, &subtract_instead, {.start_disabled = true});
        if (!h) {
            print_error("hook", h.error());
            fail("hook failed");
            return;
        }
        const auto off = h->disable();
        if (off || off.error().code != shng::errc::not_enabled) {
            fail("disable of a disabled hook: want not_enabled");
        }
        const auto twice =
            h->enable().and_then([&] -> std::expected<void, shng::error> { return h->enable(); });
        if (twice) {
            fail("second enable succeeded");
            return;
        }
        print_error("enable twice", twice.error());
        if (twice.error().code != shng::errc::already_enabled ||
            twice.error().address != h->target() || twice.error().attempt_count != 0) {
            fail("second enable: want already_enabled at the target, no attempts");
        }
        // The first enable in the chain did go through.
        if (!h->enabled() || g_add(5, 3) != 2) {
            fail("hook not enabled after the chain");
        }

        // Tolerating the harmless code: only a different error is a real failure.
        if (const auto r = h->enable(); !r && r.error().code != shng::errc::already_enabled) {
            print_error("enable", r.error());
            fail("enable failed for a real reason");
        } else if (!r) {
            std::println("enable again: already_enabled, ignored");
        }
    }

    // os_code keeps the operating system's own reason when the OS refused something. Asking
    // the library's page allocator for more memory than any address space holds is refused by
    // the OS (or its C library) on every platform.
    void os_refusal() {
        const std::size_t page = shng::os::info().page_size;
        const auto        r = shng::os::allocate(std::size_t {0} - page,
                                                 shng::os::access::read | shng::os::access::write);
        if (r) {
            fail("allocating the whole address space succeeded");
            return;
        }
        print_error("huge allocation", r.error());
        if (r.error().code != shng::errc::bad_allocation || r.error().os_code == 0) {
            fail("huge allocation: want bad_allocation with an os_code");
        }
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    invalid_argument();
    every_form_fails();
    wrong_state();
    os_refusal();
    if (g_failures != 0) {
        std::println(stderr, "{} check(s) failed", g_failures);
        return 1;
    }
    std::println("ok");
    return 0;
}
