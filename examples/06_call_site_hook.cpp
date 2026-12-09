// Call-site hooks: redirecting one call instruction.
//
// An inline hook changes a function for every caller. A call-site hook rewrites a single call
// instruction instead, so only that one place in the program calls your function, and every
// other caller still reaches the original. Use it when a function is fine in general but one
// caller should see something else. original() is the function the instruction called before,
// so the destination can still call it.
//
// The site is the address of the call instruction itself: `call rel32` on x86 and x64, `BL` on
// ARM64, `BL` or `BLX imm` on ARM32 (bit 0 set for a Thumb site), and `JAL ra` or the
// `AUIPC ra; JALR ra` pair on RV64. A tail-call `jmp rel32` or `B` is accepted too on x86, x64
// and ARM64. Calls through a register (`call rax`, `blx r3`, a -mlong-calls build) are not:
// there is no displacement to rewrite, so create fails with invalid_argument.
//
// In a real target you would usually get the site from a disassembler (module base plus an
// offset) or by scanning for a byte pattern. A compiled program gives no portable way to name
// one of its own call instructions, so this example asks the callee where it was called from:
// the return address of a call points just past the call instruction, whose length is known
// for each call form: 5 bytes on x86 and x64, 4 on ARM64 and ARM32, 4 or 8 on RV64.
//
// The rewritten call keeps the reach of its instruction, for example +/-128 MiB for an ARM64
// `BL` or +/-1 MiB for an RV64 `JAL`. When the destination is farther away, the library places
// a small jump thunk within reach of the site and points the call at it.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <bit>
#include <expected>
#include <print>
#include <string_view>
#include <utility>

#include <shng/call_site_hook.hpp>
#include <shng/config.hpp>
#include <shng/error.hpp>

#ifdef _MSC_VER
#    include <intrin.h>
#endif

// See 01_inline_hook for why these functions are built this way. Here noipa matters even more:
// the callers below call unit_price directly, and with -fipa-ra GCC could otherwise rely on
// which registers that one function leaves alone, which the destination need not.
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
    volatile int g_sink;

    // Where the latest call to unit_price came from.
    std::uintptr_t g_called_from = 0;

    // The function both callers use.
    EXAMPLE_NOINLINE auto unit_price(int quantity) -> int {
#ifdef _MSC_VER
        g_called_from = std::bit_cast<std::uintptr_t>(_ReturnAddress());
#else
        g_called_from = std::bit_cast<std::uintptr_t>(__builtin_return_address(0));
#endif
        g_sink = quantity;
        return quantity >= 10 ? 8 : 10;
    }

    // Two callers. Each does work after the call, so the call cannot become a tail jump, and
    // their bodies differ, so the linker cannot fold them into one function.
    EXAMPLE_NOINLINE auto checkout_total(int quantity) -> int {
        return (unit_price(quantity) * quantity) + 5;
    }

    EXAMPLE_NOINLINE auto quote(int quantity) -> int {
        return (unit_price(quantity) * quantity) - 1;
    }

    // Called through volatile pointers so the optimizer cannot inline them into main.
    int (*volatile g_checkout_total)(int) = &checkout_total;
    int (*volatile g_quote)(int)          = &quote;
    int (*volatile g_unit_price)(int)     = &unit_price;

    shng::call_site_hook<int(int)> g_site_hook;

    // Checkout charges half price; the destination still asks the original for the price.
    auto half_price(int quantity) -> int {
        return g_site_hook.original()(quantity) / 2;
    }

    // The call instruction that returns to `ret`. `caller` is the function holding it; on
    // ARM32 its bit 0 says whether it, and so the call, is Thumb code.
    auto call_site_before(std::uintptr_t ret, [[maybe_unused]] std::uintptr_t caller) -> void * {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        // E8 and a 4-byte displacement.
        return std::bit_cast<void *>(ret - 5);
#elifdef SHNG_ARCH_ARM64
        return std::bit_cast<void *>(ret - 4);
#elifdef SHNG_ARCH_RV64
        // The linker relaxes `call` to the 4-byte `JAL ra` when the callee is within 1 MiB and
        // leaves the 8-byte `AUIPC ra; JALR ra` pair otherwise. JAL with rd = ra has 0x0EF in
        // its low 12 bits.
        std::uint32_t word = 0;
        std::memcpy(&word, std::bit_cast<const void *>(ret - 4), sizeof(word));
        return std::bit_cast<void *>(ret - ((word & 0xFFFU) == 0x0EFU ? 4 : 8));
#elifdef SHNG_ARCH_ARM32
        // BL is 4 bytes in A32 and in T32. The return address may carry the Thumb bit, so it is
        // cleared, and the site's bit 0 is set from the caller's state instead.
        return std::bit_cast<void *>(((ret & ~std::uintptr_t {1}) - 4) |
                                     (caller & std::uintptr_t {1}));
#endif
    }

    int g_failures = 0;

    void check(bool ok, std::string_view what) {
        if (!ok) {
            std::println(stderr, "MISMATCH {}", what);
            ++g_failures;
        }
    }

    void check(const std::expected<void, shng::error> &r, std::string_view what) {
        if (!r) {
            std::println(stderr, "FAILED {}: {}", what, shng::to_string(r.error().code));
            ++g_failures;
        }
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    // Before hooking: 3 items at 10 each.
    check(g_checkout_total(3) == 35, "checkout before the hook");
    const std::uintptr_t ret = g_called_from;
    check(g_quote(3) == 29, "quote before the hook");

    void *site = call_site_before(ret, std::bit_cast<std::uintptr_t>(&checkout_total));
    std::println("checkout_total calls unit_price at {}", site);

    // Created disabled and enabled only once stored in g_site_hook, because half_price reads
    // original() from there: until the move the global is empty and original() is null.
    auto h = shng::call_site_hook<int(int)>::create(site, &half_price, {.start_disabled = true});
    if (!h) {
        std::println(stderr,
                     "hook failed: {} at {:#x}",
                     shng::to_string(h.error().code),
                     h.error().address);
        return 1;
    }
    g_site_hook = std::move(*h);
    check(g_checkout_total(3) == 35, "checkout created disabled");
    check(g_site_hook.enable(), "first enable");
    check(g_site_hook.original()(3) == 10, "original() is unit_price");

    // Only the call inside checkout_total changed.
    check(g_checkout_total(3) == 20, "checkout while hooked");
    check(g_quote(3) == 29, "quote while hooked");
    check(g_unit_price(3) == 10, "unit_price called directly");
    std::println("hooked: checkout_total(3) = {}, quote(3) = {}", g_checkout_total(3), g_quote(3));

    check(g_site_hook.disable(), "disable");
    check(g_checkout_total(3) == 35, "checkout while disabled");
    check(g_site_hook.enable(), "enable");
    check(g_checkout_total(3) == 20, "checkout re-enabled");

    // reset() (or destroying the hook) puts the original call back.
    g_site_hook.reset();
    check(g_checkout_total(3) == 35, "checkout after reset");
    std::println("after reset: checkout_total(3) = {}", g_checkout_total(3));

    if (g_failures != 0) {
        std::println(stderr, "{} check(s) failed", g_failures);
        return 1;
    }
    std::println("ok");
    return 0;
}
