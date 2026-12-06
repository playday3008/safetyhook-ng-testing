#include <cstddef>
#include <cstdint>

#include <array>
#include <type_traits>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/breakpoint_hook.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/easy.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/mid_hook.hpp>

#include "support/code_buffer.hpp"
#include "support/sample_code.hpp"

#if defined(_MSC_VER)
#    define SHNG_TEST_NOINLINE __declspec(noinline)
#elif defined(__clang__)
#    define SHNG_TEST_NOINLINE [[gnu::noinline]]
#else
#    define SHNG_TEST_NOINLINE [[gnu::noipa]]
#endif

namespace {
    volatile int g_sink;

    SHNG_TEST_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    int (*volatile g_add)(int, int) = &add;

    shng::inline_hook<int(int, int)> g_add_hook;

    auto add_hooked(int a, int b) -> int {
        return g_add_hook.original()(a, b) * 10;
    }

    /// `x + 1` for an int argument, with the 5-byte `add eax, imm32` (ARM64: `add w0, w0, #1`;
    /// RV64: `addiw a0, a0, 1`; ARM32: `add r0, r0, #1`) at k_add_at.
#if defined(SHNG_ARCH_ARM64)
    // nop; add w0, w0, #1; ret
    constexpr auto        k_plus1  = shng::test::a64<3>({0xD503'201F, 0x1100'0400, 0xD65F'03C0});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_RV64)
    // nop; addiw a0, a0, 1; ret
    constexpr auto        k_plus1  = shng::test::words<3>({0x0000'0013, 0x0015'051B, 0x0000'8067});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_ARM32)
    // A32 nop; add r0, r0, #1; bx lr
    constexpr auto        k_plus1  = shng::test::words<3>({0xE320'F000, 0xE280'0001, 0xE12F'FF1E});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
    // mov eax, ecx; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xC8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t                 k_add_at = 2;
#elif defined(SHNG_ARCH_X64)
    // mov eax, edi; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xF8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t                 k_add_at = 2;
#else
    // mov eax, [esp + 4]; add eax, 1; ret
    constexpr std::array<std::uint8_t, 10> k_plus1 {
        0x8B, 0x44, 0x24, 0x04, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_add_at = 4;
#endif
} // namespace

TEST_CASE("easy hook deduces signature", "[easy]") {
    auto h = shng::hook(&add, &add_hooked);
    STATIC_REQUIRE(
        std::is_same_v<decltype(h), std::expected<shng::inline_hook<int(int, int)>, shng::error>>);
    REQUIRE(h);
    g_add_hook = std::move(*h);
    CHECK(g_add(2, 3) == 50);
    g_add_hook.reset();
    CHECK(g_add(2, 3) == 5);
}

TEST_CASE("easy hook passes options", "[easy]") {
    auto h = shng::hook(&add, &add_hooked, {.start_disabled = true});
    REQUIRE(h);
    CHECK(!h->enabled());
    CHECK(g_add(2, 3) == 5);
}

TEST_CASE("easy mid hook forwards the callback", "[easy]") {
    auto code = shng::test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    void *target = reinterpret_cast<void *>(code.address() + k_add_at);

    int  count = 0;
    auto h     = shng::hook_mid(target, [&count](shng::context &) { ++count; });
    STATIC_REQUIRE(std::is_same_v<decltype(h), std::expected<shng::mid_hook<>, shng::error>>);
    REQUIRE(h);
    CHECK(code.as<int(int)>()(3) == 4);
    CHECK(count == 1);

    h->reset();
    auto disabled = shng::hook_mid(target, [](shng::context &) {}, {.start_disabled = true});
    REQUIRE(disabled);
    CHECK(!disabled->enabled());
}

// Windows ARM64 is built, not run.
#if !(defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64))
TEST_CASE("easy breakpoint hook forwards the callback", "[easy]") {
    auto code = shng::test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    void *target = reinterpret_cast<void *>(code.address() + k_add_at);

    int  count = 0;
    auto h     = shng::hook_breakpoint(target, [&count](shng::context &) { ++count; });
    STATIC_REQUIRE(
        std::is_same_v<decltype(h), std::expected<shng::breakpoint_hook<>, shng::error>>);
    REQUIRE(h);
    CHECK(h->kind() == shng::breakpoint_kind::software);
    CHECK(code.as<int(int)>()(3) == 4);
    CHECK(count == 1);
    CHECK(code.as<int(int)>()(3) == 4);
    CHECK(count == 2);

    h->reset();
    auto disabled = shng::hook_breakpoint(target, [](shng::context &) {}, {.start_disabled = true});
    REQUIRE(disabled);
    CHECK(!disabled->enabled());
}
#endif
