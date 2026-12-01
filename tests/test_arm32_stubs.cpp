// The ARM32 mid-hook stub blob is data and its context is plain data, so these checks run on
// every host. The stub itself executes in test_mid_hook.cpp on ARM32.
#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <type_traits>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/arch/arm32/context.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/mid_hook.hpp>

#include "arch/arm32/stubs/mid_stubs.inc"

namespace {
    namespace stubs = shng::detail::arm32::stubs;
    namespace frame = stubs::eabihf_frame;
    using shng::arm32::context;
    using shng::arm32::dreg;

    static_assert(sizeof(dreg) == 8);
    static_assert(offsetof(dreg, f64) == 0);
    static_assert(offsetof(dreg, f32) == 0);
    static_assert(std::is_same_v<decltype(dreg::f32), float[2]>);

#ifdef SHNG_ARCH_ARM32
    static_assert(std::is_same_v<shng::context, context>);
    // AAPCS aligns 64-bit members to 8, as the stub's frame does; i386 hosts align them to 4.
    static_assert(alignof(context) == 8);
#endif
    static_assert(std::is_standard_layout_v<context>);
    static_assert(sizeof(context) == frame::size);

    // Every register at its slot in the stub frame, and every alias on its register.
    static_assert(offsetof(context, r0) == frame::r0);
    static_assert(offsetof(context, r1) == frame::r0 + 4);
    static_assert(offsetof(context, r2) == frame::r0 + 8);
    static_assert(offsetof(context, r3) == frame::r0 + 12);
    static_assert(offsetof(context, r4) == frame::r4);
    static_assert(offsetof(context, r5) == frame::r0 + 20);
    static_assert(offsetof(context, r6) == frame::r0 + 24);
    static_assert(offsetof(context, r7) == frame::r0 + 28);
    static_assert(offsetof(context, r8) == frame::r0 + 32);
    static_assert(offsetof(context, r9) == frame::r0 + 36);
    static_assert(offsetof(context, r10) == frame::r0 + 40);
    static_assert(offsetof(context, r11) == frame::r0 + 44);
    static_assert(offsetof(context, r12) == frame::r0 + 48);
    static_assert(offsetof(context, ip) == offsetof(context, r12));
    static_assert(offsetof(context, r13) == frame::sp);
    static_assert(offsetof(context, sp) == frame::sp);
    static_assert(offsetof(context, r14) == frame::lr);
    static_assert(offsetof(context, lr) == frame::lr);
    static_assert(offsetof(context, r15) == frame::pc);
    static_assert(offsetof(context, pc) == frame::pc);
    static_assert(offsetof(context, cpsr) == frame::cpsr);
    static_assert(offsetof(context, fpscr) == frame::fpscr);
    static_assert(offsetof(context, d0) == frame::d0);
    static_assert(offsetof(context, d1) == frame::d0 + 8);
    static_assert(offsetof(context, d15) == frame::d0 + (15 * 8));
    static_assert(offsetof(context, d16) == frame::d16);
    static_assert(offsetof(context, d31) == frame::d16 + (15 * 8));

    static_assert(stubs::k_eabihf.bytes.size() <= shng::detail::k_mid_stub_alloc);
#ifdef SHNG_ARCH_ARM32
    static_assert(stubs::k_eabihf.slot_thumb_entry == shng::detail::k_mid_thumb_entry);
#endif

    auto word(std::size_t off) -> std::uint32_t {
        const auto b = stubs::k_eabihf.bytes;
        REQUIRE(off + 4 <= b.size());
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(b[off + n]) << (8 * n);
        }
        return w;
    }

    auto literal_holds(std::size_t slot, std::uint8_t marker) -> bool {
        const auto field = stubs::k_eabihf.bytes.subspan(slot, 4);
        return std::ranges::all_of(field, [marker](std::uint8_t b) { return b == marker; });
    }
} // namespace

TEST_CASE("arm32 mid stub blob carries its slot markers", "[stubs]") {
    const auto &s = stubs::k_eabihf;
    REQUIRE(s.bytes.size() % 4 == 0);
    // The A32 entry: push {r0-r3}.
    CHECK(word(0) == 0xE92D'000FU);

    std::array slots {s.slot_callback, s.slot_user, s.slot_resume, s.slot_d32};
    for (const auto slot : slots) {
        CAPTURE(slot);
        REQUIRE(slot + 4 <= s.bytes.size());
        CHECK(slot % 4 == 0);
    }
    CHECK(literal_holds(s.slot_callback, 0x11));
    CHECK(literal_holds(s.slot_user, 0x22));
    CHECK(literal_holds(s.slot_resume, 0x33));
    CHECK(literal_holds(s.slot_d32, 0x44));
    std::ranges::sort(slots);
    for (std::size_t n = 1; n < slots.size(); ++n) {
        CHECK(slots.at(n - 1) + 4 <= slots.at(n));
    }

    // The Thumb entry: `bx pc; nop`, 4-aligned so `bx pc` lands on the A32 word after it.
    CHECK(s.slot_thumb_entry % 4 == 0);
    CHECK(word(s.slot_thumb_entry) == 0xBF00'4778U);
    // That word is `push {r0-r3}` as well.
    CHECK(word(s.slot_thumb_entry + 4) == 0xE92D'000FU);
    CHECK(s.slot_thumb_entry + 8 <= slots[0]);
}
