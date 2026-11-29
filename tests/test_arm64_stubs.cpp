// The AArch64 mid-hook stub blob is data and its context is plain data, so these checks run on
// every host. The stub itself executes in test_mid_hook.cpp on ARM64.
#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <type_traits>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/arch/arm64/context.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/mid_hook.hpp>

#include "arch/arm64/stubs/mid_stubs.inc"

namespace {
    namespace stubs = shng::detail::arm64::stubs;
    namespace frame = stubs::aapcs64_frame;
    using shng::arm64::context;
    using shng::arm64::qreg;

    static_assert(std::is_same_v<decltype(qreg::u8), std::uint8_t[16]>);
    static_assert(std::is_same_v<decltype(qreg::u16), std::uint16_t[8]>);
    static_assert(std::is_same_v<decltype(qreg::u32), std::uint32_t[4]>);
    static_assert(std::is_same_v<decltype(qreg::u64), std::uint64_t[2]>);
    static_assert(std::is_same_v<decltype(qreg::f32), float[4]>);
    static_assert(std::is_same_v<decltype(qreg::f64), double[2]>);
    static_assert(sizeof(qreg) == 16);

#ifdef SHNG_ARCH_ARM64
    static_assert(std::is_same_v<shng::context, context>);
#endif
    static_assert(std::is_standard_layout_v<context>);
    static_assert(sizeof(context) == frame::size);
    static_assert(offsetof(context, x0) == frame::x0);
    static_assert(offsetof(context, x1) == frame::x0 + 8);
    static_assert(offsetof(context, x15) == frame::x0 + (15 * 8));
    static_assert(offsetof(context, x16) == frame::x16);
    static_assert(offsetof(context, x17) == frame::x17);
    static_assert(offsetof(context, x18) == frame::x0 + (18 * 8));
    static_assert(offsetof(context, x28) == frame::x0 + (28 * 8));
    static_assert(offsetof(context, x29) == frame::x29);
    static_assert(offsetof(context, fp) == frame::x29);
    static_assert(offsetof(context, x30) == frame::x30);
    static_assert(offsetof(context, lr) == frame::x30);
    static_assert(offsetof(context, sp) == frame::sp);
    static_assert(offsetof(context, pc) == frame::pc);
    static_assert(offsetof(context, nzcv) == frame::nzcv);
    static_assert(offsetof(context, fpsr) == frame::fpsr);
    static_assert(offsetof(context, fpcr) == frame::fpcr);
    static_assert(offsetof(context, q0) == frame::q0);
    static_assert(offsetof(context, q31) == frame::q0 + (31 * 16));

    static_assert(stubs::k_aapcs64.bytes.size() <= shng::detail::k_mid_stub_alloc);

    auto word(std::size_t off) -> std::uint32_t {
        const auto b = stubs::k_aapcs64.bytes;
        REQUIRE(off % 4 == 0);
        REQUIRE(off + 4 <= b.size());
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(b[off + n]) << (8 * n);
        }
        return w;
    }

    auto literal_holds(std::size_t slot, std::uint8_t marker) -> bool {
        const auto field = stubs::k_aapcs64.bytes.subspan(slot, 8);
        return std::ranges::all_of(field, [marker](std::uint8_t b) { return b == marker; });
    }
} // namespace

TEST_CASE("arm64 mid stub blob carries its slot markers", "[stubs]") {
    const auto &s = stubs::k_aapcs64;
    REQUIRE(s.bytes.size() % 4 == 0);
    // BTI j
    CHECK(word(0) == 0xD503'249FU);

    std::array slots {s.slot_callback, s.slot_user, s.slot_resume};
    for (const auto slot : slots) {
        CAPTURE(slot);
        REQUIRE(slot + 8 <= s.bytes.size());
        // The literals are naturally aligned, given the 16-byte alignment of every allocation.
        CHECK(slot % 8 == 0);
    }
    CHECK(literal_holds(s.slot_callback, 0x11));
    CHECK(literal_holds(s.slot_user, 0x22));
    CHECK(literal_holds(s.slot_resume, 0x33));
    std::ranges::sort(slots);
    CHECK(slots[0] + 8 <= slots[1]);
    CHECK(slots[1] + 8 <= slots[2]);

    // `udf #0x4444`, which build_mid_stub replaces with `B resume`.
    CHECK(word(s.slot_resume_b) == 0x0000'4444U);
    CHECK(s.slot_resume_b < slots[0]);
}
