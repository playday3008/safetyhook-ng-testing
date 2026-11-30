// The RV64 mid-hook stub blob is data and its context is plain data, so these checks run on
// every host. The stub itself executes in test_mid_hook.cpp on RV64.
#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <type_traits>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/arch/rv64/context.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/mid_hook.hpp>

#include "arch/rv64/stubs/mid_stubs.inc"

namespace {
    namespace stubs = shng::detail::rv64::stubs;
    namespace frame = stubs::lp64d_frame;
    using shng::rv64::context;
    using shng::rv64::freg;

    static_assert(sizeof(freg) == 8);
    static_assert(offsetof(freg, f64) == 0);
    static_assert(offsetof(freg, f32) == 0);

#ifdef SHNG_ARCH_RV64
    static_assert(std::is_same_v<shng::context, context>);
#endif
    static_assert(std::is_standard_layout_v<context>);
    static_assert(sizeof(context) == frame::size);
    static_assert(offsetof(context, pc) == frame::pc);
    static_assert(offsetof(context, fcsr) == frame::fcsr);

    // Every register at its slot in the stub frame, and every psABI name on its register.
    static_assert(offsetof(context, x0) == frame::x0);
    static_assert(offsetof(context, zero) == offsetof(context, x0));
    static_assert(offsetof(context, x1) == frame::x0 + 8);
    static_assert(offsetof(context, ra) == offsetof(context, x1));
    static_assert(offsetof(context, x2) == frame::x0 + 16);
    static_assert(offsetof(context, sp) == offsetof(context, x2));
    static_assert(offsetof(context, x3) == frame::x0 + 24);
    static_assert(offsetof(context, gp) == offsetof(context, x3));
    static_assert(offsetof(context, x4) == frame::x0 + 32);
    static_assert(offsetof(context, tp) == offsetof(context, x4));
    static_assert(offsetof(context, x5) == frame::x0 + 40);
    static_assert(offsetof(context, t0) == offsetof(context, x5));
    static_assert(offsetof(context, x6) == frame::x0 + 48);
    static_assert(offsetof(context, t1) == offsetof(context, x6));
    static_assert(offsetof(context, x7) == frame::x0 + 56);
    static_assert(offsetof(context, t2) == offsetof(context, x7));
    static_assert(offsetof(context, x8) == frame::x0 + 64);
    static_assert(offsetof(context, s0) == offsetof(context, x8));
    static_assert(offsetof(context, fp) == offsetof(context, x8));
    static_assert(offsetof(context, x9) == frame::x0 + 72);
    static_assert(offsetof(context, s1) == offsetof(context, x9));
    static_assert(offsetof(context, x10) == frame::x0 + 80);
    static_assert(offsetof(context, a0) == offsetof(context, x10));
    static_assert(offsetof(context, x11) == frame::x0 + 88);
    static_assert(offsetof(context, a1) == offsetof(context, x11));
    static_assert(offsetof(context, x12) == frame::x0 + 96);
    static_assert(offsetof(context, a2) == offsetof(context, x12));
    static_assert(offsetof(context, x13) == frame::x0 + 104);
    static_assert(offsetof(context, a3) == offsetof(context, x13));
    static_assert(offsetof(context, x14) == frame::x0 + 112);
    static_assert(offsetof(context, a4) == offsetof(context, x14));
    static_assert(offsetof(context, x15) == frame::x0 + 120);
    static_assert(offsetof(context, a5) == offsetof(context, x15));
    static_assert(offsetof(context, x16) == frame::x0 + 128);
    static_assert(offsetof(context, a6) == offsetof(context, x16));
    static_assert(offsetof(context, x17) == frame::x0 + 136);
    static_assert(offsetof(context, a7) == offsetof(context, x17));
    static_assert(offsetof(context, x18) == frame::x0 + 144);
    static_assert(offsetof(context, s2) == offsetof(context, x18));
    static_assert(offsetof(context, x19) == frame::x0 + 152);
    static_assert(offsetof(context, s3) == offsetof(context, x19));
    static_assert(offsetof(context, x20) == frame::x0 + 160);
    static_assert(offsetof(context, s4) == offsetof(context, x20));
    static_assert(offsetof(context, x21) == frame::x0 + 168);
    static_assert(offsetof(context, s5) == offsetof(context, x21));
    static_assert(offsetof(context, x22) == frame::x0 + 176);
    static_assert(offsetof(context, s6) == offsetof(context, x22));
    static_assert(offsetof(context, x23) == frame::x0 + 184);
    static_assert(offsetof(context, s7) == offsetof(context, x23));
    static_assert(offsetof(context, x24) == frame::x0 + 192);
    static_assert(offsetof(context, s8) == offsetof(context, x24));
    static_assert(offsetof(context, x25) == frame::x0 + 200);
    static_assert(offsetof(context, s9) == offsetof(context, x25));
    static_assert(offsetof(context, x26) == frame::x0 + 208);
    static_assert(offsetof(context, s10) == offsetof(context, x26));
    static_assert(offsetof(context, x27) == frame::x0 + 216);
    static_assert(offsetof(context, s11) == offsetof(context, x27));
    static_assert(offsetof(context, x28) == frame::x0 + 224);
    static_assert(offsetof(context, t3) == offsetof(context, x28));
    static_assert(offsetof(context, x29) == frame::x0 + 232);
    static_assert(offsetof(context, t4) == offsetof(context, x29));
    static_assert(offsetof(context, x30) == frame::x0 + 240);
    static_assert(offsetof(context, t5) == offsetof(context, x30));
    static_assert(offsetof(context, x31) == frame::x0 + 248);
    static_assert(offsetof(context, t6) == offsetof(context, x31));
    static_assert(offsetof(context, f0) == frame::f0);
    static_assert(offsetof(context, ft0) == offsetof(context, f0));
    static_assert(offsetof(context, f1) == frame::f0 + 8);
    static_assert(offsetof(context, ft1) == offsetof(context, f1));
    static_assert(offsetof(context, f2) == frame::f0 + 16);
    static_assert(offsetof(context, ft2) == offsetof(context, f2));
    static_assert(offsetof(context, f3) == frame::f0 + 24);
    static_assert(offsetof(context, ft3) == offsetof(context, f3));
    static_assert(offsetof(context, f4) == frame::f0 + 32);
    static_assert(offsetof(context, ft4) == offsetof(context, f4));
    static_assert(offsetof(context, f5) == frame::f0 + 40);
    static_assert(offsetof(context, ft5) == offsetof(context, f5));
    static_assert(offsetof(context, f6) == frame::f0 + 48);
    static_assert(offsetof(context, ft6) == offsetof(context, f6));
    static_assert(offsetof(context, f7) == frame::f0 + 56);
    static_assert(offsetof(context, ft7) == offsetof(context, f7));
    static_assert(offsetof(context, f8) == frame::f0 + 64);
    static_assert(offsetof(context, fs0) == offsetof(context, f8));
    static_assert(offsetof(context, f9) == frame::f0 + 72);
    static_assert(offsetof(context, fs1) == offsetof(context, f9));
    static_assert(offsetof(context, f10) == frame::f0 + 80);
    static_assert(offsetof(context, fa0) == offsetof(context, f10));
    static_assert(offsetof(context, f11) == frame::f0 + 88);
    static_assert(offsetof(context, fa1) == offsetof(context, f11));
    static_assert(offsetof(context, f12) == frame::f0 + 96);
    static_assert(offsetof(context, fa2) == offsetof(context, f12));
    static_assert(offsetof(context, f13) == frame::f0 + 104);
    static_assert(offsetof(context, fa3) == offsetof(context, f13));
    static_assert(offsetof(context, f14) == frame::f0 + 112);
    static_assert(offsetof(context, fa4) == offsetof(context, f14));
    static_assert(offsetof(context, f15) == frame::f0 + 120);
    static_assert(offsetof(context, fa5) == offsetof(context, f15));
    static_assert(offsetof(context, f16) == frame::f0 + 128);
    static_assert(offsetof(context, fa6) == offsetof(context, f16));
    static_assert(offsetof(context, f17) == frame::f0 + 136);
    static_assert(offsetof(context, fa7) == offsetof(context, f17));
    static_assert(offsetof(context, f18) == frame::f0 + 144);
    static_assert(offsetof(context, fs2) == offsetof(context, f18));
    static_assert(offsetof(context, f19) == frame::f0 + 152);
    static_assert(offsetof(context, fs3) == offsetof(context, f19));
    static_assert(offsetof(context, f20) == frame::f0 + 160);
    static_assert(offsetof(context, fs4) == offsetof(context, f20));
    static_assert(offsetof(context, f21) == frame::f0 + 168);
    static_assert(offsetof(context, fs5) == offsetof(context, f21));
    static_assert(offsetof(context, f22) == frame::f0 + 176);
    static_assert(offsetof(context, fs6) == offsetof(context, f22));
    static_assert(offsetof(context, f23) == frame::f0 + 184);
    static_assert(offsetof(context, fs7) == offsetof(context, f23));
    static_assert(offsetof(context, f24) == frame::f0 + 192);
    static_assert(offsetof(context, fs8) == offsetof(context, f24));
    static_assert(offsetof(context, f25) == frame::f0 + 200);
    static_assert(offsetof(context, fs9) == offsetof(context, f25));
    static_assert(offsetof(context, f26) == frame::f0 + 208);
    static_assert(offsetof(context, fs10) == offsetof(context, f26));
    static_assert(offsetof(context, f27) == frame::f0 + 216);
    static_assert(offsetof(context, fs11) == offsetof(context, f27));
    static_assert(offsetof(context, f28) == frame::f0 + 224);
    static_assert(offsetof(context, ft8) == offsetof(context, f28));
    static_assert(offsetof(context, f29) == frame::f0 + 232);
    static_assert(offsetof(context, ft9) == offsetof(context, f29));
    static_assert(offsetof(context, f30) == frame::f0 + 240);
    static_assert(offsetof(context, ft10) == offsetof(context, f30));
    static_assert(offsetof(context, f31) == frame::f0 + 248);
    static_assert(offsetof(context, ft11) == offsetof(context, f31));

    static_assert(stubs::k_lp64d.bytes.size() <= shng::detail::k_mid_stub_alloc);

    auto literal_holds(std::size_t slot, std::uint8_t marker) -> bool {
        const auto field = stubs::k_lp64d.bytes.subspan(slot, 8);
        return std::ranges::all_of(field, [marker](std::uint8_t b) { return b == marker; });
    }
} // namespace

TEST_CASE("rv64 mid stub blob carries its slot markers", "[stubs]") {
    const auto &s = stubs::k_lp64d;
    REQUIRE(s.bytes.size() % 2 == 0);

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

    // The word build_mid_stub replaces with `JAL x0, resume`, at an instruction boundary.
    REQUIRE(s.slot_resume_jal % 2 == 0);
    REQUIRE(s.slot_resume_jal + 4 <= slots[0]);
    for (std::size_t n = 0; n < 4; ++n) {
        CHECK(s.bytes[s.slot_resume_jal + n] == 0x44);
    }
}
