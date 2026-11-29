// The AArch64 trampoline layout is pure computation on decoded bytes; these run on every host
// whose Capstone carries the AArch64 module. Nothing here executes AArch64 code.
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_AARCH64
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <initializer_list>
#    include <span>
#    include <vector>

#    include <safetyhook-ng/detail/engine.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>
#    include <safetyhook-ng/policy/patch.hpp>
#    include <safetyhook-ng/policy/threads.hpp>

#    include "arch/arm64/inline_plan.hpp"
#    include "arch/arm64/jumps.hpp"

namespace {
    using namespace shng;
    using namespace shng::detail;

    // Every address fits 32 bits, so the cases also run on an x86_32 host.
    constexpr std::uintptr_t k_target = 0x1000'0000;
    // In B reach of k_target.
    constexpr std::uintptr_t k_near = k_target + 0x1000;
    // 1.75 GiB away: out of reach of every AArch64 branch field.
    constexpr std::uintptr_t k_far        = 0x8000'0000;
    constexpr std::size_t    k_tramp_size = 256;

    constexpr std::uint32_t k_ldr_x16_8 = 0x5800'0050U;
    constexpr std::uint32_t k_br_x16    = 0xD61F'0200U;
    constexpr std::uint32_t k_bti_c     = 0xD503'245FU;
    constexpr std::uint32_t k_bti_j     = 0xD503'249FU;
    constexpr std::uint32_t k_paciasp   = 0xD503'233FU;
    constexpr std::uint32_t k_pacibsp   = 0xD503'237FU;

    /// mov w0, #42; mov w1, #1; add w0, w0, w1; nop; ret
    constexpr std::array<std::uint32_t, 5> k_ret43 {
        0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD503'201F, 0xD65F'03C0};

    auto le(std::initializer_list<std::uint32_t> words) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t w : words) {
            for (std::size_t b = 0; b < 4; ++b) {
                out.push_back(static_cast<std::uint8_t>(w >> (8 * b)));
            }
        }
        return out;
    }

    auto ret43() -> std::vector<std::uint8_t> {
        return le({k_ret43[0], k_ret43[1], k_ret43[2], k_ret43[3], k_ret43[4]});
    }

    auto word(std::span<const std::uint8_t> bytes, std::size_t off) -> std::uint32_t {
        REQUIRE(off + 4 <= bytes.size());
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(bytes[off + n]) << (8 * n);
        }
        return w;
    }

    auto quad(std::span<const std::uint8_t> bytes, std::size_t off) -> std::uint64_t {
        return word(bytes, off) | (static_cast<std::uint64_t>(word(bytes, off + 4)) << 32);
    }

    auto tramp(const inline_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.trampoline}.first(p.trampoline_size);
    }

    auto at(std::uintptr_t exec) -> alloc::allocation {
        return {.exec = exec, .write = exec, .size = k_tramp_size};
    }

    auto analyze(jump_form form, bool allow, std::span<const std::uint8_t> code)
        -> inline_analysis {
        auto a = arm64::analyze(k_target, form, allow, code);
        REQUIRE(a.has_value());
        return *a;
    }

    auto check_back(const inline_plan &p, std::initializer_list<threads::ip_map> expected) -> void {
        REQUIRE(p.back_count == expected.size());
        std::size_t n = 0;
        for (const threads::ip_map &m : expected) {
            CAPTURE(n);
            CHECK(p.back_maps.at(n).from == m.from);
            CHECK(p.back_maps.at(n).to == m.to);
            ++n;
        }
    }
} // namespace

TEST_CASE("arm64 inline analysis", "[arm64]") {
    const auto code = ret43();

    SECTION("rel32 steals one instruction; the trampoline stays in B reach") {
        const auto a = analyze(jump_form::rel32, false, code);
        CHECK(a.insn_count == 1);
        CHECK(a.patch_size == 4);
        // Thunk 16, BTI 4, one plain instruction 4, B back 4.
        CHECK(a.trampoline_size == 28);
        constexpr std::uintptr_t reach = (std::uintptr_t {1} << 27) - 28;
        CHECK(a.trampoline_range.lo == k_target + 4 - reach);
        CHECK(a.trampoline_range.hi == k_target + reach);
    }
    SECTION("abs_indirect steals four and may go anywhere") {
        const auto a = analyze(jump_form::abs_indirect, true, code);
        CHECK(a.insn_count == 4);
        CHECK(a.patch_size == 16);
        CHECK(a.allow_scratch_clobber);
        // BTI 4, four plain instructions 16, x16 jump back 16.
        CHECK(a.trampoline_size == 36);
        CHECK(a.trampoline_range.lo == alloc::anywhere.lo);
        CHECK(a.trampoline_range.hi == alloc::anywhere.hi);
    }
    SECTION("errors") {
        const auto err = [&](std::uintptr_t target, jump_form form, bool allow) -> errc {
            const auto a = arm64::analyze(target, form, allow, code);
            REQUIRE_FALSE(a.has_value());
            return a.error().code;
        };
        CHECK(err(k_target, jump_form::abs_indirect, false) == errc::ip_relative_out_of_range);
        CHECK(err(k_target, jump_form::hot_patch, true) == errc::invalid_argument);
        CHECK(err(k_target + 2, jump_form::rel32, false) == errc::invalid_argument);
        CHECK(err(0, jump_form::rel32, false) == errc::invalid_argument);

        // ret, then words the analysis must not run into.
        const auto short_fn  = le({0xD65F'03C0, 0xD420'0000, 0xD420'0000, 0xD420'0000});
        const auto too_short = arm64::analyze(k_target, jump_form::abs_indirect, true, short_fn);
        REQUIRE_FALSE(too_short.has_value());
        CHECK(too_short.error().code == errc::not_enough_space);
        // A lone ret is still a whole rel32 patch.
        CHECK(arm64::analyze(k_target, jump_form::rel32, false, short_fn).has_value());

        // The window ends before the 16 bytes abs_indirect needs.
        const auto truncated =
            arm64::analyze(k_target, jump_form::abs_indirect, true, std::span {code}.first(8));
        REQUIRE_FALSE(truncated.has_value());
        CHECK(truncated.error().code == errc::failed_to_query);
    }
}

TEST_CASE("arm64 inline plan, near destination", "[arm64]") {
    const auto code = ret43();
    const auto a    = analyze(jump_form::rel32, false, code);
    const auto p    = arm64::plan(a, k_target + 0x2000, at(k_near));
    REQUIRE(p.has_value());
    CHECK(p->patch_address == k_target);
    CHECK(p->patch_size == 4);
    // B k_target + 0x2000, straight to the destination.
    CHECK(word(p->patch, 0) == 0x1400'0800U);
    CHECK(word(p->original, 0) == k_ret43[0]);
    // BTI jc, the copy, B back to k_target + 4.
    CHECK(p->original_entry == k_near);
    REQUIRE(p->trampoline_size == 12);
    CHECK(word(tramp(*p), 0) == arm64::k_bti_jc);
    CHECK(word(tramp(*p), 4) == k_ret43[0]);
    CHECK(word(tramp(*p), 8) == *arm64::encode_b(k_near + 8, k_target + 4));
    REQUIRE(p->map_count == 1);
    CHECK(p->maps[0].from == k_target);
    CHECK(p->maps[0].to == k_near + 4);
    check_back(*p,
               {{.from = k_near, .to = k_target},
                {.from = k_near + 4, .to = k_target},
                {.from = k_near + 8, .to = k_target + 4}});
}

TEST_CASE("arm64 inline plan, destination beyond B reach", "[arm64]") {
    const auto code = ret43();
    const auto a    = analyze(jump_form::rel32, false, code);
    const auto p    = arm64::plan(a, k_far, at(k_near));
    REQUIRE(p.has_value());
    // B to the thunk at the start of the trampoline.
    CHECK(word(p->patch, 0) == *arm64::encode_b(k_target, k_near));
    REQUIRE(p->trampoline_size == 28);
    CHECK(word(tramp(*p), 0) == k_ldr_x16_8);
    CHECK(word(tramp(*p), 4) == k_br_x16);
    CHECK(quad(tramp(*p), 8) == k_far);
    CHECK(p->original_entry == k_near + 16);
    CHECK(word(tramp(*p), 16) == arm64::k_bti_jc);
    CHECK(word(tramp(*p), 20) == k_ret43[0]);
    CHECK(word(tramp(*p), 24) == *arm64::encode_b(k_near + 24, k_target + 4));
    check_back(*p,
               {{.from = k_near, .to = k_target},
                {.from = k_near + 4, .to = k_target},
                {.from = k_near + 16, .to = k_target},
                {.from = k_near + 20, .to = k_target},
                {.from = k_near + 24, .to = k_target + 4}});
}

TEST_CASE("arm64 inline plan, abs_indirect", "[arm64]") {
    const auto code = ret43();
    const auto a    = analyze(jump_form::abs_indirect, true, code);

    SECTION("near trampoline returns with a B") {
        const auto p = arm64::plan(a, k_far, at(k_near));
        REQUIRE(p.has_value());
        CHECK(p->patch_size == 16);
        CHECK(word(p->patch, 0) == k_ldr_x16_8);
        CHECK(word(p->patch, 4) == k_br_x16);
        CHECK(quad(p->patch, 8) == k_far);
        for (std::size_t i = 0; i < 4; ++i) {
            CHECK(word(p->original, i * 4) == k_ret43.at(i));
        }
        CHECK(p->original_entry == k_near);
        REQUIRE(p->trampoline_size == 24);
        CHECK(word(tramp(*p), 20) == *arm64::encode_b(k_near + 20, k_target + 16));
        CHECK(p->map_count == 4);
        check_back(*p,
                   {{.from = k_near, .to = k_target},
                    {.from = k_near + 4, .to = k_target},
                    {.from = k_near + 8, .to = k_target + 4},
                    {.from = k_near + 12, .to = k_target + 8},
                    {.from = k_near + 16, .to = k_target + 12},
                    {.from = k_near + 20, .to = k_target + 16},
                    // The BR x16 of the patch restarts the function.
                    {.from = k_target + 4, .to = k_target}});
    }
    SECTION("far trampoline returns through x16") {
        const auto p = arm64::plan(a, k_near, at(k_far));
        REQUIRE(p.has_value());
        REQUIRE(p->trampoline_size == 36);
        CHECK(word(tramp(*p), 0) == arm64::k_bti_jc);
        CHECK(word(tramp(*p), 20) == k_ldr_x16_8);
        CHECK(word(tramp(*p), 24) == k_br_x16);
        CHECK(quad(tramp(*p), 28) == k_target + 16);
        check_back(*p,
                   {{.from = k_far, .to = k_target},
                    {.from = k_far + 4, .to = k_target},
                    {.from = k_far + 8, .to = k_target + 4},
                    {.from = k_far + 12, .to = k_target + 8},
                    {.from = k_far + 16, .to = k_target + 12},
                    {.from = k_far + 20, .to = k_target + 16},
                    {.from = k_far + 24, .to = k_target + 16},
                    // The BR x16 of the patch restarts the function.
                    {.from = k_target + 4, .to = k_target}});
    }
}

TEST_CASE("arm64 inline plan errors", "[arm64]") {
    const auto code = ret43();
    const auto a    = analyze(jump_form::rel32, false, code);

    // rel32 never returns through x16, so a trampoline out of B reach is refused.
    const auto far = arm64::plan(a, k_target + 0x2000, at(k_far));
    REQUIRE_FALSE(far.has_value());
    CHECK(far.error().code == errc::ip_relative_out_of_range);

    // A far destination needs the thunk, and the B to it does not reach either.
    const auto far_both = arm64::plan(a, k_far + 0x1000, at(k_far));
    REQUIRE_FALSE(far_both.has_value());
    CHECK(far_both.error().code == errc::ip_relative_out_of_range);

    CHECK(arm64::plan(a, 0, at(k_near)).error().code == errc::invalid_argument);
    CHECK(arm64::plan(a, k_far, at(0)).error().code == errc::invalid_argument);
    CHECK(arm64::plan(a, k_far, at(k_near + 2)).error().code == errc::invalid_argument);
    CHECK(arm64::plan(inline_analysis {}, k_far, at(k_near)).error().code ==
          errc::invalid_argument);

    auto small = at(k_near);
    small.size = 8;
    CHECK(arm64::plan(a, k_target + 0x2000, small).error().code == errc::not_enough_space);
}

TEST_CASE("arm64 inline plan keeps a BTI landing pad at the target", "[arm64]") {
    for (const std::uint32_t pad : {k_bti_c, k_bti_j, arm64::k_bti_jc}) {
        CAPTURE(pad);
        const auto code = le({pad, k_ret43[0], k_ret43[1], k_ret43[2], k_ret43[3], k_ret43[4]});

        SECTION("rel32 patches the instruction after the pad") {
            const auto a = analyze(jump_form::rel32, false, code);
            REQUIRE(a.insn_count == 1);
            CHECK(a.insns[0].address == k_target + 4);
            CHECK(a.patch_size == 4);
            constexpr std::uintptr_t reach = (std::uintptr_t {1} << 27) - 28;
            CHECK(a.trampoline_range.lo == k_target + 8 - reach);
            CHECK(a.trampoline_range.hi == k_target + 4 + reach);

            const auto p = arm64::plan(a, k_target + 0x2000, at(k_near));
            REQUIRE(p.has_value());
            CHECK(p->patch_address == k_target + 4);
            CHECK(p->patch_size == 4);
            CHECK(word(p->patch, 0) == *arm64::encode_b(k_target + 4, k_target + 0x2000));
            CHECK(word(p->original, 0) == k_ret43[0]);
            REQUIRE(p->trampoline_size == 12);
            CHECK(word(tramp(*p), 0) == arm64::k_bti_jc);
            CHECK(word(tramp(*p), 4) == k_ret43[0]);
            CHECK(word(tramp(*p), 8) == *arm64::encode_b(k_near + 8, k_target + 8));
            // A thread on the pad itself runs into the patch and needs no move.
            REQUIRE(p->map_count == 1);
            CHECK(p->maps[0].from == k_target + 4);
            CHECK(p->maps[0].to == k_near + 4);
            check_back(*p,
                       {{.from = k_near, .to = k_target + 4},
                        {.from = k_near + 4, .to = k_target + 4},
                        {.from = k_near + 8, .to = k_target + 8}});
        }
        SECTION("abs_indirect patches the 16 bytes after the pad") {
            const auto a = analyze(jump_form::abs_indirect, true, code);
            REQUIRE(a.insn_count == 4);
            CHECK(a.insns[0].address == k_target + 4);
            const auto p = arm64::plan(a, k_far, at(k_near));
            REQUIRE(p.has_value());
            CHECK(p->patch_address == k_target + 4);
            CHECK(p->patch_size == 16);
            CHECK(word(p->patch, 0) == k_ldr_x16_8);
            CHECK(word(p->patch, 4) == k_br_x16);
            CHECK(quad(p->patch, 8) == k_far);
            REQUIRE(p->trampoline_size == 24);
            CHECK(word(tramp(*p), 20) == *arm64::encode_b(k_near + 20, k_target + 20));
            check_back(*p,
                       {{.from = k_near, .to = k_target + 4},
                        {.from = k_near + 4, .to = k_target + 4},
                        {.from = k_near + 8, .to = k_target + 8},
                        {.from = k_near + 12, .to = k_target + 12},
                        {.from = k_near + 16, .to = k_target + 16},
                        {.from = k_near + 20, .to = k_target + 20},
                        {.from = k_target + 8, .to = k_target + 4}});
        }
    }
}

TEST_CASE("arm64 inline plan puts a BTI c pad in place of PACIASP or PACIBSP", "[arm64]") {
    for (const std::uint32_t pac : {k_paciasp, k_pacibsp}) {
        CAPTURE(pac);
        const auto code = le({pac, k_ret43[0], k_ret43[1], k_ret43[2], k_ret43[3], k_ret43[4]});

        SECTION("rel32 is BTI c then B, and the trampoline signs") {
            const auto a = analyze(jump_form::rel32, false, code);
            REQUIRE(a.insn_count == 2);
            CHECK(a.insns[0].address == k_target);
            CHECK(a.patch_size == 8);
            // Thunk 16, BTI 4, two plain instructions 8, B back 4.
            CHECK(a.trampoline_size == 32);

            const auto p = arm64::plan(a, k_target + 0x2000, at(k_near));
            REQUIRE(p.has_value());
            CHECK(p->patch_address == k_target);
            CHECK(p->patch_size == 8);
            CHECK(word(p->patch, 0) == k_bti_c);
            CHECK(word(p->patch, 4) == *arm64::encode_b(k_target + 4, k_target + 0x2000));
            CHECK(word(p->original, 0) == pac);
            CHECK(word(p->original, 4) == k_ret43[0]);
            REQUIRE(p->trampoline_size == 16);
            CHECK(word(tramp(*p), 0) == arm64::k_bti_jc);
            CHECK(word(tramp(*p), 4) == pac);
            CHECK(word(tramp(*p), 8) == k_ret43[0]);
            CHECK(word(tramp(*p), 12) == *arm64::encode_b(k_near + 12, k_target + 8));
            REQUIRE(p->map_count == 2);
            CHECK(p->maps[0].from == k_target);
            CHECK(p->maps[0].to == k_near + 4);
            CHECK(p->maps[1].from == k_target + 4);
            CHECK(p->maps[1].to == k_near + 8);
            check_back(*p,
                       {{.from = k_near, .to = k_target},
                        {.from = k_near + 4, .to = k_target},
                        {.from = k_near + 8, .to = k_target + 4},
                        {.from = k_near + 12, .to = k_target + 8},
                        // Past the BTI c, the PACIxSP it replaced has not run.
                        {.from = k_target + 4, .to = k_target}});
        }
        SECTION("rel32 to a far destination branches from the second word to the thunk") {
            const auto a = analyze(jump_form::rel32, false, code);
            const auto p = arm64::plan(a, k_far, at(k_near));
            REQUIRE(p.has_value());
            CHECK(word(p->patch, 0) == k_bti_c);
            CHECK(word(p->patch, 4) == *arm64::encode_b(k_target + 4, k_near));
            CHECK(quad(tramp(*p), 8) == k_far);
            CHECK(p->original_entry == k_near + 16);
        }
        SECTION("abs_indirect is BTI c then the 16-byte form") {
            const auto a = analyze(jump_form::abs_indirect, true, code);
            REQUIRE(a.insn_count == 5);
            CHECK(a.patch_size == 20);
            const auto p = arm64::plan(a, k_far, at(k_near));
            REQUIRE(p.has_value());
            CHECK(p->patch_address == k_target);
            CHECK(p->patch_size == 20);
            CHECK(word(p->patch, 0) == k_bti_c);
            CHECK(word(p->patch, 4) == k_ldr_x16_8);
            CHECK(word(p->patch, 8) == k_br_x16);
            CHECK(quad(p->patch, 12) == k_far);
            REQUIRE(p->trampoline_size == 28);
            CHECK(word(tramp(*p), 4) == pac);
            CHECK(word(tramp(*p), 24) == *arm64::encode_b(k_near + 24, k_target + 20));
            check_back(*p,
                       {{.from = k_near, .to = k_target},
                        {.from = k_near + 4, .to = k_target},
                        {.from = k_near + 8, .to = k_target + 4},
                        {.from = k_near + 12, .to = k_target + 8},
                        {.from = k_near + 16, .to = k_target + 12},
                        {.from = k_near + 20, .to = k_target + 16},
                        {.from = k_near + 24, .to = k_target + 20},
                        {.from = k_target + 4, .to = k_target},
                        {.from = k_target + 8, .to = k_target}});
        }
        SECTION("the window must cover the pad and the patch") {
            const auto truncated =
                arm64::analyze(k_target, jump_form::abs_indirect, true, std::span {code}.first(16));
            REQUIRE_FALSE(truncated.has_value());
            CHECK(truncated.error().code == errc::failed_to_query);
        }
    }
}

TEST_CASE("arm64 rel32 keeps the trampoline in B reach of relocated branch targets", "[arm64]") {
    // Every relocated branch then keeps a form without x16, which may be live inside the
    // function.
    SECTION("B 96 MiB ahead") {
        constexpr std::uintptr_t to   = k_target + 0x0600'0000;
        const auto               code = le({*arm64::encode_b(k_target, to), k_ret43[4]});
        const auto               a    = analyze(jump_form::rel32, false, code);
        // Thunk 16, BTI 4, the branch at its widest 20, B back 4.
        REQUIRE(a.trampoline_size == 44);
        constexpr std::uintptr_t reach = (std::uintptr_t {1} << 27) - 44;
        CHECK(a.trampoline_range.lo == to - reach);
        CHECK(a.trampoline_range.hi == k_target + reach);
    }
    SECTION("B.NE 512 KiB back") {
        constexpr std::uintptr_t to   = k_target - 0x8'0000;
        const auto               code = le({0x54C0'0001U, k_ret43[4]});
        const auto               a    = analyze(jump_form::rel32, false, code);
        REQUIRE(a.insns[0].target == to);
        constexpr std::uintptr_t reach = (std::uintptr_t {1} << 27) - 44;
        CHECK(a.trampoline_range.lo == k_target + 4 - reach);
        CHECK(a.trampoline_range.hi == to + reach);
    }
}

TEST_CASE("arm64 thunk literal sits at +8", "[arm64]") {
    // The EAT and call-site thunks retarget with one aligned 8-byte store at +8.
    constexpr std::uintptr_t to    = 0x1234'5678;
    const auto               w     = arm64::encode_abs_branch(to);
    const auto               bytes = le({w[0], w[1], w[2], w[3]});
    CHECK(word(bytes, 0) == k_ldr_x16_8);
    CHECK(word(bytes, 4) == k_br_x16);
    CHECK(quad(bytes, 8) == to);
}
#endif
