// The AArch64 relocator and encoders are pure computation; these run on every host whose
// Capstone carries the AArch64 module. Inputs are decoded through the AArch64 decoder, and the
// output is decoded again to check it.
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_AARCH64
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <initializer_list>
#    include <span>
#    include <vector>

#    include <safetyhook-ng/error.hpp>

#    include "arch/arm64/jumps.hpp"
#    include "arch/arm64/relocate.hpp"
#    include "decode/decoder.hpp"

namespace {
    using namespace shng::detail;
    using decode::insn;
    using decode::kind;

    // Every address fits 32 bits, so the cases also run on an x86_32 host.
    constexpr std::uintptr_t k_src = 0x1000'0000;
    // 1.75 GiB away: out of reach of every AArch64 branch field.
    constexpr std::uintptr_t k_far = 0x8000'0000;
    // 64 MiB away: inside imm26 reach, outside imm19 and imm14 reach.
    constexpr std::uintptr_t k_mid = k_src + 0x0400'0000;
    // Close enough for every field.
    constexpr std::uintptr_t k_near = k_src + 0x1000;

    constexpr std::uint32_t k_nop    = 0xD503'201FU;
    constexpr std::uint32_t k_br_x16 = 0xD61F'0200U;

    auto le(std::uint32_t w) -> std::array<std::uint8_t, 4> {
        return {static_cast<std::uint8_t>(w),
                static_cast<std::uint8_t>(w >> 8),
                static_cast<std::uint8_t>(w >> 16),
                static_cast<std::uint8_t>(w >> 24)};
    }

    auto decode_word(std::uint32_t w, std::uintptr_t pc) -> insn {
        auto d = decode::decoder::open(decode::isa::aarch64);
        REQUIRE(d.has_value());
        const auto b = le(w);
        auto       i = d->decode(pc, b);
        REQUIRE(i.has_value());
        return *i;
    }

    auto decode_words(std::uintptr_t at, std::initializer_list<std::uint32_t> words)
        -> std::vector<insn> {
        std::vector<insn> out;
        for (const std::uint32_t w : words) {
            out.push_back(decode_word(w, at));
            at += 4;
        }
        return out;
    }

    auto word(const arm64::relocated &r, std::size_t off) -> std::uint32_t {
        REQUIRE(off + 4 <= r.size);
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(r.code.at(off + n)) << (8 * n);
        }
        return w;
    }

    auto quad(const arm64::relocated &r, std::size_t off) -> std::uint64_t {
        return word(r, off) | (static_cast<std::uint64_t>(word(r, off + 4)) << 32);
    }

    /// The output word at `off`, decoded where it runs.
    auto out_insn(const arm64::relocated &r, std::uintptr_t dest, std::size_t off) -> insn {
        return decode_word(word(r, off), dest + off);
    }

    auto relocate_words(std::uintptr_t                       dest,
                        std::initializer_list<std::uint32_t> words,
                        bool allow_scratch_clobber = false) -> arm64::relocated {
        const auto in = decode_words(k_src, words);
        auto       r  = arm64::relocate(in, dest, allow_scratch_clobber);
        REQUIRE(r.has_value());
        return *r;
    }

    /// The literal branch `LDR x16, #8; BR x16; .quad to` at `off`.
    auto check_abs_branch(const arm64::relocated &r,
                          std::uintptr_t          dest,
                          std::size_t             off,
                          std::uintptr_t          to) -> void {
        const insn ldr = out_insn(r, dest, off);
        CHECK(ldr.kind == kind::pc_rel_load);
        CHECK(ldr.reg == 16);
        CHECK(ldr.target == dest + off + 8);
        CHECK(word(r, off + 4) == k_br_x16);
        CHECK(out_insn(r, dest, off + 4).kind == kind::indirect_branch);
        CHECK(quad(r, off + 8) == to);
    }

    /// `r.back_maps` is exactly `expected`.
    auto check_back(const arm64::relocated                      &r,
                    std::initializer_list<shng::threads::ip_map> expected) -> void {
        REQUIRE(r.back_count == expected.size());
        std::size_t n = 0;
        for (const shng::threads::ip_map &m : expected) {
            CAPTURE(n);
            CHECK(r.back_maps.at(n).from == m.from);
            CHECK(r.back_maps.at(n).to == m.to);
            ++n;
        }
    }

    /// No word of `r` is an instruction naming x16: the LDR x16 literal or BR/BLR x16.
    auto check_no_x16(const arm64::relocated &r) -> void {
        for (std::size_t off = 0; off < r.size; off += 4) {
            CAPTURE(off);
            const std::uint32_t w = word(r, off);
            CHECK(w != k_br_x16);
            CHECK(w != 0xD63F'0200U);
            CHECK((w & 0xFF00'001FU) != 0x5800'0010U);
        }
    }

    /// True if the AArch64 register field at `lo` of `w` names x16 or x17.
    auto names_ip(std::uint32_t w, unsigned lo) -> bool {
        const std::uint32_t r = (w >> lo) & 0x1FU;
        return r == 16 || r == 17;
    }
} // namespace

TEST_CASE("arm64 fits", "[arm64]") {
    CHECK(arm64::fits_b26(k_src, k_src + 0x07FF'FFFC));
    CHECK_FALSE(arm64::fits_b26(k_src, k_src + 0x0800'0000));
    CHECK(arm64::fits_b26(k_src, k_src - 0x0800'0000));
    CHECK_FALSE(arm64::fits_b26(k_src, k_src - 0x0800'0004));
    CHECK_FALSE(arm64::fits_b26(k_src, k_src + 2));

    CHECK(arm64::fits_imm19(k_src, k_src + 0x000F'FFFC));
    CHECK_FALSE(arm64::fits_imm19(k_src, k_src + 0x0010'0000));
    CHECK(arm64::fits_imm19(k_src, k_src - 0x0010'0000));
    CHECK_FALSE(arm64::fits_imm19(k_src, k_src - 0x0010'0004));

    CHECK(arm64::fits_imm14(k_src, k_src + 0x7FFC));
    CHECK_FALSE(arm64::fits_imm14(k_src, k_src + 0x8000));
    CHECK(arm64::fits_imm14(k_src, k_src - 0x8000));
    CHECK_FALSE(arm64::fits_imm14(k_src, k_src - 0x8004));

    CHECK_FALSE(arm64::fits_b26(k_src, k_far));
}

TEST_CASE("arm64 encode_b and encode_bl", "[arm64]") {
    CHECK(arm64::encode_b(0x1000, 0x1008) == 0x1400'0002U);
    CHECK(arm64::encode_b(0x1000, 0x0FFC) == 0x17FF'FFFFU);
    CHECK(arm64::encode_bl(0x1000, 0x1010) == 0x9400'0004U);
    CHECK(arm64::encode_b(k_src, k_src - 0x0800'0000) == 0x1600'0000U);

    const auto far = arm64::encode_b(k_src, k_far);
    REQUIRE_FALSE(far.has_value());
    CHECK(far.error().code == shng::errc::ip_relative_out_of_range);
    CHECK(far.error().address == k_src);
    CHECK_FALSE(arm64::encode_bl(k_src, k_far).has_value());
}

TEST_CASE("arm64 encode_abs_branch and encode_abs_call", "[arm64]") {
    CHECK(arm64::encode_abs_branch(0x8765'4321) ==
          std::array<std::uint32_t, 4> {0x5800'0050U, k_br_x16, 0x8765'4321U, 0});
    CHECK(arm64::encode_abs_call(0x8765'4321) ==
          std::array<std::uint32_t, 5> {0x5800'0070U, 0xD63F'0200U, 0x1400'0003U, 0x8765'4321U, 0});
}

TEST_CASE("B in reach stays direct", "[arm64]") {
    // B #0x100000
    const auto r = relocate_words(k_mid, {0x1404'0000U});
    REQUIRE(r.size == 4);
    const insn b = out_insn(r, k_mid, 0);
    CHECK(b.kind == kind::rel_jump);
    CHECK(b.target == k_src + 0x10'0000);
}

TEST_CASE("B out of reach becomes literal branch", "[arm64]") {
    const auto r = relocate_words(k_far, {0x1404'0000U});
    REQUIRE(r.size == 16);
    check_abs_branch(r, k_far, 0, k_src + 0x10'0000);
}

TEST_CASE("BL far keeps return path", "[arm64]") {
    // BL #0x40
    const auto r = relocate_words(k_far, {0x9400'0010U});
    REQUIRE(r.size == 20);
    const insn ldr = out_insn(r, k_far, 0);
    CHECK(ldr.kind == kind::pc_rel_load);
    CHECK(ldr.reg == 16);
    CHECK(ldr.target == k_far + 12);
    const insn blr = out_insn(r, k_far, 4);
    CHECK(word(r, 4) == 0xD63F'0200U);
    CHECK(blr.kind == kind::indirect_branch);
    CHECK_FALSE(blr.ends_flow);
    const insn skip = out_insn(r, k_far, 8);
    CHECK(skip.kind == kind::rel_jump);
    CHECK(skip.target == k_far + 20);
    CHECK(quad(r, 12) == k_src + 0x40);

    // In reach, BL stays one instruction.
    const auto near = relocate_words(k_mid, {0x9400'0010U});
    REQUIRE(near.size == 4);
    const insn bl = out_insn(near, k_mid, 0);
    CHECK(bl.kind == kind::rel_call);
    CHECK(bl.target == k_src + 0x40);
}

TEST_CASE("B.cond far uses inverted skip", "[arm64]") {
    SECTION("B.NE becomes B.EQ over the literal branch") {
        // B.NE #0x40
        const auto r = relocate_words(k_far, {0x5400'0201U});
        REQUIRE(r.size == 20);
        CHECK(word(r, 0) == 0x5400'00A0U);
        const insn skip = out_insn(r, k_far, 0);
        CHECK(skip.kind == kind::cond_jump);
        CHECK(skip.cond == 0);
        CHECK(skip.target == k_far + 20);
        check_abs_branch(r, k_far, 4, k_src + 0x40);
    }
    SECTION("B.GE inverts to B.LT") {
        const auto r = relocate_words(k_far, {0x5400'020AU});
        CHECK(out_insn(r, k_far, 0).cond == 0xB);
    }
    SECTION("BC.cond keeps bit 4 inverted and direct") {
        // BC.NE #0x40
        const auto r = relocate_words(k_far, {0x5400'0211U});
        REQUIRE(r.size == 20);
        CHECK(word(r, 0) == 0x5400'00B0U);
        CHECK(out_insn(r, k_far, 0).cond == 0);
        check_abs_branch(r, k_far, 4, k_src + 0x40);

        const auto near = relocate_words(k_near, {0x5400'0211U});
        REQUIRE(near.size == 4);
        CHECK((word(near, 0) & 0x10U) != 0);
        const insn bc = out_insn(near, k_near, 0);
        CHECK(bc.kind == kind::cond_jump);
        CHECK(bc.cond == 1);
        CHECK(bc.target == k_src + 0x40);
    }
    SECTION("B.AL far is a plain literal branch") {
        const auto r = relocate_words(k_far, {0x5400'020EU});
        REQUIRE(r.size == 16);
        check_abs_branch(r, k_far, 0, k_src + 0x40);
    }
    SECTION("B.cond in imm19 reach stays direct") {
        const auto r = relocate_words(k_near, {0x5400'0201U});
        REQUIRE(r.size == 4);
        const insn b = out_insn(r, k_near, 0);
        CHECK(b.cond == 1);
        CHECK(b.target == k_src + 0x40);
    }
}

TEST_CASE("CBZ/TBZ far", "[arm64]") {
    SECTION("CBZ x3 becomes CBNZ x3") {
        // CBZ x3, #8
        const auto r = relocate_words(k_far, {0xB400'0043U});
        REQUIRE(r.size == 20);
        CHECK(word(r, 0) == 0xB500'00A3U);
        const insn skip = out_insn(r, k_far, 0);
        CHECK(skip.kind == kind::cond_jump);
        CHECK(skip.reg == 3);
        CHECK(skip.target == k_far + 20);
        check_abs_branch(r, k_far, 4, k_src + 8);
    }
    SECTION("CBNZ w5 becomes CBZ w5") {
        // CBNZ w5, #-4
        const auto r = relocate_words(k_far, {0x35FF'FFE5U});
        CHECK(word(r, 0) == 0x3400'00A5U);
        check_abs_branch(r, k_far, 4, k_src - 4);
    }
    SECTION("TBNZ x2, #33 becomes TBZ x2, #33") {
        // TBNZ x2, #33, #8
        const auto r = relocate_words(k_far, {0xB708'0042U});
        REQUIRE(r.size == 20);
        CHECK(word(r, 0) == 0xB608'00A2U);
        const insn skip = out_insn(r, k_far, 0);
        CHECK(skip.reg == 2);
        CHECK(skip.target == k_far + 20);
        check_abs_branch(r, k_far, 4, k_src + 8);
    }
    SECTION("TBZ out of imm14 reach but in imm19 reach expands, without x16") {
        // TBZ w1, #0, #8
        const auto r = relocate_words(k_src + 0x10'0000 - 0x1000, {0x3600'0041U});
        CHECK(r.size == 8);
        check_no_x16(r);
    }
    SECTION("CBZ and TBZ in reach stay direct") {
        const auto cb = relocate_words(k_near, {0xB400'0043U});
        REQUIRE(cb.size == 4);
        CHECK(out_insn(cb, k_near, 0).target == k_src + 8);
        CHECK(out_insn(cb, k_near, 0).reg == 3);
        const auto tb = relocate_words(k_near, {0xB708'0042U});
        REQUIRE(tb.size == 4);
        CHECK((word(tb, 0) & 0xFFF8'001FU) == (0xB708'0042U & 0xFFF8'001FU));
        CHECK(out_insn(tb, k_near, 0).target == k_src + 8);
    }
}

TEST_CASE("ADRP keeps the page value", "[arm64]") {
    // ADRP x1, #0x1000 at k_src + 0x234
    const auto in = decode_words(k_src + 0x234, {0xB000'0001U});
    REQUIRE(in[0].target == k_src + 0x1000);
    const auto r = arm64::relocate(in, k_far + 0x800, false);
    REQUIRE(r.has_value());
    REQUIRE(r->size == 16);
    const insn ldr = out_insn(*r, k_far + 0x800, 0);
    CHECK(ldr.kind == kind::pc_rel_load);
    CHECK_FALSE(ldr.simd_literal);
    CHECK(ldr.reg == 1);
    CHECK(ldr.target == k_far + 0x800 + 8);
    const insn skip = out_insn(*r, k_far + 0x800, 4);
    CHECK(skip.kind == kind::rel_jump);
    CHECK(skip.target == k_far + 0x800 + 16);
    CHECK(quad(*r, 8) == k_src + 0x1000);
}

TEST_CASE("ADR value", "[arm64]") {
    // ADR x0, #0x10; ADR x7, #0x13
    const auto r = relocate_words(k_far, {0x1000'0080U, 0x7000'0087U});
    REQUIRE(r.size == 32);
    CHECK(word(r, 0) == 0x5800'0040U);
    CHECK(word(r, 4) == 0x1400'0003U);
    CHECK(quad(r, 8) == k_src + 0x10);
    CHECK(word(r, 16) == 0x5800'0047U);
    CHECK(quad(r, 24) == k_src + 4 + 0x13);
}

TEST_CASE("LDR X literal uses only Xt", "[arm64]") {
    struct row {
        std::uint32_t  in;
        std::uintptr_t literal;
        std::uint32_t  load;
    };
    for (const row &c : {
             // LDR x0, #8 -> LDR x0, [x0]
             row {0x5800'0040U, k_src + 8, 0xF940'0000U},
             // LDR w3, #8 -> LDR w3, [x3]
             row {0x1800'0043U, k_src + 8, 0xB940'0063U},
             // LDRSW x4, #4 -> LDRSW x4, [x4]
             row {0x9800'0024U, k_src + 4, 0xB980'0084U},
         }) {
        CAPTURE(c.in);
        const auto r = relocate_words(k_far, {c.in});
        REQUIRE(r.size == 20);
        const std::uint32_t rt = c.in & 0x1FU;
        CHECK(word(r, 0) == (0x5800'0060U | rt));
        const insn ldr = out_insn(r, k_far, 0);
        CHECK(ldr.kind == kind::pc_rel_load);
        CHECK(ldr.reg == rt);
        CHECK(ldr.target == k_far + 12);
        CHECK(word(r, 4) == c.load);
        CHECK(out_insn(r, k_far, 4).kind == kind::plain);
        const insn skip = out_insn(r, k_far, 8);
        CHECK(skip.kind == kind::rel_jump);
        CHECK(skip.target == k_far + 20);
        CHECK(quad(r, 12) == c.literal);
        for (const std::size_t off : {0, 4, 8}) {
            // Rt, and Rn of the register load.
            CHECK_FALSE(names_ip(word(r, off), 0));
            CHECK_FALSE(names_ip(word(r, off), 5));
        }

        const auto near = relocate_words(k_near, {c.in});
        REQUIRE(near.size == 4);
        const insn direct = out_insn(near, k_near, 0);
        CHECK(direct.kind == kind::pc_rel_load);
        CHECK(direct.reg == rt);
        CHECK(direct.target == c.literal);
    }

    SECTION("an out-of-reach load into XZR is refused") {
        const auto in = decode_words(k_src, {0x5800'005FU});
        const auto r  = arm64::relocate(in, k_far, true);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::unsupported_instruction);
        CHECK(r.error().address == k_src);
    }
}

TEST_CASE("LDR Q literal needs allow_scratch_clobber", "[arm64]") {
    struct row {
        std::uint32_t in;
        std::uint32_t load;
    };
    for (const row &c : {
             // LDR q2, #8 -> LDR q2, [x17]
             row {0x9C00'0042U, 0x3DC0'0222U},
             // LDR s1, #8 -> LDR s1, [x17]
             row {0x1C00'0041U, 0xBD40'0221U},
             // LDR d1, #8 -> LDR d1, [x17]
             row {0x5C00'0041U, 0xFD40'0221U},
         }) {
        CAPTURE(c.in);
        const auto in      = decode_words(k_src, {c.in});
        const auto refused = arm64::relocate(in, k_far, false);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().code == shng::errc::unsupported_instruction);
        CHECK(refused.error().address == k_src);

        const auto r = arm64::relocate(in, k_far, true);
        REQUIRE(r.has_value());
        REQUIRE(r->size == 20);
        CHECK(word(*r, 0) == 0x5800'0071U);
        const insn ldr = out_insn(*r, k_far, 0);
        CHECK(ldr.reg == 17);
        CHECK(ldr.target == k_far + 12);
        CHECK(word(*r, 4) == c.load);
        CHECK(out_insn(*r, k_far, 8).target == k_far + 20);
        CHECK(quad(*r, 12) == k_src + 8);

        const auto near = arm64::relocate(in, k_near, false);
        REQUIRE(near.has_value());
        REQUIRE(near->size == 4);
        const insn direct = out_insn(*near, k_near, 0);
        CHECK(direct.simd_literal);
        CHECK(direct.target == k_src + 8);
    }
}

TEST_CASE("PRFM literal becomes NOP", "[arm64]") {
    // PRFM PLDL2KEEP, #8
    const auto r = relocate_words(k_near, {0xD800'0042U});
    REQUIRE(r.size == 4);
    CHECK(word(r, 0) == k_nop);
}

TEST_CASE("internal branch retargeted", "[arm64]") {
    // 0: B.NE #12 (-> 3)   4: ADR x0, #0x10   8: CBZ x1, #-8 (-> 0)   12: B #-4 (-> 2)
    const auto r = relocate_words(k_far, {0x5400'0061U, 0x1000'0080U, 0xB4FF'FFC1U, 0x17FF'FFFFU});
    // B.NE 4, ADR 16, CBZ 4, B 4.
    REQUIRE(r.size == 28);
    const insn bne = out_insn(r, k_far, 0);
    CHECK(bne.kind == kind::cond_jump);
    CHECK(bne.cond == 1);
    CHECK(bne.target == k_far + 24);
    const insn cbz = out_insn(r, k_far, 20);
    CHECK(cbz.kind == kind::cond_jump);
    CHECK(cbz.target == k_far);
    const insn b = out_insn(r, k_far, 24);
    CHECK(b.kind == kind::rel_jump);
    CHECK(b.target == k_far + 20);
    // A branch to the end of the stolen range is not internal.
    const auto out = relocate_words(k_far, {0x1400'0001U});
    CHECK(out.size == 16);
    CHECK(quad(out, 8) == k_src + 4);
}

TEST_CASE("ip maps cover every boundary", "[arm64]") {
    // 0: NOP   4: BL #0x40   8: B.NE #0x40   12: LDR x2, #0x40   16: ADRP x3, #0
    const auto r =
        relocate_words(k_far, {k_nop, 0x9400'0010U, 0x5400'0201U, 0x5800'0202U, 0x9000'0003U});
    // NOP 4, BL 20, B.NE 20, LDR 20, ADRP 16.
    REQUIRE(r.size == 80);

    const std::vector<shng::threads::ip_map> maps {
        {.from = k_src, .to = k_far},
        {.from = k_src + 4, .to = k_far + 4},
        {.from = k_src + 8, .to = k_far + 24},
        {.from = k_src + 12, .to = k_far + 44},
        {.from = k_src + 16, .to = k_far + 64},
    };
    REQUIRE(r.map_count == maps.size());
    for (std::size_t n = 0; n < maps.size(); ++n) {
        CAPTURE(n);
        CHECK(r.maps.at(n).from == maps[n].from);
        CHECK(r.maps.at(n).to == maps[n].to);
    }

    const std::vector<shng::threads::ip_map> back {
        {.from = k_far, .to = k_src},
        // BL: LDR, BLR re-run the BL; the B #12 after the call resumes after it.
        {.from = k_far + 4, .to = k_src + 4},
        {.from = k_far + 8, .to = k_src + 4},
        {.from = k_far + 12, .to = k_src + 8},
        // B.NE: the inverted branch re-runs it; the taken path resumes at its target.
        {.from = k_far + 24, .to = k_src + 8},
        {.from = k_far + 28, .to = k_src + 8 + 0x40},
        {.from = k_far + 32, .to = k_src + 8 + 0x40},
        // LDR literal: every step re-runs the load.
        {.from = k_far + 44, .to = k_src + 12},
        {.from = k_far + 48, .to = k_src + 12},
        {.from = k_far + 52, .to = k_src + 12},
        // ADRP: both steps re-run it.
        {.from = k_far + 64, .to = k_src + 16},
        {.from = k_far + 68, .to = k_src + 16},
    };
    REQUIRE(r.back_count == back.size());
    for (std::size_t n = 0; n < back.size(); ++n) {
        CAPTURE(n);
        CHECK(r.back_maps.at(n).from == back[n].from);
        CHECK(r.back_maps.at(n).to == back[n].to);
    }
}

TEST_CASE("arm64 relocate errors", "[arm64]") {
    SECTION("pc-relative forms without a rule") {
        // RETAASPPC, AUTIASPPC, PACIASPPC
        for (const std::uint32_t w : {0x5500'011FU, 0xF380'021FU, 0xDAC1'A3FEU}) {
            CAPTURE(w);
            const auto in = decode_words(k_src, {k_nop, w});
            const auto r  = arm64::relocate(in, k_near, true);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().code == shng::errc::unsupported_instruction);
            CHECK(r.error().address == k_src + 4);
        }
    }
    SECTION("empty input and unaligned dest") {
        CHECK(arm64::relocate({}, k_near, false).error().code == shng::errc::invalid_argument);
        const auto in = decode_words(k_src, {k_nop});
        CHECK(arm64::relocate(in, k_near + 2, false).error().code == shng::errc::invalid_argument);
    }
    SECTION("more than 16 instructions") {
        std::vector<insn> in;
        for (std::size_t n = 0; n < 17; ++n) {
            in.push_back(decode_word(k_nop, k_src + (4 * n)));
        }
        CHECK(arm64::relocate(in, k_near, false).error().code == shng::errc::not_enough_space);
        in.pop_back();
        const auto r = arm64::relocate(in, k_near, false);
        REQUIRE(r.has_value());
        CHECK(r->size == 64);
    }
    SECTION("plain, indirect and return instructions are copied") {
        // ADD x0, x0, #1; BLR x8; RET
        const auto r = relocate_words(k_far, {0x9100'0400U, 0xD63F'0100U, 0xD65F'03C0U});
        REQUIRE(r.size == 12);
        CHECK(word(r, 0) == 0x9100'0400U);
        CHECK(word(r, 4) == 0xD63F'0100U);
        CHECK(word(r, 8) == 0xD65F'03C0U);
    }
}
TEST_CASE("conditional branch beyond its field but in B reach skips over a B", "[arm64]") {
    struct row {
        const char    *name;
        std::uint32_t  in;
        std::uintptr_t dest;
        std::uint32_t  skip;
        std::uintptr_t target;
    };
    // 1 MiB + 4 KiB away: beyond imm19 and imm14, well inside imm26.
    constexpr std::uintptr_t k_1m = k_src + 0x10'1000;
    for (const row &c : {
             // B.NE #0x40 -> B.EQ #8
             row {.name   = "B.NE",
                  .in     = 0x5400'0201U,
                  .dest   = k_mid,
                  .skip   = 0x5400'0040U,
                  .target = k_src + 0x40},
             // BC.NE #0x40 -> BC.EQ #8
             row {.name   = "BC.NE",
                  .in     = 0x5400'0211U,
                  .dest   = k_mid,
                  .skip   = 0x5400'0050U,
                  .target = k_src + 0x40},
             // CBZ x3, #8 -> CBNZ x3, #8
             row {.name   = "CBZ",
                  .in     = 0xB400'0043U,
                  .dest   = k_1m,
                  .skip   = 0xB500'0043U,
                  .target = k_src + 8},
             // TBNZ x2, #33, #8 -> TBZ x2, #33, #8
             row {.name   = "TBNZ",
                  .in     = 0xB708'0042U,
                  .dest   = k_1m,
                  .skip   = 0xB608'0042U,
                  .target = k_src + 8},
             // TBZ w1, #0, #8 -> TBNZ w1, #0, #8, 36 KiB away: beyond imm14 only.
             row {.name   = "TBZ near",
                  .in     = 0x3600'0041U,
                  .dest   = k_src + 0x9000,
                  .skip   = 0x3700'0041U,
                  .target = k_src + 8},
         }) {
        CAPTURE(c.name);
        const auto r = relocate_words(c.dest, {c.in});
        REQUIRE(r.size == 8);
        CHECK(word(r, 0) == c.skip);
        const insn skip = out_insn(r, c.dest, 0);
        CHECK(skip.kind == kind::cond_jump);
        CHECK(skip.target == c.dest + 8);
        const insn b = out_insn(r, c.dest, 4);
        CHECK(b.kind == kind::rel_jump);
        CHECK(b.target == c.target);
        check_no_x16(r);
        check_back(r, {{.from = c.dest, .to = k_src}, {.from = c.dest + 4, .to = c.target}});
    }

    SECTION("B.AL in B reach is a plain B") {
        const auto r = relocate_words(k_mid, {0x5400'020EU});
        REQUIRE(r.size == 4);
        const insn b = out_insn(r, k_mid, 0);
        CHECK(b.kind == kind::rel_jump);
        CHECK(b.target == k_src + 0x40);
        check_back(r, {{.from = k_mid, .to = k_src}});
    }
}

TEST_CASE("conditional branch at the b26 limits", "[arm64]") {
    // B.NE #0x40; the skipped B sits at dest + 4.
    constexpr std::uintptr_t target = k_src + 0x40;
    struct row {
        std::uintptr_t dest;
        std::size_t    size;
    };
    for (const row &c : {
             // B at dest + 4 reaches exactly -128 MiB.
             row {.dest = target + 0x0800'0000 - 4, .size = 8},
             row {.dest = target + 0x0800'0000, .size = 20},
             // B at dest + 4 reaches exactly +128 MiB - 4.
             row {.dest = target - 0x0800'0000, .size = 8},
             row {.dest = target - 0x0800'0004, .size = 20},
         }) {
        CAPTURE(c.dest);
        const auto r = relocate_words(c.dest, {0x5400'0201U});
        REQUIRE(r.size == c.size);
        if (c.size == 8) {
            CHECK(out_insn(r, c.dest, 4).target == target);
            check_no_x16(r);
        } else {
            CHECK(word(r, 0) == 0x5400'00A0U);
            check_abs_branch(r, c.dest, 4, target);
        }
    }

    SECTION("B.AL") {
        // A B at dest itself reaches exactly -128 MiB.
        const auto in = relocate_words(target + 0x0800'0000, {0x5400'020EU});
        CHECK(in.size == 4);
        const auto out = relocate_words(target + 0x0800'0004, {0x5400'020EU});
        CHECK(out.size == 16);
    }
}

TEST_CASE("far branch back maps", "[arm64]") {
    SECTION("B: both steps re-run the B") {
        const auto r = relocate_words(k_far, {0x1404'0000U});
        check_back(r, {{.from = k_far, .to = k_src}, {.from = k_far + 4, .to = k_src}});
    }
    SECTION("CBZ: the taken path resumes at the target") {
        const auto r = relocate_words(k_far, {0xB400'0043U});
        check_back(r,
                   {{.from = k_far, .to = k_src},
                    {.from = k_far + 4, .to = k_src + 8},
                    {.from = k_far + 8, .to = k_src + 8}});
    }
    SECTION("TBNZ: the taken path resumes at the target") {
        const auto r = relocate_words(k_far, {0xB708'0042U});
        check_back(r,
                   {{.from = k_far, .to = k_src},
                    {.from = k_far + 4, .to = k_src + 8},
                    {.from = k_far + 8, .to = k_src + 8}});
    }
}

TEST_CASE("pc-relative data inside the stolen range is refused", "[arm64]") {
    // Each word refers to k_src + 4, the NOP after it, which the patch overwrites.
    for (const std::uint32_t w : {
             0x1000'0020U, // ADR x0, #4
             0x5800'0020U, // LDR x0, #4
             0x1800'0020U, // LDR w0, #4
             0x9800'0020U, // LDRSW x0, #4
             0x9C00'0020U, // LDR q0, #4
         }) {
        CAPTURE(w);
        const auto in = decode_words(k_src, {w, k_nop});
        for (const std::uintptr_t dest : {k_near, k_far}) {
            const auto r = arm64::relocate(in, dest, true);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().code == shng::errc::unsupported_instruction);
            CHECK(r.error().address == k_src);
        }
    }

    SECTION("the end of the stolen range is outside it") {
        // ADR x0, #8; LDR x1, #4 (both -> k_src + 8)
        const auto r = relocate_words(k_far, {0x1000'0040U, 0x5800'0021U});
        CHECK(quad(r, 8) == k_src + 8);
        CHECK(quad(r, 16 + 12) == k_src + 8);
    }
    SECTION("PRFM is still a NOP") {
        const auto r = relocate_words(k_near, {0xD800'0020U, k_nop});
        CHECK(word(r, 0) == k_nop);
    }
    SECTION("ADRP of the stolen page is kept") {
        // ADRP x0, #0 at the page-aligned k_src
        const auto r = relocate_words(k_far, {0x9000'0000U});
        CHECK(quad(r, 8) == k_src);
    }
}
#endif
