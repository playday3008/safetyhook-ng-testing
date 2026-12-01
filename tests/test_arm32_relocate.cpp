// The ARM32 encoders and relocator are pure computation; these run on every host whose Capstone
// carries the ARM module. Inputs are real encodings (llvm-mc --triple=armv7a-linux-gnueabihf or
// thumbv7a-linux-gnueabihf, -mattr=+vfp3), decoded through the ARM32 decoder, and the output is
// decoded again to check it. T32 cases run with the source and the destination at both
// alignments (4-aligned and 2-mod-4).
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_ARM32
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <initializer_list>
#    include <set>
#    include <span>
#    include <utility>
#    include <vector>

#    include <safetyhook-ng/error.hpp>

#    include "arch/arm32/jumps.hpp"
#    include "arch/arm32/relocate.hpp"
#    include "decode/decoder.hpp"

namespace {
    using namespace shng::detail;
    using decode::insn;
    using decode::isa;
    using decode::kind;
    using shng::errc;

    constexpr std::uintptr_t k_src = 0x1000'0000;
    // 1.75 GiB away: out of reach of every ARM32 branch.
    constexpr std::uintptr_t k_far = 0x8000'0000;
    // 4 MiB away: inside B.W and BL reach, outside B<c>.W reach.
    constexpr std::uintptr_t k_mid = k_src + 0x40'0000;
    // Inside every field but CBZ's.
    constexpr std::uintptr_t k_near = k_src + 0x1000;

    constexpr std::uint8_t k_eq = 0;
    constexpr std::uint8_t k_ne = 1;

    // A32 encodings.
    constexpr std::uint32_t k_a_bne_64     = 0x1A00'0010U; // bne #64
    constexpr std::uint32_t k_a_bne_4      = 0x1A00'0001U; // bne #4
    constexpr std::uint32_t k_a_b_64       = 0xEA00'0010U; // b #64
    constexpr std::uint32_t k_a_bl_100     = 0xEB00'0040U; // bl #0x100
    constexpr std::uint32_t k_a_blne_100   = 0x1B00'0040U; // blne #0x100
    constexpr std::uint32_t k_a_blx_100    = 0xFA00'0040U; // blx #0x100
    constexpr std::uint32_t k_a_ldr_r1     = 0xE59F'1008U; // ldr r1, [pc, #8]
    constexpr std::uint32_t k_a_ldr_r2_m12 = 0xE51F'200CU; // ldr r2, [pc, #-12]
    constexpr std::uint32_t k_a_adr_r0     = 0xE28F'0008U; // adr r0, #8
    constexpr std::uint32_t k_a_adrne_r0   = 0x128F'0008U; // adrne r0, #8
    constexpr std::uint32_t k_a_sub_r1_pc  = 0xE24F'1010U; // sub r1, pc, #16
    constexpr std::uint32_t k_a_add_pc     = 0xE28F'F008U; // add pc, pc, #8
    constexpr std::uint32_t k_a_addne_pc   = 0x128F'F008U; // addne pc, pc, #8
    constexpr std::uint32_t k_a_pld        = 0xF5DF'F010U; // pld [pc, #16]
    constexpr std::uint32_t k_a_mov        = 0xE1A0'0001U; // mov r0, r1
    constexpr std::uint32_t k_a_add_pc_reg = 0xE08F'0001U; // add r0, pc, r1
    constexpr std::uint32_t k_a_nop        = 0xE320'F000U; // nop
    constexpr std::uint32_t k_a_add_lr     = 0xE28F'E004U; // add lr, pc, #4

    // T32 encodings, first halfword in bits 15:0.
    constexpr std::uint16_t k_t_bne_n_64 = 0xD120U;      // bne.n #64
    constexpr std::uint32_t k_t_bne_w_64 = 0x8020'F040U; // bne.w #64
    constexpr std::uint16_t k_t_b_n_64   = 0xE020U;      // b.n #64
    constexpr std::uint16_t k_t_b_n_m6   = 0xE7FDU;      // b.n #-6
    constexpr std::uint16_t k_t_beq_n_2  = 0xD001U;      // beq.n #2
    constexpr std::uint16_t k_t_cbz_16   = 0xB143U;      // cbz r3, #16
    constexpr std::uint16_t k_t_cbnz_16  = 0xB943U;      // cbnz r3, #16
    constexpr std::uint16_t k_t_cbz_0    = 0xB100U;      // cbz r0, #0
    constexpr std::uint16_t k_t_cbz_2    = 0xB108U;      // cbz r0, #2
    constexpr std::uint16_t k_t_cbz_24   = 0xB160U;      // cbz r0, #24
    constexpr std::uint32_t k_t_bl_100   = 0xF880'F000U; // bl #0x100
    constexpr std::uint32_t k_t_blx_100  = 0xE880'F000U; // blx #0x100
    constexpr std::uint16_t k_t_ldr_r1   = 0x4902U;      // ldr r1, [pc, #8]
    constexpr std::uint32_t k_t_ldr_w_m8 = 0x2008'F85FU; // ldr.w r2, [pc, #-8]
    constexpr std::uint16_t k_t_adr_r0   = 0xA002U;      // adr r0, #8
    constexpr std::uint32_t k_t_adr_w_r1 = 0x010C'F2AFU; // adr.w r1, #-12
    constexpr std::uint32_t k_t_pld      = 0xF010'F89FU; // pld [pc, #16]
    constexpr std::uint16_t k_t_it_eq    = 0xBF08U;      // it eq
    constexpr std::uint16_t k_t_ite_eq   = 0xBF0CU;      // ite eq
    constexpr std::uint16_t k_t_mov      = 0x4608U;      // mov r0, r1 (moveq in an IT block)
    constexpr std::uint16_t k_t_addeq    = 0x4408U;      // addeq r0, r1
    constexpr std::uint16_t k_t_subne    = 0x1A40U;      // subne r0, r0, r1
    constexpr std::uint16_t k_t_bx_lr    = 0x4770U;      // bx lr
    constexpr std::uint16_t k_t_movs_r0  = 0x2001U;      // movs r0, #1
    constexpr std::uint16_t k_t_movs_r1  = 0x2102U;      // movs r1, #2
    constexpr std::uint32_t k_t_add_w    = 0x0002'EB01U; // add.w r0, r1, r2
    constexpr std::uint32_t k_t_tbb      = 0xF000'E8DFU; // tbb [pc, r0]
    constexpr std::uint32_t k_t_tbh      = 0xF010'E8D1U; // tbh [r1, r0, lsl #1]
    constexpr std::uint32_t k_t_adr_lr_9 = 0x0E09'F20FU; // adr.w lr, #9
    constexpr std::uint16_t k_t_nop      = 0xBF00U;      // nop
    constexpr std::uint32_t k_t_nop_w    = 0x8000'F3AFU; // nop.w
    constexpr std::uint32_t k_t_ldr_pc   = 0xF000'F8DFU; // ldr.w pc, [pc]

    /// Instruction bytes in memory order.
    struct code {
        std::vector<std::uint8_t> bytes;

        auto t16(std::uint16_t h) -> code & {
            bytes.push_back(static_cast<std::uint8_t>(h));
            bytes.push_back(static_cast<std::uint8_t>(h >> 8));
            return *this;
        }

        /// An A32 word or a T32 32-bit instruction in insn::raw layout.
        auto w32(std::uint32_t w) -> code & {
            t16(static_cast<std::uint16_t>(w));
            return t16(static_cast<std::uint16_t>(w >> 16));
        }
    };

    auto decode_all(isa mode, std::uintptr_t at, std::span<const std::uint8_t> bytes)
        -> std::vector<insn> {
        auto d = decode::decoder::open(mode);
        REQUIRE(d.has_value());
        std::vector<insn> out;
        std::size_t       off = 0;
        while (off < bytes.size()) {
            auto i = d->decode(at + off, bytes.subspan(off));
            REQUIRE(i.has_value());
            out.push_back(*i);
            off += i->length;
        }
        return out;
    }

    /// Original memory as the tests model it: the input bytes at `at`, a pattern elsewhere.
    auto mem_byte(std::uintptr_t a, std::uintptr_t at, const code &c) -> std::uint8_t {
        if (a >= at && a - at < c.bytes.size()) {
            return c.bytes.at(a - at);
        }
        return static_cast<std::uint8_t>((a * 37) + 11);
    }

    struct run {
        isa                       mode {};
        std::uintptr_t            at {};
        std::uintptr_t            dest {};
        code                      in_code;
        std::vector<insn>         in;
        arm32::relocated          out {};
        std::vector<std::uint8_t> window;
    };

    auto try_relocate(isa mode, std::uintptr_t at, const code &c, std::uintptr_t dest)
        -> std::pair<run, std::expected<arm32::relocated, shng::error>> {
        run                         r {.mode    = mode,
                                       .at      = at,
                                       .dest    = dest,
                                       .in_code = c,
                                       .in      = decode_all(mode, at, c.bytes),
                                       .out     = {},
                                       .window  = {}};
        const arm32::literal_window literal = arm32::literal_window_of(r.in);
        for (std::size_t k = 0; k < literal.size; ++k) {
            r.window.push_back(mem_byte(literal.address + k, at, c));
        }
        auto out = arm32::relocate(r.in, dest, r.window);
        return {std::move(r), std::move(out)};
    }

    auto relocate(isa mode, std::uintptr_t at, const code &c, std::uintptr_t dest) -> run {
        auto [r, out] = try_relocate(mode, at, c, dest);
        REQUIRE(out.has_value());
        r.out = *out;
        CHECK(r.out.map_count == r.in.size());
        for (std::size_t n = 0; n < r.in.size(); ++n) {
            CHECK(r.out.maps.at(n).from == r.in.at(n).address);
        }
        CHECK(r.out.pool_offset >= r.out.size + arm32::k_jump_back_max);
        CHECK((dest + r.out.pool_offset) % 4 == 0);
        return r;
    }

    auto relocate_error(isa mode, std::uintptr_t at, const code &c, std::uintptr_t dest) -> errc {
        auto [r, out] = try_relocate(mode, at, c, dest);
        REQUIRE_FALSE(out.has_value());
        return out.error().code;
    }

    auto u16_at(const run &r, std::size_t off) -> std::uint16_t {
        REQUIRE(off + 2 <= r.out.size);
        return static_cast<std::uint16_t>(r.out.code.at(off) | (r.out.code.at(off + 1) << 8));
    }

    auto u32_at(const run &r, std::size_t off) -> std::uint32_t {
        return u16_at(r, off) | (static_cast<std::uint32_t>(u16_at(r, off + 2)) << 16);
    }

    /// The pool bytes at `address`, which must lie in the pool.
    auto pool_u8(const run &r, std::uintptr_t address) -> std::uint8_t {
        const std::uintptr_t pool = r.dest + r.out.pool_offset;
        REQUIRE(address >= pool);
        REQUIRE(address - pool < r.out.pool_size);
        return r.out.pool.at(address - pool);
    }

    auto pool_u32(const run &r, std::uintptr_t address) -> std::uint32_t {
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(pool_u8(r, address + n)) << (8 * n);
        }
        return w;
    }

    /// The output instruction at `off`, decoded where it runs.
    auto out_insn(const run &r, std::size_t off) -> insn {
        REQUIRE(off < r.out.size);
        auto d = decode::decoder::open(r.mode);
        REQUIRE(d.has_value());
        auto i = d->decode(r.dest + off, std::span {r.out.code}.subspan(off, r.out.size - off));
        REQUIRE(i.has_value());
        return *i;
    }

    /// The far form at `off`, jumping to `to`; returns the offset after its literal.
    auto check_far(const run &r, std::size_t off, std::uintptr_t to) -> std::size_t {
        CAPTURE(off);
        if (r.mode == isa::thumb && (r.dest + off) % 4 != 0) {
            CHECK(u16_at(r, off) == k_t_nop);
            off += 2;
        }
        const insn ldr = out_insn(r, off);
        CHECK(ldr.kind == kind::pc_rel_load);
        CHECK(ldr.reg == 15);
        CHECK(ldr.length == 4);
        CHECK(ldr.target == r.dest + off + 4);
        CHECK(u32_at(r, off + 4) == to);
        return off + 8;
    }

    /// `r.out.back_maps` is exactly `expected`, as (offset from dest, original) pairs.
    auto check_back(const run                                                    &r,
                    std::initializer_list<std::pair<std::size_t, std::uintptr_t>> expected)
        -> void {
        REQUIRE(r.out.back_count == expected.size());
        std::size_t n = 0;
        for (const auto &[off, original] : expected) {
            CAPTURE(n);
            CHECK(r.out.back_maps.at(n).from == r.dest + off);
            CHECK(r.out.back_maps.at(n).to == original);
            ++n;
        }
    }

    /// Back maps for a T32 inverted branch at 0 over the far form at 2, taken path to `to`.
    auto check_back_over_far(const run &r, std::uintptr_t original, std::uintptr_t to) -> void {
        if ((r.dest + 2) % 4 != 0) {
            check_back(r, {{0, original}, {2, to}, {4, to}});
        } else {
            check_back(r, {{0, original}, {2, to}});
        }
    }

    constexpr std::array<std::uintptr_t, 2> k_t32_src {k_src, k_src + 2};
    constexpr std::array<std::uintptr_t, 2> k_t32_far {k_far, k_far + 2};
    constexpr std::array<std::uintptr_t, 2> k_t32_mids {k_mid, k_mid + 2};
    constexpr std::array<std::uintptr_t, 1> k_a32_src {k_src};
    constexpr std::array<std::uintptr_t, 1> k_a32_far {k_far};
} // namespace

TEST_CASE("arm32 fits", "[arm32]") {
    // A32: pc = from + 8, words.
    CHECK(arm32::fits_b_a32(k_src, k_src + 8 + 0x1FF'FFFC));
    CHECK_FALSE(arm32::fits_b_a32(k_src, k_src + 8 + 0x200'0000));
    CHECK(arm32::fits_b_a32(k_src, k_src + 8 - 0x200'0000));
    CHECK_FALSE(arm32::fits_b_a32(k_src, k_src + 8 - 0x200'0004));
    CHECK_FALSE(arm32::fits_b_a32(k_src, k_src + 2));

    // T32: pc = from + 4, halfwords.
    CHECK(arm32::fits_b_t32(k_src, k_src + 4 + 0xFF'FFFE));
    CHECK_FALSE(arm32::fits_b_t32(k_src, k_src + 4 + 0x100'0000));
    CHECK(arm32::fits_b_t32(k_src + 2, k_src + 6 - 0x100'0000));
    CHECK_FALSE(arm32::fits_b_t32(k_src, k_src + 4 - 0x100'0002));
    CHECK_FALSE(arm32::fits_b_t32(k_src, k_src + 5));

    CHECK(arm32::fits_bcond_t32(k_src, k_src + 4 + 0xF'FFFE));
    CHECK_FALSE(arm32::fits_bcond_t32(k_src, k_src + 4 + 0x10'0000));
    CHECK(arm32::fits_bcond_t32(k_src, k_src + 4 - 0x10'0000));
    CHECK_FALSE(arm32::fits_bcond_t32(k_src, k_src + 4 - 0x10'0002));

    // BL in each state, BLX across states.
    CHECK(arm32::fits_bl(k_src, k_src + 8 + 0x1FF'FFFC, false));
    CHECK_FALSE(arm32::fits_bl(k_src, k_src + 8 + 0x200'0000, false));
    CHECK_FALSE(arm32::fits_bl(k_src, k_src + 2, false));
    CHECK(arm32::fits_bl(k_src, (k_src + 8 + 0x1FF'FFFE) | 1U, false));
    CHECK_FALSE(arm32::fits_bl(k_src, (k_src + 8 + 0x200'0000) | 1U, false));
    CHECK(arm32::fits_bl(k_src, (k_src + 4 + 0xFF'FFFE) | 1U, true));
    CHECK_FALSE(arm32::fits_bl(k_src, (k_src + 4 + 0x100'0000) | 1U, true));
    // T32 BLX counts from Align(pc, 4) and needs a 4-aligned callee.
    CHECK(arm32::fits_bl(k_src + 2, k_src + 4 + 0xFF'FFFC, true));
    CHECK_FALSE(arm32::fits_bl(k_src + 2, k_src + 4 + 0x100'0000, true));
    CHECK_FALSE(arm32::fits_bl(k_src, k_src + 0x102, true));
}

TEST_CASE("arm32 encode_b and encode_bl", "[arm32]") {
    SECTION("A32") {
        auto b = arm32::encode_b(k_src, k_src + 0x48, false);
        REQUIRE(b.has_value());
        CHECK(*b == k_a_b_64);
        CHECK(arm32::encode_b(k_src, k_far, false).error().code == errc::ip_relative_out_of_range);

        auto bl = arm32::encode_bl(k_src, k_src + 0x108, false, false);
        REQUIRE(bl.has_value());
        CHECK(*bl == k_a_bl_100);
        auto blx = arm32::encode_bl(k_src, k_src + 0x108, false, true);
        REQUIRE(blx.has_value());
        CHECK(*blx == k_a_blx_100);
        // The H bit carries a 2-mod-4 Thumb callee.
        blx = arm32::encode_bl(k_src, k_src + 0x10A, false, true);
        REQUIRE(blx.has_value());
        CHECK(*blx == 0xFB00'0040U);
        CHECK(arm32::encode_bl(k_src, k_far, false, false).error().code ==
              errc::ip_relative_out_of_range);
    }
    SECTION("T32") {
        auto d = decode::decoder::open(isa::thumb);
        REQUIRE(d.has_value());
        for (const std::uintptr_t from : k_t32_src) {
            CAPTURE(from);
            auto b = arm32::encode_b(from, from - 0x1234, true);
            REQUIRE(b.has_value());
            code c;
            c.w32(*b);
            auto i = d->decode(from, c.bytes);
            REQUIRE(i.has_value());
            CHECK(i->kind == kind::rel_jump);
            CHECK(i->target == from - 0x1234);
            CHECK(arm32::encode_b(from, k_far, true).error().code ==
                  errc::ip_relative_out_of_range);

            auto bl = arm32::encode_bl(from, from + 0x8'0000, true, true);
            REQUIRE(bl.has_value());
            c = {};
            c.w32(*bl);
            i = d->decode(from, c.bytes);
            REQUIRE(i.has_value());
            CHECK(i->kind == kind::rel_call);
            CHECK(i->target == ((from + 0x8'0000) | 1U));

            auto blx = arm32::encode_bl(from, k_src + 0x8'0000, true, false);
            REQUIRE(blx.has_value());
            c = {};
            c.w32(*blx);
            i = d->decode(from, c.bytes);
            REQUIRE(i.has_value());
            CHECK(i->kind == kind::rel_call);
            CHECK(i->target == k_src + 0x8'0000);
            // BLX to A32 cannot name a 2-mod-4 callee.
            CHECK(arm32::encode_bl(from, k_src + 0x8'0002, true, false).error().code ==
                  errc::ip_relative_out_of_range);
        }
        auto bl = arm32::encode_bl(k_src, k_src + 0x104, true, true);
        REQUIRE(bl.has_value());
        CHECK(*bl == k_t_bl_100);
        auto blx = arm32::encode_bl(k_src, k_src + 0x104, true, false);
        REQUIRE(blx.has_value());
        CHECK(*blx == k_t_blx_100);
    }
}

TEST_CASE("arm32 encode_abs_jump", "[arm32]") {
    const auto word = [](const arm32::abs_jump &j, std::size_t off) -> std::uint32_t {
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(j.bytes.at(off + n)) << (8 * n);
        }
        return w;
    };
    const arm32::abs_jump a = arm32::encode_abs_jump(k_src, k_far | 1U, false);
    CHECK(a.size == 8);
    CHECK(word(a, 0) == 0xE51F'F004U); // ldr pc, [pc, #-4]
    CHECK(word(a, 4) == (k_far | 1U));
    CHECK(arm32::abs_jump_size(k_src, false) == 8);

    const arm32::abs_jump t = arm32::encode_abs_jump(k_src, k_far, true);
    CHECK(t.size == 8);
    CHECK(word(t, 0) == k_t_ldr_pc);
    CHECK(word(t, 4) == k_far);
    CHECK(arm32::abs_jump_size(k_src, true) == 8);

    const arm32::abs_jump u = arm32::encode_abs_jump(k_src + 2, k_far | 1U, true);
    CHECK(u.size == 10);
    CHECK((word(u, 0) & 0xFFFFU) == k_t_nop);
    CHECK(word(u, 2) == k_t_ldr_pc);
    CHECK(word(u, 6) == (k_far | 1U));
    CHECK(arm32::abs_jump_size(k_src + 2, true) == 10);
}

TEST_CASE("arm32 raw encoders match the assembler", "[arm32]") {
    CHECK(arm32::t32_adr(14, 9) == k_t_adr_lr_9);
    CHECK(arm32::t32_ldr_literal(15, 0) == k_t_ldr_pc);
    CHECK(arm32::a32_ldr_literal(14, 1, 8) == k_a_ldr_r1);
    CHECK(arm32::t32_bcond(k_ne, 64) == k_t_bne_w_64);
    CHECK(arm32::t16_bcond(k_ne, 64) == k_t_bne_n_64);
    CHECK(arm32::t16_cbz(false, 3, 16) == k_t_cbz_16);
    CHECK(arm32::t16_cbz(true, 3, 16) == k_t_cbnz_16);
    CHECK(arm32::a32_b(k_ne, 64) == k_a_bne_64);
    CHECK(arm32::a32_b(k_ne, 0x100, true) == k_a_blne_100);
    CHECK(arm32::t32_b_w(64) == 0xB820'F000U);    // b.w #64
    CHECK(arm32::t32_bl(-0x100) == 0xFF80'F7FFU); // bl #-0x100
    CHECK(arm32::k_nop_a32 == k_a_nop);
    CHECK(arm32::k_nop_t16 == k_t_nop);
    CHECK(arm32::k_nop_t32 == k_t_nop_w);
}

TEST_CASE("B<c> far uses an inverted branch over the far form", "[arm32]") {
    SECTION("A32") {
        const std::uintptr_t target = k_src + 0x48;
        const run            r      = relocate(isa::arm, k_src, code {}.w32(k_a_bne_64), k_far);
        REQUIRE(r.out.size == 12);
        // Not taken: the inverted branch skips to the next instruction.
        const insn skip = out_insn(r, 0);
        CHECK(skip.kind == kind::cond_jump);
        CHECK(skip.cond == k_eq);
        CHECK(skip.target == k_far + 12);
        // Taken: the far form.
        CHECK(check_far(r, 4, target) == 12);
        check_back(r, {{0, k_src}, {4, target}});

        // In reach it stays one instruction.
        const run near = relocate(isa::arm, k_src, code {}.w32(k_a_bne_64), k_mid);
        REQUIRE(near.out.size == 4);
        const insn b = out_insn(near, 0);
        CHECK(b.kind == kind::cond_jump);
        CHECK(b.cond == k_ne);
        CHECK(b.target == target);
    }
    SECTION("T32") {
        for (const bool wide : {false, true}) {
            code c;
            if (wide) {
                c.w32(k_t_bne_w_64);
            } else {
                c.t16(k_t_bne_n_64);
            }
            for (const std::uintptr_t at : k_t32_src) {
                const std::uintptr_t target = at + 4 + 64;
                for (const std::uintptr_t dest : k_t32_far) {
                    CAPTURE(wide, at, dest);
                    const run  r    = relocate(isa::thumb, at, c, dest);
                    const insn skip = out_insn(r, 0);
                    CHECK(skip.length == 2);
                    CHECK(skip.kind == kind::cond_jump);
                    CHECK(skip.cond == k_eq);
                    CHECK(skip.target == dest + r.out.size);
                    CHECK(check_far(r, 2, target | 1U) == r.out.size);
                    check_back_over_far(r, at, target);
                }
                // Beyond B<c>.W but in B.W reach: over a B.W.
                for (const std::uintptr_t dest : k_t32_mids) {
                    CAPTURE(wide, at, dest);
                    const run r = relocate(isa::thumb, at, c, dest);
                    REQUIRE(r.out.size == 6);
                    const insn skip = out_insn(r, 0);
                    CHECK(skip.cond == k_eq);
                    CHECK(skip.target == dest + 6);
                    const insn b = out_insn(r, 2);
                    CHECK(b.kind == kind::rel_jump);
                    CHECK(b.length == 4);
                    CHECK(b.target == target);
                    check_back(r, {{0, at}, {2, target}});
                }
                // In B<c>.W reach: one 32-bit instruction.
                const run r = relocate(isa::thumb, at, c, k_near);
                REQUIRE(r.out.size == 4);
                const insn b = out_insn(r, 0);
                CHECK(b.kind == kind::cond_jump);
                CHECK(b.cond == k_ne);
                CHECK(b.target == target);
            }
        }
    }
}

TEST_CASE("T32 16-bit B widens before going far", "[arm32]") {
    for (const std::uintptr_t at : k_t32_src) {
        const std::uintptr_t target = at + 4 + 64;
        for (const std::uintptr_t dest : k_t32_mids) {
            CAPTURE(at, dest);
            const run r = relocate(isa::thumb, at, code {}.t16(k_t_b_n_64), dest);
            REQUIRE(r.out.size == 4);
            const insn b = out_insn(r, 0);
            CHECK(b.kind == kind::rel_jump);
            CHECK(b.length == 4);
            CHECK(b.target == target);
            check_back(r, {{0, at}});
        }
        for (const std::uintptr_t dest : k_t32_far) {
            CAPTURE(at, dest);
            const run r = relocate(isa::thumb, at, code {}.t16(k_t_b_n_64), dest);
            CHECK(check_far(r, 0, target | 1U) == r.out.size);
        }
    }
    // A32 B goes straight to the far form, staying in A32.
    const run r = relocate(isa::arm, k_src, code {}.w32(k_a_b_64), k_far);
    CHECK(check_far(r, 0, k_src + 0x48) == r.out.size);
    check_back(r, {{0, k_src}});
}

TEST_CASE("CBZ far", "[arm32]") {
    for (const bool nonzero : {false, true}) {
        const code c = code {}.t16(nonzero ? k_t_cbnz_16 : k_t_cbz_16);
        for (const std::uintptr_t at : k_t32_src) {
            const std::uintptr_t target = at + 4 + 16;
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(nonzero, at, dest);
                const run  r    = relocate(isa::thumb, at, c, dest);
                const insn skip = out_insn(r, 0);
                CHECK(skip.kind == kind::cond_jump);
                CHECK(skip.length == 2);
                // The inverse: CBNZ for CBZ and back, same register.
                CHECK((skip.raw & 0xFD00U) == (nonzero ? 0xB100U : 0xB900U));
                CHECK(skip.reg == 3);
                CHECK(skip.target == dest + r.out.size);
                CHECK(check_far(r, 2, target | 1U) == r.out.size);
                check_back_over_far(r, at, target);
            }
            for (const std::uintptr_t dest : k_t32_mids) {
                CAPTURE(nonzero, at, dest);
                const run r = relocate(isa::thumb, at, c, dest);
                REQUIRE(r.out.size == 6);
                const insn skip = out_insn(r, 0);
                CHECK((skip.raw & 0xFD00U) == (nonzero ? 0xB100U : 0xB900U));
                CHECK(skip.target == dest + 6);
                const insn b = out_insn(r, 2);
                CHECK(b.kind == kind::rel_jump);
                CHECK(b.target == target);
                check_back(r, {{0, at}, {2, target}});
            }
        }
    }
}

TEST_CASE("BL far writes lr with the caller state and loads pc", "[arm32]") {
    SECTION("A32") {
        const std::uintptr_t callee = k_src + 0x108;
        const run            r      = relocate(isa::arm, k_src, code {}.w32(k_a_bl_100), k_far);
        REQUIRE(r.out.size == 12);
        CHECK(u32_at(r, 0) == k_a_add_lr);
        const insn link = out_insn(r, 0);
        CHECK(link.kind == kind::pc_rel_addr);
        CHECK(link.reg == 14);
        CHECK(link.target == k_far + 12); // A32 return address: bit 0 clear
        CHECK(check_far(r, 4, callee) == 12);
        check_back(r, {{0, k_src}, {4, k_src}});

        const run c = relocate(isa::arm, k_src, code {}.w32(k_a_blne_100), k_far);
        REQUIRE(c.out.size == 16);
        const insn skip = out_insn(c, 0);
        CHECK(skip.kind == kind::cond_jump);
        CHECK(skip.cond == k_eq);
        CHECK(skip.target == k_far + 16);
        CHECK(out_insn(c, 4).target == k_far + 16);
        CHECK(check_far(c, 8, callee) == 16);
        check_back(c, {{0, k_src}, {4, k_src}, {8, k_src}});

        const run near = relocate(isa::arm, k_src, code {}.w32(k_a_blne_100), k_mid);
        REQUIRE(near.out.size == 4);
        const insn bl = out_insn(near, 0);
        CHECK(bl.kind == kind::rel_call);
        CHECK(bl.cond == k_ne);
        CHECK(bl.target == callee);
    }
    SECTION("T32") {
        for (const std::uintptr_t at : k_t32_src) {
            const std::uintptr_t callee = (at + 4 + 0x100) | 1U;
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                const run  r    = relocate(isa::thumb, at, code {}.w32(k_t_bl_100), dest);
                const insn link = out_insn(r, 0);
                CHECK(link.kind == kind::pc_rel_addr);
                CHECK(link.length == 4);
                CHECK(link.reg == 14);
                // The return address in Thumb state: past the literal, bit 0 set.
                CHECK(link.target == ((dest + r.out.size) | 1U));
                CHECK(check_far(r, 4, callee) == r.out.size);
                if ((dest + 4) % 4 != 0) {
                    check_back(r, {{0, at}, {4, at}, {6, at}});
                } else {
                    check_back(r, {{0, at}, {4, at}});
                }
            }
            for (const std::uintptr_t dest : k_t32_mids) {
                CAPTURE(at, dest);
                const run r = relocate(isa::thumb, at, code {}.w32(k_t_bl_100), dest);
                REQUIRE(r.out.size == 4);
                const insn bl = out_insn(r, 0);
                CHECK(bl.kind == kind::rel_call);
                CHECK(bl.target == callee);
            }
        }
    }
}

TEST_CASE("BLX imm keeps the state change", "[arm32]") {
    SECTION("A32 to Thumb") {
        const std::uintptr_t callee = (k_src + 0x108) | 1U;
        const run            r      = relocate(isa::arm, k_src, code {}.w32(k_a_blx_100), k_far);
        REQUIRE(r.out.size == 12);
        CHECK(out_insn(r, 0).target == k_far + 12);
        CHECK(check_far(r, 4, callee) == 12);

        const run near = relocate(isa::arm, k_src, code {}.w32(k_a_blx_100), k_mid);
        REQUIRE(near.out.size == 4);
        const insn blx = out_insn(near, 0);
        CHECK(blx.kind == kind::rel_call);
        CHECK(blx.raw >> 28 == 0xFU);
        CHECK(blx.target == callee);
    }
    SECTION("T32 to A32") {
        for (const std::uintptr_t at : k_t32_src) {
            const std::uintptr_t callee = ((at + 4) & ~std::uintptr_t {3}) + 0x100;
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                const run r = relocate(isa::thumb, at, code {}.w32(k_t_blx_100), dest);
                CHECK(out_insn(r, 0).target == ((dest + r.out.size) | 1U));
                CHECK(check_far(r, 4, callee) == r.out.size);
            }
            for (const std::uintptr_t dest : k_t32_mids) {
                CAPTURE(at, dest);
                const run r = relocate(isa::thumb, at, code {}.w32(k_t_blx_100), dest);
                REQUIRE(r.out.size == 4);
                const insn blx = out_insn(r, 0);
                CHECK(blx.kind == kind::rel_call);
                CHECK(((blx.raw >> 16) & 0xD000U) == 0xC000U);
                CHECK(blx.target == callee);
            }
        }
    }
}

TEST_CASE("literal loads read a pool copy", "[arm32]") {
    struct row {
        isa           mode;
        std::uint32_t raw;
        std::uint8_t  length;
    };
    const std::initializer_list<row> rows = {
        {isa::arm, k_a_ldr_r1, 4},     {isa::arm, k_a_ldr_r2_m12, 4},
        {isa::arm, 0xE1DF'30B6U, 4}, // ldrh r3, [pc, #6]
        {isa::arm, 0xE15F'40D3U, 4}, // ldrsb r4, [pc, #-3]
        {isa::arm, 0xE15F'60F2U, 4}, // ldrsh r6, [pc, #-2]
        {isa::arm, 0xE5DF'3003U, 4}, // ldrb r3, [pc, #3]
        {isa::arm, 0xE1CF'40D8U, 4}, // ldrd r4, r5, [pc, #8]
        {isa::arm, 0xED9F'1B02U, 4}, // vldr d1, [pc, #8]
        {isa::arm, 0xED5F'2A02U, 4}, // vldr s5, [pc, #-8]
        {isa::arm, 0xE59F'F004U, 4}, // ldr pc, [pc, #4]
        {isa::arm, 0x159F'F004U, 4}, // ldrne pc, [pc, #4]
        {isa::thumb, k_t_ldr_r1, 2},   {isa::thumb, k_t_ldr_w_m8, 4},
        {isa::thumb, 0x3006'F8BFU, 4}, // ldrh.w r3, [pc, #6]
        {isa::thumb, 0x4003'F99FU, 4}, // ldrsb.w r4, [pc, #3]
        {isa::thumb, 0x4502'E9DFU, 4}, // ldrd r4, r5, [pc, #8]
        {isa::thumb, 0x1B02'ED9FU, 4}, // vldr d1, [pc, #8]
        {isa::thumb, 0x2A02'ED5FU, 4}, // vldr s5, [pc, #-8]
        {isa::thumb, 0xF004'F8DFU, 4}, // ldr.w pc, [pc, #4]
    };
    for (const row &w : rows) {
        code c;
        if (w.length == 2) {
            c.t16(static_cast<std::uint16_t>(w.raw));
        } else {
            c.w32(w.raw);
        }
        const bool thumb = w.mode == isa::thumb;
        for (const std::uintptr_t at : thumb ? std::span<const std::uintptr_t> {k_t32_src}
                                             : std::span<const std::uintptr_t> {k_a32_src}) {
            for (const std::uintptr_t dest : thumb ? std::span<const std::uintptr_t> {k_t32_far}
                                                   : std::span<const std::uintptr_t> {k_a32_far}) {
                CAPTURE(w.raw, at, dest);
                const run   r  = relocate(w.mode, at, c, dest);
                const insn &in = r.in.front();
                REQUIRE(r.out.size == 4);
                const insn o = out_insn(r, 0);
                CHECK(o.kind == kind::pc_rel_load);
                CHECK(o.length == 4);
                CHECK(o.reg == in.reg);
                CHECK(o.cond == in.cond);
                CHECK(o.literal_size == in.literal_size);
                CHECK(o.simd_literal == in.simd_literal);
                CHECK(o.ends_flow == in.ends_flow);
                CHECK(o.target % 4 == 0);
                if (thumb && (in.raw & 0xFF7FU) == 0xE95FU) {
                    CHECK(((o.raw >> 24) & 0xFU) == ((in.raw >> 24) & 0xFU)); // Rt2
                }
                for (std::size_t k = 0; k < in.literal_size; ++k) {
                    CHECK(pool_u8(r, o.target + k) == mem_byte(in.target + k, at, c));
                }
                check_back(r, {{0, at}});
            }
        }
    }

    SECTION("literal inside the stolen range") {
        // ldr r2, [pc, #-12] reads the mov before it.
        const run  a = relocate(isa::arm, k_src, code {}.w32(k_a_mov).w32(k_a_ldr_r2_m12), k_far);
        const insn o = out_insn(a, 4);
        CHECK(o.reg == 2);
        CHECK(pool_u32(a, o.target) == k_a_mov);

        // ldr.w r2, [pc, #-8] at +4 reads the two movs.
        for (const std::uintptr_t dest : k_t32_far) {
            CAPTURE(dest);
            const run  t = relocate(isa::thumb,
                                    k_src,
                                    code {}.t16(k_t_movs_r0).t16(k_t_movs_r1).w32(k_t_ldr_w_m8),
                                    dest);
            const insn l = out_insn(t, 4);
            CHECK(l.reg == 2);
            CHECK(pool_u32(t, l.target) == (k_t_movs_r0 | (std::uint32_t {k_t_movs_r1} << 16)));
        }
    }
}

TEST_CASE("literal_window_of spans every literal read", "[arm32]") {
    // ldr r2, [pc, #-12] reads [k_src - 4, +4); ldrd at +4 reads [k_src + 0x14, +8).
    const auto in = decode_all(isa::arm,
                               k_src,
                               code {}.w32(k_a_ldr_r2_m12).w32(0xE1CF'40D8U).w32(k_a_pld).bytes);
    const arm32::literal_window w = arm32::literal_window_of(in);
    CHECK(w.address == k_src - 4);
    CHECK(w.size == 0x20);
    const auto none =
        arm32::literal_window_of(decode_all(isa::arm, k_src, code {}.w32(k_a_pld).bytes));
    CHECK(none.size == 0);
}

TEST_CASE("ADR becomes a pool value", "[arm32]") {
    SECTION("T32") {
        for (const std::uintptr_t at : k_t32_src) {
            const std::uintptr_t base = (at + 4) & ~std::uintptr_t {3};
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                // At a 2-mod-4 source the value counts from Align(pc, 4).
                const run r =
                    relocate(isa::thumb, at, code {}.t16(k_t_adr_r0).w32(k_t_adr_w_r1), dest);
                REQUIRE(r.out.size == 8);
                const insn a = out_insn(r, 0);
                CHECK(a.kind == kind::pc_rel_load);
                CHECK(a.reg == 0);
                CHECK(a.literal_size == 4);
                CHECK(pool_u32(r, a.target) == base + 8);
                const insn b = out_insn(r, 4);
                CHECK(b.reg == 1);
                CHECK(pool_u32(r, b.target) == ((at + 2 + 4) & ~std::uintptr_t {3}) - 12);
                check_back(r, {{0, at}, {4, at + 2}});
            }
        }
    }
    SECTION("A32") {
        const run r = relocate(isa::arm,
                               k_src,
                               code {}.w32(k_a_adr_r0).w32(k_a_sub_r1_pc).w32(k_a_adrne_r0),
                               k_far);
        REQUIRE(r.out.size == 12);
        const insn a = out_insn(r, 0);
        CHECK(a.kind == kind::pc_rel_load);
        CHECK(a.reg == 0);
        CHECK(pool_u32(r, a.target) == k_src + 16);
        const insn b = out_insn(r, 4);
        CHECK(b.reg == 1);
        CHECK(pool_u32(r, b.target) == k_src + 4 + 8 - 16);
        const insn c = out_insn(r, 8);
        CHECK(c.cond == k_ne);
        CHECK(pool_u32(r, c.target) == k_src + 8 + 8 + 8);
    }
}

TEST_CASE("ADR value inside the stolen range refused", "[arm32]") {
    // The stolen bytes hold the patch once the hook is enabled, so the value would point at it.
    SECTION("A32") {
        // sub r0, pc, #8 and sub pc, pc, #8: the instruction's own address.
        for (const std::uint32_t w : {0xE24F'0008U, 0xE24F'F008U}) {
            CAPTURE(w);
            auto [r, out] =
                try_relocate(isa::arm, k_src, code {}.w32(k_a_mov).w32(w).w32(k_a_mov), k_far);
            REQUIRE_FALSE(out.has_value());
            CHECK(out.error().code == errc::unsupported_instruction);
            CHECK(out.error().address == k_src + 4);
        }
        // sub r0, pc, #4: the end of the range, which stays in the original code.
        const run r = relocate(isa::arm, k_src, code {}.w32(0xE24F'0004U), k_far);
        CHECK(pool_u32(r, out_insn(r, 0).target) == k_src + 4);
    }
    SECTION("T32") {
        for (const std::uintptr_t at : k_t32_src) {
            CAPTURE(at);
            // adr.w r1, #-4 at at + 2: Align(at + 6) - 4, inside [at, at + 8).
            auto [r, out] =
                try_relocate(isa::thumb,
                             at,
                             code {}.t16(k_t_movs_r0).w32(0x0104'F2AFU).t16(k_t_movs_r1),
                             k_far);
            REQUIRE_FALSE(out.has_value());
            CHECK(out.error().code == errc::unsupported_instruction);
            CHECK(out.error().address == at + 2);

            // adr.w r1, #4 (4-aligned) or #2 (2-mod-4): exactly the end, at + 8.
            const std::uint32_t adr = at % 4 == 0 ? 0x0104'F20FU : 0x0102'F20FU;
            const run           ok =
                relocate(isa::thumb, at, code {}.t16(k_t_movs_r0).w32(adr).t16(k_t_movs_r1), k_far);
            const insn l = out_insn(ok, 2);
            CHECK(l.reg == 1);
            CHECK(pool_u32(ok, l.target) == at + 8);
        }
    }
}

namespace {
    /// The 4-byte literal `i` reads, from the modelled memory.
    auto literal_word(const run &r, const insn &i) -> std::uint32_t {
        std::uint32_t w = 0;
        for (std::size_t n = 0; n < 4; ++n) {
            w |= static_cast<std::uint32_t>(mem_byte(i.target + n, r.at, r.in_code)) << (8 * n);
        }
        return w;
    }

    /// A fused PIC pair relocated to one `LDR rX` at offset 0: the pool holds the literal plus
    /// the ADD's pc, and both originals map to the load.
    auto check_pic_pair(const run &r, std::uint8_t rx, std::uintptr_t add_pc) -> void {
        REQUIRE(r.out.size == 4);
        const insn l = out_insn(r, 0);
        CHECK(l.kind == kind::pc_rel_load);
        CHECK(l.reg == rx);
        CHECK(l.literal_size == 4);
        CHECK(pool_u32(r, l.target) ==
              static_cast<std::uint32_t>(literal_word(r, r.in.front()) + add_pc));
        CHECK(r.out.maps.at(0).to == r.dest);
        CHECK(r.out.maps.at(1).from == r.in.at(1).address);
        CHECK(r.out.maps.at(1).to == r.dest);
        check_back(r, {{0, r.at}});
    }

    constexpr std::uint16_t k_t_ldr_r3     = 0x4B02U;      // ldr r3, [pc, #8]
    constexpr std::uint16_t k_t_add_r3_pc  = 0x447BU;      // add r3, pc
    constexpr std::uint16_t k_t_add_r2_pc  = 0x447AU;      // add r2, pc
    constexpr std::uint32_t k_t_ldr_w_r9   = 0x9008'F8DFU; // ldr.w r9, [pc, #8]
    constexpr std::uint16_t k_t_add_r9_pc  = 0x44F9U;      // add r9, pc
    constexpr std::uint16_t k_t_itt_eq     = 0xBF04U;      // itt eq
    constexpr std::uint16_t k_t_beq_n_0    = 0xD000U;      // beq.n #0
    constexpr std::uint32_t k_a_ldr_r3     = 0xE59F'3008U; // ldr r3, [pc, #8]
    constexpr std::uint32_t k_a_ldrne_r3   = 0x159F'3008U; // ldrne r3, [pc, #8]
    constexpr std::uint32_t k_a_add_r3_pc  = 0xE08F'3003U; // add r3, pc, r3
    constexpr std::uint32_t k_a_add_r3_r3  = 0xE083'300FU; // add r3, r3, pc
    constexpr std::uint32_t k_a_adds_r3_pc = 0xE09F'3003U; // adds r3, pc, r3
    constexpr std::uint32_t k_a_add_r2_pc  = 0xE08F'2003U; // add r2, pc, r3
} // namespace

TEST_CASE("PIC literal-plus-pc pair becomes one pool load", "[arm32]") {
    SECTION("T16 LDR and ADD") {
        for (const std::uintptr_t at : k_t32_src) {
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                const run r =
                    relocate(isa::thumb, at, code {}.t16(k_t_ldr_r3).t16(k_t_add_r3_pc), dest);
                // T32 reads the ADD's pc as its address + 4, not word-aligned.
                check_pic_pair(r, 3, at + 2 + 4);
            }
        }
    }
    SECTION("T32.W LDR and T16 ADD of a high register") {
        for (const std::uintptr_t at : k_t32_src) {
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                const run r =
                    relocate(isa::thumb, at, code {}.w32(k_t_ldr_w_r9).t16(k_t_add_r9_pc), dest);
                check_pic_pair(r, 9, at + 4 + 4);
            }
        }
    }
    SECTION("A32, both operand orders") {
        for (const std::uint32_t add : {k_a_add_r3_pc, k_a_add_r3_r3}) {
            CAPTURE(add);
            const run r = relocate(isa::arm, k_src, code {}.w32(k_a_ldr_r3).w32(add), k_far);
            check_pic_pair(r, 3, k_src + 4 + 8);
        }
    }
    SECTION("the pair followed by more code") {
        const run r = relocate(isa::thumb,
                               k_src,
                               code {}.t16(k_t_ldr_r3).t16(k_t_add_r3_pc).t16(k_t_movs_r0),
                               k_far);
        REQUIRE(r.out.size == 6);
        CHECK(u16_at(r, 4) == k_t_movs_r0);
        CHECK(r.out.maps.at(2).to == k_far + 4);
        check_back(r, {{0, k_src}, {4, k_src + 4}});
    }
}

TEST_CASE("PIC ADD without its partner refused", "[arm32]") {
    const auto refused = [](isa mode, const code &c, std::uintptr_t at_fault) -> void {
        auto [r, out] = try_relocate(mode, k_src, c, k_far);
        REQUIRE_FALSE(out.has_value());
        CHECK(out.error().code == errc::unsupported_instruction);
        CHECK(out.error().address == at_fault);
    };
    // Alone.
    refused(isa::thumb, code {}.t16(k_t_add_r3_pc), k_src);
    refused(isa::arm, code {}.w32(k_a_add_r3_pc), k_src);
    // A different register than the load's Rt.
    refused(isa::thumb, code {}.t16(k_t_ldr_r3).t16(k_t_add_r2_pc), k_src + 2);
    refused(isa::arm, code {}.w32(k_a_ldr_r3).w32(k_a_add_r2_pc), k_src + 4);
    // A conditional load.
    refused(isa::arm, code {}.w32(k_a_ldrne_r3).w32(k_a_add_r3_pc), k_src + 4);
    // ADDS writes flags.
    refused(isa::arm, code {}.w32(k_a_ldr_r3).w32(k_a_adds_r3_pc), k_src + 4);
    // Inside an IT block.
    refused(isa::thumb, code {}.t16(k_t_itt_eq).t16(k_t_ldr_r3).t16(k_t_add_r3_pc), k_src + 2);
    // A branch to the fused ADD would skip the load that now does its work.
    refused(isa::thumb, code {}.t16(k_t_beq_n_0).t16(k_t_ldr_r3).t16(k_t_add_r3_pc), k_src);
}

TEST_CASE("ADD pc, pc, #imm becomes a far jump", "[arm32]") {
    const run r = relocate(isa::arm, k_src, code {}.w32(k_a_add_pc), k_far);
    CHECK(check_far(r, 0, k_src + 16) == r.out.size);
    check_back(r, {{0, k_src}});

    const run c = relocate(isa::arm, k_src, code {}.w32(k_a_addne_pc), k_far);
    REQUIRE(c.out.size == 12);
    const insn skip = out_insn(c, 0);
    CHECK(skip.cond == k_eq);
    CHECK(skip.target == k_far + 12);
    CHECK(check_far(c, 4, k_src + 16) == 12);
    // Re-running ADD pc from the far form is equivalent: it changes no flags.
    check_back(c, {{0, k_src}, {4, k_src}});
}

TEST_CASE("PLD becomes NOP", "[arm32]") {
    const run a = relocate(isa::arm, k_src, code {}.w32(k_a_pld), k_far);
    REQUIRE(a.out.size == 4);
    CHECK(u32_at(a, 0) == k_a_nop);
    CHECK(a.out.pool_size == 0);
    for (const std::uintptr_t dest : k_t32_far) {
        const run t = relocate(isa::thumb, k_src, code {}.w32(k_t_pld), dest);
        REQUIRE(t.out.size == 4);
        CHECK(u32_at(t, 0) == k_t_nop_w);
        CHECK(t.out.pool_size == 0);
    }
}

TEST_CASE("IT block copied verbatim", "[arm32]") {
    for (const std::uintptr_t at : k_t32_src) {
        for (const std::uintptr_t dest : k_t32_far) {
            CAPTURE(at, dest);
            // A widened literal load first shifts the block by 2 bytes.
            const code c = code {}
                               .t16(k_t_ldr_r1)
                               .t16(k_t_ite_eq)
                               .t16(k_t_addeq)
                               .t16(k_t_subne)
                               .t16(k_t_it_eq)
                               .t16(k_t_bx_lr);
            const run  r = relocate(isa::thumb, at, c, dest);
            REQUIRE(r.out.size == 4 + 10);
            for (std::size_t n = 2; n < c.bytes.size(); ++n) {
                CHECK(r.out.code.at(n + 2) == c.bytes.at(n));
            }
            check_back(
                r,
                {{0, at}, {4, at + 2}, {6, at + 4}, {8, at + 6}, {10, at + 8}, {12, at + 10}});
        }
    }
}

TEST_CASE("pc-relative inside IT refused", "[arm32]") {
    CHECK(relocate_error(isa::thumb, k_src, code {}.t16(k_t_it_eq).t16(k_t_ldr_r1), k_far) ==
          errc::unsupported_instruction);
    CHECK(relocate_error(isa::thumb, k_src, code {}.t16(k_t_it_eq).t16(k_t_b_n_64), k_far) ==
          errc::unsupported_instruction);
    // The span ends inside the block.
    CHECK(relocate_error(isa::thumb, k_src, code {}.t16(k_t_ite_eq).t16(k_t_addeq), k_far) ==
          errc::unsupported_instruction);
    // The block itself is fine.
    const run r =
        relocate(isa::thumb, k_src, code {}.t16(k_t_it_eq).t16(k_t_mov).t16(k_t_movs_r0), k_far);
    CHECK(r.out.size == 6);
}

TEST_CASE("TBB refused", "[arm32]") {
    auto [r, out] = try_relocate(isa::thumb, k_src + 2, code {}.t16(k_t_nop).w32(k_t_tbb), k_far);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error().code == errc::unsupported_instruction);
    CHECK(out.error().address == k_src + 4);
    // TBH branches relative to pc whatever its base register.
    CHECK(relocate_error(isa::thumb, k_src, code {}.w32(k_t_tbh), k_far) ==
          errc::unsupported_instruction);
}

TEST_CASE("internal branch retargeted", "[arm32]") {
    SECTION("T32") {
        for (const std::uintptr_t at : k_t32_src) {
            for (const std::uintptr_t dest : k_t32_far) {
                CAPTURE(at, dest);
                // beq.n to the last movs; the LDR between widens by 2 bytes.
                const run r = relocate(
                    isa::thumb,
                    at,
                    code {}.t16(k_t_beq_n_2).t16(k_t_ldr_r1).t16(k_t_movs_r0).t16(k_t_movs_r1),
                    dest);
                REQUIRE(r.out.size == 12);
                const insn b = out_insn(r, 0);
                CHECK(b.kind == kind::cond_jump);
                CHECK(b.length == 4);
                CHECK(b.cond == k_eq);
                CHECK(b.target == dest + 10);

                // CBZ keeps its 16-bit form when the forward offset still fits.
                const run z = relocate(
                    isa::thumb,
                    at,
                    code {}.t16(k_t_cbz_2).t16(k_t_ldr_r1).t16(k_t_movs_r0).t16(k_t_movs_r1),
                    dest);
                REQUIRE(z.out.size == 10);
                const insn cbz = out_insn(z, 0);
                CHECK(cbz.length == 2);
                CHECK(cbz.target == dest + 8);

                const run zero = relocate(isa::thumb,
                                          at,
                                          code {}.t16(k_t_cbz_0).t16(k_t_movs_r0).t16(k_t_movs_r1),
                                          dest);
                REQUIRE(zero.out.size == 6);
                CHECK(out_insn(zero, 0).target == dest + 4);
            }
        }
    }
    SECTION("T32 CBZ goes long when the copy outgrows it") {
        for (const std::uintptr_t dest : k_t32_far) {
            CAPTURE(dest);
            code c;
            c.t16(k_t_cbz_24);
            for (int n = 0; n < 13; ++n) {
                c.t16(k_t_bne_n_64);
            }
            c.t16(k_t_movs_r0);
            const run  r    = relocate(isa::thumb, k_src, c, dest);
            const insn skip = out_insn(r, 0);
            CHECK((skip.raw & 0xFD00U) == 0xB900U);
            CHECK(skip.target == dest + 6);
            const insn b = out_insn(r, 2);
            CHECK(b.kind == kind::rel_jump);
            CHECK(b.target == r.out.maps.at(14).to);
            CHECK(r.out.maps.at(14).from == k_src + 28);
            CHECK(r.out.back_maps.at(1).to == k_src + 28);
        }
    }
    SECTION("A32") {
        // bne to the mov past an expanded B.
        const run r = relocate(isa::arm,
                               k_src,
                               code {}.w32(k_a_bne_4).w32(k_a_ldr_r1).w32(k_a_b_64).w32(k_a_mov),
                               k_far);
        REQUIRE(r.out.size == 20);
        const insn b = out_insn(r, 0);
        CHECK(b.cond == k_ne);
        CHECK(b.target == k_far + 16);
    }
}

TEST_CASE("branch into the middle of an instruction refused", "[arm32]") {
    // b.n #-6 at +4 lands on the second halfword of add.w.
    auto [r, out] = try_relocate(isa::thumb, k_src, code {}.w32(k_t_add_w).t16(k_t_b_n_m6), k_far);
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error().code == errc::unsupported_instruction);
    CHECK(out.error().address == k_src + 4);
}

TEST_CASE("ip maps cover every 2-byte boundary in T32 and 4-byte in A32", "[arm32]") {
    // Walks the copy: every instruction start has exactly one back map, and only the literal
    // word of a far form, right after its LDR pc, has none.
    const auto check_cover = [](const run &r) -> void {
        std::set<std::uintptr_t> starts;
        for (std::size_t n = 0; n < r.out.back_count; ++n) {
            CHECK(starts.insert(r.out.back_maps.at(n).from).second);
        }
        std::size_t    off     = 0;
        std::size_t    walked  = 0;
        std::uintptr_t literal = 0;
        while (off < r.out.size) {
            const std::uintptr_t here = r.dest + off;
            CAPTURE(off);
            if (here == literal) {
                off += 4;
                continue;
            }
            REQUIRE(starts.contains(here));
            const insn i = out_insn(r, off);
            if (r.mode == isa::arm) {
                CHECK(i.length == 4);
            }
            if (i.kind == kind::pc_rel_load && i.reg == 15 && i.target < r.dest + r.out.size) {
                literal = i.target;
            }
            off += i.length;
            ++walked;
        }
        CHECK(off == r.out.size);
        CHECK(walked == r.out.back_count);
    };

    const code t = code {}
                       .t16(k_t_movs_r0)
                       .t16(k_t_bne_n_64)
                       .w32(k_t_bl_100)
                       .w32(k_t_blx_100)
                       .t16(k_t_ldr_r1)
                       .t16(0xA0FFU) // adr r0, #1020: past the range
                       .w32(k_t_pld)
                       .t16(k_t_ite_eq)
                       .t16(k_t_addeq)
                       .t16(k_t_subne)
                       .w32(0xF004'F8DFU) // ldr.w pc, [pc, #4]
                       .t16(k_t_cbz_16)
                       .t16(k_t_b_n_64);
    for (const std::uintptr_t at : k_t32_src) {
        for (const std::uintptr_t dest : {k_far, k_far + 2, k_mid, k_mid + 2}) {
            CAPTURE(at, dest);
            check_cover(relocate(isa::thumb, at, t, dest));
        }
    }

    const code a = code {}
                       .w32(k_a_mov)
                       .w32(k_a_bne_64)
                       .w32(k_a_bl_100)
                       .w32(k_a_blne_100)
                       .w32(k_a_blx_100)
                       .w32(k_a_ldr_r1)
                       .w32(k_a_adr_r0)
                       .w32(k_a_addne_pc)
                       .w32(k_a_pld)
                       .w32(k_a_b_64);
    for (const std::uintptr_t dest : {k_far, k_mid}) {
        CAPTURE(dest);
        check_cover(relocate(isa::arm, k_src, a, dest));
    }
}

TEST_CASE("arm32 relocate errors", "[arm32]") {
    std::array<std::uint8_t, 4> none {};
    CHECK(arm32::relocate({}, k_far, none).error().code == errc::invalid_argument);
    CHECK(relocate_error(isa::arm, k_src, code {}.w32(k_a_mov), k_far + 2) ==
          errc::invalid_argument);
    CHECK(relocate_error(isa::thumb, k_src, code {}.t16(k_t_movs_r0), k_far + 1) ==
          errc::invalid_argument);

    // Both states in one span.
    std::vector<insn> mixed = decode_all(isa::arm, k_src, code {}.w32(k_a_mov).bytes);
    mixed.push_back(decode_all(isa::thumb, k_src + 4, code {}.t16(k_t_movs_r0).bytes).front());
    CHECK(arm32::relocate(mixed, k_far, none).error().code == errc::invalid_argument);

    // A literal source smaller than the window.
    const auto load = decode_all(isa::arm, k_src, code {}.w32(k_a_ldr_r1).bytes);
    CHECK(arm32::relocate(load, k_far, std::span {none}.first(3)).error().code ==
          errc::invalid_argument);

    code many;
    for (int n = 0; n < 17; ++n) {
        many.w32(k_a_mov);
    }
    CHECK(relocate_error(isa::arm, k_src, many, k_far) == errc::not_enough_space);

    CHECK(relocate_error(isa::arm, k_src, code {}.w32(k_a_add_pc_reg), k_far) ==
          errc::unsupported_instruction);
}
#endif
