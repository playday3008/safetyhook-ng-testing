// The ARM32 trampoline layout is pure computation on decoded bytes; these run on every host whose
// Capstone carries the ARM module. Nothing here executes ARM32 code. The patch and the jumps are
// checked by decoding them here, independently of the library's encoders; the input words were
// assembled with llvm-mc (--triple=armv7a-linux-gnueabihf or thumbv7a-linux-gnueabihf).
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_ARM32
#    include <cstddef>
#    include <cstdint>

#    include <initializer_list>
#    include <span>
#    include <vector>

#    include <safetyhook-ng/detail/engine.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>
#    include <safetyhook-ng/policy/patch.hpp>
#    include <safetyhook-ng/policy/threads.hpp>

#    include "arch/arm32/inline_plan.hpp"
#    include "arch/arm32/relocate.hpp"
#    include "decode/decoder.hpp"

namespace {
    using namespace shng;
    using namespace shng::detail;
    using decode::isa;
    using decode::kind;

    constexpr std::uintptr_t k_target = 0x1000'0000;
    // In reach of every branch from k_target.
    constexpr std::uintptr_t k_near_tramp = k_target + 0x1000;
    constexpr std::uintptr_t k_dest_near  = k_target + 0x2000;
    // 1.75 GiB away: out of reach of every ARM32 branch.
    constexpr std::uintptr_t k_far        = 0x8000'0000;
    constexpr std::uintptr_t k_far_tramp  = 0x9000'0000;
    constexpr std::size_t    k_tramp_size = 256;
    constexpr std::uintptr_t k_mib        = 0x10'0000;

    // A32.
    constexpr std::uint32_t k_a_mov_r0_42 = 0xE3A0'002AU; // mov r0, #42
    constexpr std::uint32_t k_a_mov_r1_1  = 0xE3A0'1001U; // mov r1, #1
    constexpr std::uint32_t k_a_add       = 0xE080'0001U; // add r0, r0, r1
    constexpr std::uint32_t k_a_nop       = 0xE320'F000U; // nop
    constexpr std::uint32_t k_a_bx_lr     = 0xE12F'FF1EU; // bx lr
    constexpr std::uint32_t k_a_ldr_r1_8  = 0xE59F'1008U; // ldr r1, [pc, #8]
    constexpr std::uint32_t k_a_ldr_pc    = 0xE51F'F004U; // ldr pc, [pc, #-4]

    // T32, first halfword in bits 15:0.
    constexpr std::uint16_t k_t_movs_r0_42 = 0x202AU;      // movs r0, #42
    constexpr std::uint16_t k_t_movs_r1_1  = 0x2101U;      // movs r1, #1
    constexpr std::uint16_t k_t_adds       = 0x1840U;      // adds r0, r0, r1
    constexpr std::uint32_t k_t_add_w      = 0x0002'EB01U; // add.w r0, r1, r2
    constexpr std::uint16_t k_t_nop        = 0xBF00U;      // nop
    constexpr std::uint16_t k_t_bx_lr      = 0x4770U;      // bx lr (bxeq lr in an IT block)
    constexpr std::uint16_t k_t_cmp_r0_0   = 0x2800U;      // cmp r0, #0
    constexpr std::uint16_t k_t_it_eq      = 0xBF08U;      // it eq
    constexpr std::uint16_t k_t_ite_eq     = 0xBF0CU;      // ite eq
    constexpr std::uint16_t k_t_itttt_eq   = 0xBF01U;      // itttt eq
    constexpr std::uint16_t k_t_mov_r0_r1  = 0x4608U;      // moveq r0, r1 in an IT block
    constexpr std::uint16_t k_t_add_r0_r1  = 0x4408U;      // addeq r0, r1 in an IT block
    constexpr std::uint16_t k_t_sub        = 0x1A40U;      // subne r0, r0, r1 in an IT block
    constexpr std::uint32_t k_t_mov_w      = 0x0001'F04FU; // mov.w r0, #1
    constexpr std::uint16_t k_t_ldr_r1_8   = 0x4902U;      // ldr r1, [pc, #8]
    constexpr std::uint32_t k_t_ldr_pc     = 0xF000'F8DFU; // ldr.w pc, [pc]

    /// Instruction bytes in memory order.
    struct code {
        std::vector<std::uint8_t> bytes;

        auto t16(std::uint16_t h) -> code & {
            bytes.push_back(static_cast<std::uint8_t>(h));
            bytes.push_back(static_cast<std::uint8_t>(h >> 8));
            return *this;
        }

        /// An A32 word, a literal, or a T32 32-bit instruction in insn::raw layout.
        auto w32(std::uint32_t w) -> code & {
            t16(static_cast<std::uint16_t>(w));
            return t16(static_cast<std::uint16_t>(w >> 16));
        }
    };

    /// mov r0, #42; mov r1, #1; add r0, r0, r1; nop; bx lr.
    auto a32_ret43() -> code {
        return code {}.w32(k_a_mov_r0_42).w32(k_a_mov_r1_1).w32(k_a_add).w32(k_a_nop).w32(k_a_bx_lr);
    }

    /// movs r0, #42; movs r1, #1; adds r0, r0, r1; nop x3; bx lr: 12 bytes of 16-bit
    /// instructions before the bx.
    auto t32_ret43() -> code {
        return code {}
            .t16(k_t_movs_r0_42)
            .t16(k_t_movs_r1_1)
            .t16(k_t_adds)
            .t16(k_t_nop)
            .t16(k_t_nop)
            .t16(k_t_nop)
            .t16(k_t_bx_lr);
    }

    auto alloc_at(std::uintptr_t exec, std::size_t size = k_tramp_size) -> alloc::allocation {
        return {.exec = exec, .write = exec, .size = size};
    }

    auto analyze(std::uintptr_t target, jump_form form, const code &c) -> inline_analysis {
        auto a = arm32::analyze(target, form, c.bytes);
        REQUIRE(a.has_value());
        return *a;
    }

    auto analyze_error(std::uintptr_t target, jump_form form, const code &c) -> errc {
        const auto a = arm32::analyze(target, form, c.bytes);
        REQUIRE_FALSE(a.has_value());
        return a.error().code;
    }

    /// The literal bytes relocate() reads, taken from `c` placed at the code address of
    /// `target`.
    auto literals(const inline_analysis &a, const code &c) -> std::vector<std::uint8_t> {
        const auto w  = arm32::literal_window_of(std::span {a.insns}.first(a.insn_count));
        const auto at = a.target & ~std::uintptr_t {1};
        std::vector<std::uint8_t> out;
        for (std::size_t k = 0; k < w.size; ++k) {
            out.push_back(c.bytes.at(w.address + k - at));
        }
        return out;
    }

    auto try_plan(const inline_analysis   &a,
                  const code              &c,
                  std::uintptr_t           dest,
                  const alloc::allocation &t) -> std::expected<inline_plan, error> {
        const auto lit = literals(a, c);
        return arm32::plan(a, dest, t, lit);
    }

    auto plan(const inline_analysis &a, const code &c, std::uintptr_t dest, std::uintptr_t t)
        -> inline_plan {
        auto p = try_plan(a, c, dest, alloc_at(t));
        REQUIRE(p.has_value());
        CHECK(p->trampoline_size <= a.trampoline_size);
        return *p;
    }

    auto u16(std::span<const std::uint8_t> b, std::size_t off) -> std::uint16_t {
        REQUIRE(off + 2 <= b.size());
        return static_cast<std::uint16_t>(b[off] | (b[off + 1] << 8));
    }

    auto u32(std::span<const std::uint8_t> b, std::size_t off) -> std::uint32_t {
        return u16(b, off) | (static_cast<std::uint32_t>(u16(b, off + 2)) << 16);
    }

    auto tramp(const inline_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.trampoline}.first(p.trampoline_size);
    }

    auto patch_bytes(const inline_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.patch}.first(p.patch_size);
    }

    /// The instruction at `off` of `b`, decoded in `mode` where it runs, at `base + off`.
    auto insn_at(isa mode, std::span<const std::uint8_t> b, std::uintptr_t base, std::size_t off)
        -> decode::insn {
        REQUIRE(off < b.size());
        auto d = decode::decoder::open(mode);
        REQUIRE(d.has_value());
        auto i = d->decode(base + off, b.subspan(off));
        REQUIRE(i.has_value());
        return *i;
    }

    /// Checks that `b` holds `B` or `B.W` at `off` (placed at `base + off`) going to `to`.
    auto check_b(isa                           mode,
                 std::span<const std::uint8_t> b,
                 std::uintptr_t                base,
                 std::size_t                   off,
                 std::uintptr_t                to) -> void {
        CAPTURE(off);
        const auto i = insn_at(mode, b, base, off);
        CHECK(i.kind == kind::rel_jump);
        CHECK(i.length == 4);
        CHECK(i.cond == 14);
        CHECK(i.target == to);
    }

    /// Checks the far jump at `off` of `b` (placed at `base + off`) to `to`; returns the offset
    /// past its literal.
    auto check_far(isa                           mode,
                   std::span<const std::uint8_t> b,
                   std::uintptr_t                base,
                   std::size_t                   off,
                   std::uintptr_t                to) -> std::size_t {
        CAPTURE(off);
        if (mode == isa::thumb) {
            if ((base + off) % 4 != 0) {
                CHECK(u16(b, off) == k_t_nop);
                off += 2;
            }
            CHECK(u32(b, off) == k_t_ldr_pc);
        } else {
            CHECK(u32(b, off) == k_a_ldr_pc);
        }
        CHECK(u32(b, off + 4) == to);
        return off + 8;
    }

    auto check_maps(std::span<const threads::ip_map>       got,
                    std::initializer_list<threads::ip_map> expected) -> void {
        REQUIRE(got.size() == expected.size());
        std::size_t n = 0;
        for (const threads::ip_map &m : expected) {
            CAPTURE(n);
            CHECK(got[n].from == m.from);
            CHECK(got[n].to == m.to);
            ++n;
        }
    }

    auto maps(const inline_plan &p) -> std::span<const threads::ip_map> {
        return std::span {p.maps}.first(p.map_count);
    }

    auto back_maps(const inline_plan &p) -> std::span<const threads::ip_map> {
        return std::span {p.back_maps}.first(p.back_count);
    }
} // namespace

TEST_CASE("arm32 A32 rel32 branches straight to a near A32 destination", "[arm32][inline]") {
    const code c = a32_ret43();
    const auto a = analyze(k_target, jump_form::rel32, c);
    CHECK(a.target == k_target);
    CHECK(a.patch_size == 4);
    REQUIRE(a.insn_count == 1);
    CHECK_FALSE(a.insns[0].thumb);

    const auto p = plan(a, c, k_dest_near, k_near_tramp);
    CHECK(p.patch_address == k_target);
    REQUIRE(p.patch_size == 4);
    CHECK(u32(p.original, 0) == k_a_mov_r0_42);
    check_b(isa::arm, patch_bytes(p), k_target, 0, k_dest_near);

    // No thunk: the copied mov, then the B back.
    CHECK(p.original_entry == k_near_tramp);
    REQUIRE(p.trampoline_size == 8);
    CHECK(u32(tramp(p), 0) == k_a_mov_r0_42);
    check_b(isa::arm, tramp(p), k_near_tramp, 4, k_target + 4);

    check_maps(maps(p), {{k_target, k_near_tramp}});
    check_maps(back_maps(p), {{k_near_tramp, k_target}, {k_near_tramp + 4, k_target + 4}});
}

TEST_CASE("arm32 A32 rel32 to a far destination goes through a thunk", "[arm32][inline]") {
    const code c = a32_ret43();
    const auto a = analyze(k_target, jump_form::rel32, c);
    const auto p = plan(a, c, k_far, k_near_tramp);
    check_b(isa::arm, patch_bytes(p), k_target, 0, k_near_tramp);
    CHECK(check_far(isa::arm, tramp(p), k_near_tramp, 0, k_far) == 8);
    CHECK(p.original_entry == k_near_tramp + 8);
    CHECK(u32(tramp(p), 8) == k_a_mov_r0_42);
    check_b(isa::arm, tramp(p), k_near_tramp, 12, k_target + 4);
    CHECK(p.trampoline_size == 16);
    check_maps(back_maps(p),
               {{k_near_tramp, k_target},
                {k_near_tramp + 8, k_target},
                {k_near_tramp + 12, k_target + 4}});
}

TEST_CASE("arm32 A32 rel32 to a Thumb destination interworks through the thunk",
          "[arm32][inline]") {
    const code c = a32_ret43();
    const auto a = analyze(k_target, jump_form::rel32, c);
    const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
    check_b(isa::arm, patch_bytes(p), k_target, 0, k_near_tramp);
    // LDR pc interworks: the literal keeps the destination's bit 0.
    check_far(isa::arm, tramp(p), k_near_tramp, 0, k_dest_near | 1U);
    CHECK(p.original_entry == k_near_tramp + 8);
}

TEST_CASE("arm32 A32 abs_indirect loads pc and may lie anywhere", "[arm32][inline]") {
    const code c = a32_ret43();
    const auto a = analyze(k_target, jump_form::abs_indirect, c);
    CHECK(a.patch_size == 8);
    REQUIRE(a.insn_count == 2);
    CHECK(a.trampoline_range.lo == alloc::anywhere.lo);
    CHECK(a.trampoline_range.hi == alloc::anywhere.hi);

    SECTION("near trampoline: B back") {
        const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
        REQUIRE(p.patch_size == 8);
        check_far(isa::arm, patch_bytes(p), k_target, 0, k_dest_near | 1U);
        CHECK(p.original_entry == k_near_tramp);
        CHECK(u32(tramp(p), 0) == k_a_mov_r0_42);
        CHECK(u32(tramp(p), 4) == k_a_mov_r1_1);
        check_b(isa::arm, tramp(p), k_near_tramp, 8, k_target + 8);
        CHECK(p.trampoline_size == 12);
        check_maps(back_maps(p),
                   {{k_near_tramp, k_target},
                    {k_near_tramp + 4, k_target + 4},
                    {k_near_tramp + 8, k_target + 8}});
    }
    SECTION("far trampoline: LDR pc back") {
        const auto p = plan(a, c, k_dest_near, k_far_tramp);
        CHECK(p.original_entry == k_far_tramp);
        CHECK(check_far(isa::arm, tramp(p), k_far_tramp, 8, k_target + 8) == 16);
        CHECK(p.trampoline_size == 16);
        check_maps(back_maps(p),
                   {{k_far_tramp, k_target},
                    {k_far_tramp + 4, k_target + 4},
                    {k_far_tramp + 8, k_target + 8}});
    }
}

TEST_CASE("arm32 T32 rel32 is B.W and fills the rest with NOP", "[arm32][inline]") {
    const code           c      = code {}.t16(k_t_movs_r0_42).w32(k_t_add_w).t16(k_t_bx_lr);
    const std::uintptr_t target = k_target | 1U;
    const auto           a      = analyze(target, jump_form::rel32, c);
    CHECK(a.target == target);
    CHECK(a.patch_size == 4);
    REQUIRE(a.insn_count == 2);
    CHECK(a.insns[0].thumb);
    CHECK(a.insns[0].address == k_target);

    const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
    CHECK(p.patch_address == k_target);
    REQUIRE(p.patch_size == 6);
    check_b(isa::thumb, patch_bytes(p), k_target, 0, k_dest_near);
    CHECK(u16(patch_bytes(p), 4) == k_t_nop);

    CHECK(p.original_entry == (k_near_tramp | 1U));
    CHECK(u16(tramp(p), 0) == k_t_movs_r0_42);
    CHECK(u32(tramp(p), 2) == k_t_add_w);
    check_b(isa::thumb, tramp(p), k_near_tramp, 6, k_target + 6);
    CHECK(p.trampoline_size == 10);
    check_maps(maps(p), {{k_target, k_near_tramp}, {k_target + 2, k_near_tramp + 2}});
    check_maps(back_maps(p),
               {{k_near_tramp, k_target},
                {k_near_tramp + 2, k_target + 2},
                {k_near_tramp + 6, k_target + 6}});
}

TEST_CASE("arm32 T32 abs_indirect is 8 bytes at a 4-aligned target", "[arm32][inline]") {
    const code c = t32_ret43();
    const auto a = analyze(k_target | 1U, jump_form::abs_indirect, c);
    CHECK(a.patch_size == 8);
    REQUIRE(a.insn_count == 4);
    const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
    REQUIRE(p.patch_size == 8);
    CHECK(check_far(isa::thumb, patch_bytes(p), k_target, 0, k_dest_near | 1U) == 8);
    // The LDR.W is the patch's only executed instruction, so nothing past it is mapped.
    for (const auto &m : back_maps(p)) {
        CHECK((m.from < k_target || m.from >= k_target + 8));
    }
}

TEST_CASE("arm32 T32 abs_indirect is 10 bytes at a 2-mod-4 target", "[arm32][inline]") {
    // Two bytes of padding put the instructions at k_target + 2.
    const code           c  = code {}
                                  .t16(k_t_nop)
                                  .t16(k_t_movs_r0_42)
                                  .t16(k_t_movs_r1_1)
                                  .t16(k_t_adds)
                                  .t16(k_t_nop)
                                  .t16(k_t_nop)
                                  .t16(k_t_bx_lr);
    const std::uintptr_t at = k_target + 2;
    const code           body {std::vector<std::uint8_t>(c.bytes.begin() + 2, c.bytes.end())};
    const auto           a = analyze(at | 1U, jump_form::abs_indirect, body);
    CHECK(a.patch_size == 10);
    REQUIRE(a.insn_count == 5);

    const auto p = plan(a, body, k_dest_near, k_near_tramp);
    CHECK(p.patch_address == at);
    REQUIRE(p.patch_size == 10);
    // NOP, then LDR.W pc with its literal word-aligned at at + 6.
    CHECK(check_far(isa::thumb, patch_bytes(p), at, 0, k_dest_near) == 10);
    CHECK(p.original_entry == (k_near_tramp | 1U));
    check_b(isa::thumb, tramp(p), k_near_tramp, 10, at + 10);
    // A thread on the LDR.W has run only the NOP; it restarts at the target.
    bool restart = false;
    for (const auto &m : back_maps(p)) {
        restart = restart || (m.from == at + 2 && m.to == at);
    }
    CHECK(restart);
}

TEST_CASE("arm32 T32 target with an A32 destination goes through a T32 thunk", "[arm32][inline]") {
    const code c = t32_ret43();
    const auto a = analyze(k_target | 1U, jump_form::rel32, c);
    SECTION("4-aligned trampoline") {
        const auto p = plan(a, c, k_dest_near, k_near_tramp);
        check_b(isa::thumb, patch_bytes(p), k_target, 0, k_near_tramp);
        CHECK(check_far(isa::thumb, tramp(p), k_near_tramp, 0, k_dest_near) == 8);
        CHECK(p.original_entry == ((k_near_tramp + 8) | 1U));
        check_maps(back_maps(p),
                   {{k_near_tramp, k_target},
                    {k_near_tramp + 8, k_target},
                    {k_near_tramp + 10, k_target + 2},
                    {k_near_tramp + 12, k_target + 4}});
    }
    SECTION("2-mod-4 trampoline") {
        const std::uintptr_t t = k_near_tramp + 2;
        const auto           p = plan(a, c, k_dest_near, t);
        check_b(isa::thumb, patch_bytes(p), k_target, 0, t);
        CHECK(check_far(isa::thumb, tramp(p), t, 0, k_dest_near) == 10);
        CHECK(p.original_entry == ((t + 10) | 1U));
        check_maps(back_maps(p),
                   {{t, k_target},
                    {t + 2, k_target},
                    {t + 10, k_target},
                    {t + 12, k_target + 2},
                    {t + 14, k_target + 4}});
    }
}

TEST_CASE("arm32 T32 rel32 branches straight to a near Thumb destination", "[arm32][inline]") {
    const code c = t32_ret43();
    const auto a = analyze(k_target | 1U, jump_form::rel32, c);
    const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
    check_b(isa::thumb, patch_bytes(p), k_target, 0, k_dest_near);
    CHECK(p.original_entry == (k_near_tramp | 1U));
}

TEST_CASE("arm32 jump back beyond reach is absolute with the Thumb bit", "[arm32][inline]") {
    const code c = t32_ret43();
    const auto a = analyze(k_target | 1U, jump_form::abs_indirect, c);
    const auto p = plan(a, c, k_dest_near | 1U, k_far_tramp);
    CHECK(p.original_entry == (k_far_tramp | 1U));
    CHECK(check_far(isa::thumb, tramp(p), k_far_tramp, 8, (k_target + 8) | 1U) == 16);
    CHECK(p.trampoline_size == 16);
    const auto back = back_maps(p);
    REQUIRE_FALSE(back.empty());
    CHECK(back.back().from == k_far_tramp + 8);
    CHECK(back.back().to == k_target + 8);
}

TEST_CASE("arm32 IT block extends the stolen range to its end", "[arm32][inline]") {
    SECTION("IT ends the patch: its one instruction comes too") {
        const code c = code {}.t16(k_t_cmp_r0_0).t16(k_t_it_eq).t16(k_t_mov_r0_r1).t16(k_t_bx_lr);
        const auto a = analyze(k_target | 1U, jump_form::rel32, c);
        REQUIRE(a.insn_count == 3);
        const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
        REQUIRE(p.patch_size == 6);
        CHECK(u16(patch_bytes(p), 4) == k_t_nop);
        // Copied verbatim and contiguously, then the jump back past the block.
        CHECK(u16(tramp(p), 0) == k_t_cmp_r0_0);
        CHECK(u16(tramp(p), 2) == k_t_it_eq);
        CHECK(u16(tramp(p), 4) == k_t_mov_r0_r1);
        check_b(isa::thumb, tramp(p), k_near_tramp, 6, k_target + 6);
        check_maps(maps(p),
                   {{k_target, k_near_tramp},
                    {k_target + 2, k_near_tramp + 2},
                    {k_target + 4, k_near_tramp + 4}});
    }
    SECTION("ITE inside the patch: both instructions") {
        const code c =
            code {}.t16(k_t_cmp_r0_0).t16(k_t_ite_eq).t16(k_t_add_r0_r1).t16(k_t_sub).t16(k_t_bx_lr);
        const auto a = analyze(k_target | 1U, jump_form::rel32, c);
        CHECK(a.insn_count == 4);
        const auto p = plan(a, c, k_dest_near | 1U, k_near_tramp);
        CHECK(p.patch_size == 8);
        check_b(isa::thumb, tramp(p), k_near_tramp, 8, k_target + 8);
    }
    SECTION("a pc write inside the block does not end the function") {
        const code c = code {}
                           .t16(k_t_cmp_r0_0)
                           .t16(k_t_it_eq)
                           .t16(k_t_bx_lr)
                           .t16(k_t_movs_r0_42)
                           .t16(k_t_bx_lr);
        const auto a = analyze(k_target | 1U, jump_form::abs_indirect, c);
        CHECK(a.insn_count == 4);
        CHECK(a.patch_size == 8);
    }
    SECTION("a block running past the readable bytes") {
        const code c = code {}.t16(k_t_cmp_r0_0).t16(k_t_itttt_eq).t16(k_t_mov_r0_r1);
        CHECK(analyze_error(k_target | 1U, jump_form::rel32, c) == errc::failed_to_query);
    }
    SECTION("a block needing more than 8 instructions") {
        const code c = code {}
                           .t16(k_t_movs_r0_42)
                           .t16(k_t_movs_r0_42)
                           .t16(k_t_movs_r0_42)
                           .t16(k_t_movs_r0_42)
                           .t16(k_t_itttt_eq)
                           .w32(k_t_mov_w)
                           .w32(k_t_mov_w)
                           .w32(k_t_mov_w)
                           .w32(k_t_mov_w)
                           .t16(k_t_bx_lr);
        // At 2 mod 4 abs_indirect needs 10 bytes: the ITTTT ends them, its block follows.
        CHECK(analyze_error((k_target + 2) | 1U, jump_form::abs_indirect, c) ==
              errc::not_enough_space);
        // At 0 mod 4 it needs 8: the ITTTT is not stolen.
        CHECK(analyze(k_target | 1U, jump_form::abs_indirect, c).insn_count == 4);
    }
    SECTION("a pc-relative instruction inside the block is refused") {
        const code c = code {}
                           .t16(k_t_cmp_r0_0)
                           .t16(k_t_it_eq)
                           .t16(k_t_ldr_r1_8)
                           .t16(k_t_bx_lr)
                           .w32(0)
                           .w32(0)
                           .w32(0);
        const auto a = analyze(k_target | 1U, jump_form::rel32, c);
        const auto p = try_plan(a, c, k_dest_near | 1U, alloc_at(k_near_tramp));
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error().code == errc::unsupported_instruction);
    }
}

TEST_CASE("arm32 literal load copies its literal into the pool", "[arm32][inline]") {
    constexpr std::uint32_t k_literal = 0xDEAD'BEEFU;
    SECTION("A32") {
        // ldr r1, [pc, #8] reads target + 16.
        const code c =
            code {}.w32(k_a_ldr_r1_8).w32(k_a_mov_r0_42).w32(k_a_add).w32(k_a_bx_lr).w32(k_literal);
        const auto a    = analyze(k_target, jump_form::rel32, c);
        const auto p    = plan(a, c, k_dest_near, k_near_tramp);
        const auto load = insn_at(isa::arm, tramp(p), k_near_tramp, 0);
        CHECK(load.kind == kind::pc_rel_load);
        CHECK(load.reg == 1);
        check_b(isa::arm, tramp(p), k_near_tramp, 4, k_target + 4);
        // The pool follows the room left for the longest jump back, word-aligned.
        REQUIRE(load.target == k_near_tramp + 16);
        CHECK(u32(tramp(p), 16) == k_literal);
        CHECK(p.trampoline_size == 20);
    }
    SECTION("T32") {
        // ldr r1, [pc, #8] reads Align(target + 4, 4) + 8 = target + 12.
        const code c    = code {}
                              .t16(k_t_ldr_r1_8)
                              .t16(k_t_movs_r0_42)
                              .t16(k_t_bx_lr)
                              .t16(k_t_nop)
                              .w32(0)
                              .w32(k_literal);
        const auto a    = analyze(k_target | 1U, jump_form::rel32, c);
        const auto p    = plan(a, c, k_dest_near | 1U, k_near_tramp);
        const auto load = insn_at(isa::thumb, tramp(p), k_near_tramp, 0);
        CHECK(load.kind == kind::pc_rel_load);
        CHECK(load.reg == 1);
        REQUIRE(load.target >= k_near_tramp + p.trampoline_size - 4);
        CHECK(u32(tramp(p), load.target - k_near_tramp) == k_literal);
    }
}

TEST_CASE("arm32 trampoline range", "[arm32][inline]") {
    SECTION("A32 rel32 is in B reach") {
        const auto a = analyze(k_target, jump_form::rel32, a32_ret43());
        CHECK(a.trampoline_range.lo < k_target - (16 * k_mib));
        CHECK(a.trampoline_range.lo >= k_target - (32 * k_mib));
        CHECK(a.trampoline_range.hi > k_target + (16 * k_mib));
        CHECK(a.trampoline_range.hi + a.trampoline_size <= k_target + (32 * k_mib));
    }
    SECTION("T32 rel32 is in B.W reach") {
        const auto a = analyze(k_target | 1U, jump_form::rel32, t32_ret43());
        CHECK(a.trampoline_range.lo < k_target - (8 * k_mib));
        CHECK(a.trampoline_range.lo >= k_target - (16 * k_mib));
        CHECK(a.trampoline_range.hi > k_target + (8 * k_mib));
        CHECK(a.trampoline_range.hi + a.trampoline_size <= k_target + (16 * k_mib));
    }
    SECTION("abs_indirect is anywhere") {
        const auto a = analyze(k_target | 1U, jump_form::abs_indirect, t32_ret43());
        CHECK(a.trampoline_range.lo == alloc::anywhere.lo);
        CHECK(a.trampoline_range.hi == alloc::anywhere.hi);
    }
}

TEST_CASE("arm32 analyze errors", "[arm32][inline]") {
    SECTION("bad arguments") {
        CHECK(analyze_error(0, jump_form::rel32, a32_ret43()) == errc::invalid_argument);
        CHECK(analyze_error(1, jump_form::rel32, t32_ret43()) == errc::invalid_argument);
        CHECK(analyze_error(k_target + 2, jump_form::rel32, a32_ret43()) == errc::invalid_argument);
        CHECK(analyze_error(k_target, jump_form::hot_patch, a32_ret43()) == errc::invalid_argument);
    }
    SECTION("nothing readable") {
        CHECK(analyze_error(k_target, jump_form::rel32, code {}) == errc::failed_to_query);
    }
    SECTION("code ends inside a 32-bit T32 instruction") {
        const code c = code {}.t16(k_t_movs_r0_42).t16(static_cast<std::uint16_t>(k_t_add_w));
        CHECK(analyze_error(k_target | 1U, jump_form::rel32, c) == errc::failed_to_query);
    }
    SECTION("the function ends before the patch is covered") {
        const code a32 = code {}.w32(k_a_bx_lr).w32(k_a_nop);
        CHECK(analyze_error(k_target, jump_form::abs_indirect, a32) == errc::not_enough_space);
        // A single A32 instruction covers rel32, so a bx lr alone can be hooked.
        CHECK(analyze(k_target, jump_form::rel32, a32).insn_count == 1);
        const code t32 = code {}.t16(k_t_bx_lr).t16(k_t_nop);
        CHECK(analyze_error(k_target | 1U, jump_form::rel32, t32) == errc::not_enough_space);
    }
}

TEST_CASE("arm32 plan errors", "[arm32][inline]") {
    const code c = a32_ret43();
    const auto a = analyze(k_target, jump_form::rel32, c);
    SECTION("bad arguments") {
        CHECK(try_plan(a, c, 0, alloc_at(k_near_tramp)).error().code == errc::invalid_argument);
        CHECK(try_plan(a, c, k_dest_near, alloc_at(0)).error().code == errc::invalid_argument);
        CHECK(try_plan(a, c, k_dest_near, alloc_at(k_near_tramp + 2)).error().code ==
              errc::invalid_argument);
        CHECK(try_plan(inline_analysis {}, c, k_dest_near, alloc_at(k_near_tramp)).error().code ==
              errc::invalid_argument);
    }
    SECTION("the patch does not reach the thunk") {
        CHECK(try_plan(a, c, k_far, alloc_at(k_far_tramp)).error().code ==
              errc::ip_relative_out_of_range);
    }
    SECTION("the trampoline is too small") {
        CHECK(try_plan(a, c, k_far, alloc_at(k_near_tramp, 12)).error().code ==
              errc::not_enough_space);
    }
}
#endif
