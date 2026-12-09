// The RV64 trampoline layout is pure computation on decoded bytes; these run on every host whose
// Capstone carries the RISC-V module. Nothing here executes RV64 code. The patch and jump words
// are checked by decoding them here, independently of the library's encoders; the reference
// words were assembled with llvm-mc (`-triple=riscv64 -mattr=+c,+d`).
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_RISCV
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <initializer_list>
#    include <span>
#    include <vector>

#    include <shng/detail/engine.hpp>
#    include <shng/error.hpp>
#    include <shng/policy/alloc.hpp>
#    include <shng/policy/patch.hpp>
#    include <shng/policy/threads.hpp>

#    include "arch/rv64/inline_plan.hpp"

namespace {
    using namespace shng;
    using namespace shng::detail;

    // Every address but k_dest_beyond fits 32 bits, so most cases also run on an x86_32 host.
    constexpr std::uintptr_t k_target = 0x1000'0000;
    // In JAL reach of k_target.
    constexpr std::uintptr_t k_near_tramp = k_target + 0x1000;
    constexpr std::uintptr_t k_dest_near  = k_target + 0x2000;
    // 8 MiB away: beyond JAL reach, inside AUIPC reach.
    constexpr std::uintptr_t k_mid_tramp = k_target + 0x80'0000;
    // 2 MiB away: beyond JAL reach.
    constexpr std::uintptr_t k_dest_mid = k_target + 0x20'0000;
#    if UINTPTR_MAX > 0xFFFF'FFFFU
#        define SHNG_TEST_BEYOND_2G 1
    // 6 GiB away, beyond AUIPC reach. Only a 64-bit host can name it.
    constexpr std::uintptr_t k_beyond = 0x1'8000'0000;
#    endif
    constexpr std::size_t k_tramp_size = 256;

    constexpr std::uint8_t k_t1 = 6;
    constexpr std::uint8_t k_t2 = 7;
    constexpr std::uint8_t k_a1 = 11;
    constexpr std::uint8_t k_t3 = 28;

    constexpr std::uint32_t k_nop     = 0x0000'0013U;
    constexpr std::uint16_t k_c_nop   = 0x0001U;
    constexpr std::uint32_t k_ret     = 0x0000'8067U; // jalr zero, 0(ra)
    constexpr std::uint32_t k_li_a0   = 0x02A0'0513U; // li a0, 42
    constexpr std::uint32_t k_li_a1   = 0x0010'0593U; // li a1, 1
    constexpr std::uint32_t k_add     = 0x00B5'0533U; // add a0, a0, a1
    constexpr std::uint32_t k_li_t1   = 0x0050'0313U; // li t1, 5
    constexpr std::uint32_t k_li_t2   = 0x0050'0393U; // li t2, 5
    constexpr std::uint32_t k_add_t3  = 0x01EE'8E33U; // add t3, t4, t5
    constexpr std::uint32_t k_add_t1  = 0x006F'8333U; // add t1, t6, t1
    constexpr std::uint32_t k_addi100 = 0x0645'0513U; // addi a0, a0, 100
    constexpr std::uint32_t k_c_li    = 0x4505U;      // c.li a0, 1
    constexpr std::uint32_t k_c_addi  = 0x0505U;      // c.addi a0, 1
    constexpr std::uint32_t k_c_ret   = 0x8082U;      // c.jr ra
    constexpr std::uint32_t k_auipc   = 0x0000'0597U; // auipc a1, 0
    constexpr std::uint32_t k_lw_past = 0x01C5'A503U; // lw a0, 28(a1)
    constexpr std::uint32_t k_lw_back = 0xFFC5'A503U; // lw a0, -4(a1)
    constexpr std::uint32_t k_j_far   = 0x0008'006FU; // j .+0x80000
    // The absolute thunk at an 8-aligned address: auipc t1, 0; ld t1, 16(t1); jr t1; nop.
    constexpr std::uint32_t k_auipc_t1_0 = 0x0000'0317U;
    constexpr std::uint32_t k_ld_t1_14   = 0x00E3'3303U;
    constexpr std::uint32_t k_jr_t1      = 0x0003'0067U;

    /// li a0, 42; li a1, 1; add a0, a0, a1; nop x4; ret: 28 bytes before the ret.
    const std::initializer_list<std::uint32_t> k_ret43 {
        k_li_a0, k_li_a1, k_add, k_nop, k_nop, k_nop, k_nop, k_ret};
    /// c.li a0, 1; addi a0, a0, 100 x2; c.addi a0, 1; addi a0, a0, 100 x3; c.jr ra.
    const std::initializer_list<std::uint32_t> k_mixed {
        k_c_li, k_addi100, k_addi100, k_c_addi, k_addi100, k_addi100, k_addi100, k_c_ret};

    /// Little-endian bytes; a word whose low bits are not 11 is a compressed halfword.
    auto le(std::initializer_list<std::uint32_t> words) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t w : words) {
            const std::size_t n = (w & 3U) == 3U ? 4 : 2;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(w >> (8 * b)));
            }
        }
        return out;
    }

    auto half(std::span<const std::uint8_t> bytes, std::size_t off) -> std::uint32_t {
        REQUIRE(off + 2 <= bytes.size());
        return static_cast<std::uint32_t>(bytes[off]) |
               (static_cast<std::uint32_t>(bytes[off + 1]) << 8);
    }

    auto word(std::span<const std::uint8_t> bytes, std::size_t off) -> std::uint32_t {
        return half(bytes, off) | (half(bytes, off + 2) << 16);
    }

    auto quad(std::span<const std::uint8_t> bytes, std::size_t off) -> std::uint64_t {
        return word(bytes, off) | (static_cast<std::uint64_t>(word(bytes, off + 4)) << 32);
    }

    auto sext(std::uint32_t v, unsigned bits) -> std::int64_t {
        const std::uint32_t sign = 1U << (bits - 1);
        return static_cast<std::int64_t>(v ^ sign) - static_cast<std::int64_t>(sign);
    }

    auto rd_of(std::uint32_t w) -> std::uint8_t {
        return static_cast<std::uint8_t>((w >> 7) & 0x1FU);
    }

    /// The address an `AUIPC r, hi` at `at` followed by an I-type `op lo(r)` (ADDI or JALR)
    /// forms. Checks that the second takes the first's rd as its base.
    auto pair_target(std::uintptr_t at, std::uint32_t auipc, std::uint32_t second)
        -> std::uintptr_t {
        REQUIRE((auipc & 0x7FU) == 0x17U);
        REQUIRE(((second >> 15) & 0x1FU) == rd_of(auipc));
        const std::int64_t hi = sext(auipc & 0xFFFF'F000U, 32);
        const std::int64_t lo = sext(second >> 20, 12);
        return at + static_cast<std::uintptr_t>(hi + lo);
    }

    /// The patch or jump `AUIPC r, hi; JALR x0, lo(r)` at `off` of `bytes` placed at `at`: its
    /// target, after checking the JALR links nothing.
    auto jump_pair(std::span<const std::uint8_t> bytes, std::size_t off, std::uintptr_t at)
        -> std::uintptr_t {
        const std::uint32_t j = word(bytes, off + 4);
        REQUIRE((j & 0x707FU) == 0x67U);
        REQUIRE(rd_of(j) == 0);
        return pair_target(at, word(bytes, off), j);
    }

    /// Where `JAL x0` at `off` of `bytes` placed at `at` goes.
    auto jal_target(std::span<const std::uint8_t> bytes, std::size_t off, std::uintptr_t at)
        -> std::uintptr_t {
        const std::uint32_t w = word(bytes, off);
        REQUIRE((w & 0xFFFU) == 0x6FU);
        const std::uint32_t imm = (((w >> 31) & 1U) << 20) | (((w >> 21) & 0x3FFU) << 1) |
                                  (((w >> 20) & 1U) << 11) | (((w >> 12) & 0xFFU) << 12);
        return at + static_cast<std::uintptr_t>(sext(imm, 21));
    }

    auto tramp(const inline_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.trampoline}.first(p.trampoline_size);
    }

    auto patch_bytes(const inline_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.patch}.first(p.patch_size);
    }

    auto at(std::uintptr_t exec, std::size_t size = k_tramp_size) -> alloc::allocation {
        return {.exec = exec, .write = exec, .size = size};
    }

    auto analyze(jump_form                     form,
                 std::span<const std::uint8_t> code,
                 std::uintptr_t                target  = k_target,
                 patch_site                    site    = patch_site::function_entry,
                 std::uint8_t                  scratch = 0) -> inline_analysis {
        auto a = rv64::analyze(target, form, scratch, site, code);
        REQUIRE(a.has_value());
        return *a;
    }

    auto plan(const inline_analysis &a, std::uintptr_t dest, std::uintptr_t t) -> inline_plan {
        auto p = rv64::plan(a, dest, at(t));
        REQUIRE(p.has_value());
        return *p;
    }

    auto analyze_error(jump_form                     form,
                       std::span<const std::uint8_t> code,
                       std::uintptr_t                target  = k_target,
                       patch_site                    site    = patch_site::function_entry,
                       std::uint8_t                  scratch = 0) -> errc {
        const auto a = rv64::analyze(target, form, scratch, site, code);
        REQUIRE_FALSE(a.has_value());
        return a.error().code;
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

    /// The jump-back candidate reach for rel32 with a scratch register: 2 GiB less a page and
    /// the trampoline size.
    constexpr auto pcrel_reach(std::size_t size) -> std::uintptr_t {
        return (std::uintptr_t {1} << 31) - 0x1000 - size;
    }

    /// The same without a scratch register: JAL reach, [-1 MiB, +1 MiB), less the size.
    constexpr auto jal_reach(std::size_t size) -> std::uintptr_t {
        return (std::uintptr_t {1} << 20) - 2 - size;
    }
} // namespace

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("rv64 inline analysis", "[rv64]") {
    const auto code = le(k_ret43);

    SECTION("rel32 at a function entry steals 8 bytes and patches through t1") {
        const auto a = analyze(jump_form::rel32, code);
        CHECK(a.insn_count == 2);
        CHECK(a.patch_size == 8);
        CHECK(a.scratch == k_t1);
        CHECK(a.resume_scratch == k_t1);
        CHECK(a.next.length == 4);
        CHECK(a.next.address == k_target + 8);
        // Thunk 26 at most, two plain instructions 8, AUIPC/JALR jump back 8.
        CHECK(a.trampoline_size == 42);
        // k_target lies below 2 GiB, so the low end clamps at 0.
        CHECK(a.trampoline_range.lo == 0);
        CHECK(a.trampoline_range.hi == k_target + pcrel_reach(42));
    }
    SECTION("abs_indirect is sized by the target's alignment and may go anywhere") {
        const auto a = analyze(jump_form::abs_indirect, code);
        CHECK(a.patch_size == 24);
        CHECK(a.insn_count == 6);
        // Six plain instructions 24, absolute jump back 26 at most.
        CHECK(a.trampoline_size == 50);
        CHECK(a.trampoline_range.lo == alloc::anywhere.lo);
        CHECK(a.trampoline_range.hi == alloc::anywhere.hi);

        const auto at4 = analyze(jump_form::abs_indirect, code, k_target + 4);
        CHECK(at4.patch_size == 20);
        CHECK(at4.insn_count == 5);
    }
    SECTION("an arbitrary address without scratch_register gets JAL x0 and JAL reach") {
        const auto a = analyze(jump_form::rel32, code, k_target, patch_site::any_address);
        CHECK(a.patch_size == 4);
        CHECK(a.insn_count == 1);
        CHECK(a.scratch == 0);
        CHECK(a.resume_scratch == 0);
        // One plain instruction 4, JAL back 4.
        CHECK(a.trampoline_size == 8);
        CHECK(a.trampoline_range.lo == k_target + 4 - jal_reach(8));
        CHECK(a.trampoline_range.hi == k_target + jal_reach(8));
    }
    SECTION("without a scratch register the range keeps stolen jump targets in JAL reach") {
        const auto jump = le({k_j_far, k_nop});
        const auto a    = analyze(jump_form::rel32, jump, k_target, patch_site::any_address);
        REQUIRE(a.insn_count == 1);
        const std::size_t size = a.trampoline_size;
        CHECK(a.trampoline_range.lo == k_target + 0x8'0000 - jal_reach(size));
        CHECK(a.trampoline_range.hi == k_target + jal_reach(size));
    }
    SECTION("scratch_register replaces t1 and is the only jump-back register off an entry") {
        const auto a = analyze(jump_form::rel32, code, k_target, patch_site::any_address, k_t2);
        CHECK(a.patch_size == 8);
        CHECK(a.scratch == k_t2);
        CHECK(a.resume_scratch == k_t2);
        const auto refs_t2 = le({k_li_t2, k_li_a0, k_ret});
        CHECK(analyze_error(jump_form::rel32, refs_t2, k_target, patch_site::any_address, k_t2) ==
              errc::unsupported_instruction);
    }
    SECTION("scratch_register at an entry is the only jump-back register too") {
        const auto a = analyze(jump_form::rel32, code, k_target, patch_site::function_entry, k_t2);
        CHECK(a.scratch == k_t2);
        CHECK(a.resume_scratch == k_t2);
        // t3..t6 are not known dead where the user names a register, so none stands in.
        const auto refs_t2 = le({k_li_t2, k_li_a0, k_ret});
        CHECK(
            analyze_error(jump_form::rel32, refs_t2, k_target, patch_site::function_entry, k_t2) ==
            errc::unsupported_instruction);
    }
    SECTION("R is chosen past a referenced t1") {
        const auto a = analyze(jump_form::rel32, le({k_li_t1, k_li_a0, k_ret}));
        CHECK(a.scratch == k_t1);
        CHECK(a.resume_scratch == k_t3);
    }
    SECTION("errors") {
        // Every candidate referenced: t3, t4, t5 by the first, t1 and t6 by the second.
        CHECK(analyze_error(jump_form::rel32, le({k_add_t3, k_add_t1, k_ret})) ==
              errc::unsupported_instruction);
        for (const std::uint8_t bad : std::to_array<std::uint8_t>({2, 3, 4, 32})) {
            CAPTURE(bad);
            CHECK(
                analyze_error(jump_form::rel32, code, k_target, patch_site::function_entry, bad) ==
                errc::invalid_argument);
        }
        CHECK(analyze_error(jump_form::rel32, code, k_target + 1) == errc::invalid_argument);
        CHECK(analyze_error(jump_form::rel32, code, 0) == errc::invalid_argument);
        CHECK(analyze_error(jump_form::hot_patch, code) == errc::invalid_argument);
        CHECK(analyze_error(jump_form::abs_indirect, code, k_target, patch_site::any_address) ==
              errc::ip_relative_out_of_range);
        CHECK(analyze_error(jump_form::rel32, {}) == errc::failed_to_query);
        // ret, then bytes the analysis must not run into.
        CHECK(analyze_error(jump_form::rel32, le({k_ret, k_nop, k_nop})) == errc::not_enough_space);
        // Twelve compressed instructions to cover 24 bytes, more than eight.
        const auto c_nops = le({k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_c_nop,
                                k_ret});
        CHECK(analyze_error(jump_form::abs_indirect, c_nops) == errc::not_enough_space);
        // Bytes that run out before the patch is covered.
        CHECK(analyze_error(jump_form::rel32, le({k_li_a0})) == errc::failed_to_query);
        // Bytes that run out partway through an instruction inside the patch range.
        auto cut = le({k_li_a0, k_nop});
        for (const std::size_t keep : {std::size_t {5}, std::size_t {6}, std::size_t {7}}) {
            CAPTURE(keep);
            CHECK(analyze_error(jump_form::rel32, std::span {cut}.first(keep)) ==
                  errc::failed_to_query);
        }
    }
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("rv64 inline plan to a near destination", "[rv64]") {
    const auto code = le(k_ret43);
    const auto a    = analyze(jump_form::rel32, code);
    const auto p    = plan(a, k_dest_near, k_near_tramp);

    CHECK(p.patch_address == k_target);
    REQUIRE(p.patch_size == 8);
    CHECK(std::vector(p.original.begin(), p.original.begin() + 8) ==
          std::vector(code.begin(), code.begin() + 8));
    CHECK(rd_of(word(patch_bytes(p), 0)) == k_t1);
    CHECK(jump_pair(patch_bytes(p), 0, k_target) == k_dest_near);

    // No thunk: the two copies, then JAL x0 back.
    CHECK(p.original_entry == k_near_tramp);
    REQUIRE(p.trampoline_size == 12);
    CHECK(word(tramp(p), 0) == k_li_a0);
    CHECK(word(tramp(p), 4) == k_li_a1);
    CHECK(jal_target(tramp(p), 8, k_near_tramp + 8) == k_target + 8);

    check_maps(maps(p), {{k_target, k_near_tramp}, {k_target + 4, k_near_tramp + 4}});
    // A thread on the patch's JALR has run only the AUIPC into the dead t1.
    check_maps(back_maps(p),
               {{k_near_tramp, k_target},
                {k_near_tramp + 4, k_target + 4},
                {k_near_tramp + 8, k_target + 8},
                {k_target + 4, k_target}});
}

#    ifdef SHNG_TEST_BEYOND_2G
constexpr std::uint32_t k_ld_t1_16 = 0x0103'3303U; // ld t1, 16(t1)

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("rv64 inline plan to a far destination goes through a thunk", "[rv64]") {
    const auto a = analyze(jump_form::rel32, le(k_ret43));
    const auto p = plan(a, k_beyond, k_near_tramp);

    CHECK(jump_pair(patch_bytes(p), 0, k_target) == k_near_tramp);
    REQUIRE(p.trampoline_size == 24 + 12);
    CHECK(word(tramp(p), 0) == k_auipc_t1_0);
    CHECK(word(tramp(p), 4) == k_ld_t1_16);
    CHECK(word(tramp(p), 8) == k_jr_t1);
    CHECK(word(tramp(p), 12) == k_nop);
    CHECK(quad(tramp(p), 16) == k_beyond);
    CHECK(p.original_entry == k_near_tramp + 24);
    CHECK(word(tramp(p), 24) == k_li_a0);
    CHECK(word(tramp(p), 28) == k_li_a1);
    CHECK(jal_target(tramp(p), 32, k_near_tramp + 32) == k_target + 8);

    check_maps(maps(p), {{k_target, k_near_tramp + 24}, {k_target + 4, k_near_tramp + 28}});
    check_maps(back_maps(p),
               {{k_near_tramp, k_target},
                {k_near_tramp + 4, k_target},
                {k_near_tramp + 8, k_target},
                {k_near_tramp + 24, k_target},
                {k_near_tramp + 28, k_target + 4},
                {k_near_tramp + 32, k_target + 8},
                {k_target + 4, k_target}});
}

TEST_CASE("rv64 abs_indirect with a far trampoline jumps back through R", "[rv64]") {
    const auto a = analyze(jump_form::abs_indirect, le(k_ret43));
    const auto p = plan(a, k_dest_near, k_beyond);

    REQUIRE(p.patch_size == 24);
    CHECK(word(patch_bytes(p), 0) == k_auipc_t1_0);
    CHECK(word(patch_bytes(p), 4) == k_ld_t1_16);
    CHECK(word(patch_bytes(p), 8) == k_jr_t1);
    CHECK(word(patch_bytes(p), 12) == k_nop);
    CHECK(quad(patch_bytes(p), 16) == k_dest_near);

    CHECK(p.original_entry == k_beyond);
    // Six copies, then the absolute jump back through t1.
    REQUIRE(p.trampoline_size == 24 + 24);
    CHECK(word(tramp(p), 24) == k_auipc_t1_0);
    CHECK(word(tramp(p), 28) == k_ld_t1_16);
    CHECK(word(tramp(p), 32) == k_jr_t1);
    CHECK(quad(tramp(p), 40) == k_target + 24);

    const auto back = back_maps(p);
    REQUIRE(back.size() == 6 + 3 + 2);
    for (std::size_t n = 0; n < 3; ++n) {
        CHECK(back[6 + n].from == k_beyond + 24 + (4 * n));
        CHECK(back[6 + n].to == k_target + 24);
    }
    // Threads between the patch's AUIPC and JALR restart at the target.
    CHECK(back[9].from == k_target + 4);
    CHECK(back[9].to == k_target);
    CHECK(back[10].from == k_target + 8);
    CHECK(back[10].to == k_target);
}
#    endif

TEST_CASE("rv64 inline plan jumps back through R past a referenced t1", "[rv64]") {
    const auto a = analyze(jump_form::rel32, le({k_li_t1, k_li_a0, k_ret}));
    const auto p = plan(a, k_dest_near, k_mid_tramp);

    // The patch still goes through t1, dead at the entry.
    CHECK(rd_of(word(patch_bytes(p), 0)) == k_t1);
    CHECK(jump_pair(patch_bytes(p), 0, k_target) == k_dest_near);
    REQUIRE(p.trampoline_size == 16);
    CHECK(word(tramp(p), 0) == k_li_t1);
    // Out of JAL reach, the jump back goes through t3; t1 keeps the 5 the copy put there.
    CHECK(rd_of(word(tramp(p), 8)) == k_t3);
    CHECK(jump_pair(tramp(p), 8, k_mid_tramp + 8) == k_target + 8);
    check_maps(back_maps(p),
               {{k_mid_tramp, k_target},
                {k_mid_tramp + 4, k_target + 4},
                {k_mid_tramp + 8, k_target + 8},
                {k_mid_tramp + 12, k_target + 8},
                {k_target + 4, k_target}});
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("rv64 inline plan pads a 2-byte remainder with C.NOP", "[rv64]") {
    const auto code = le(k_mixed);
    const auto a    = analyze(jump_form::rel32, code);
    REQUIRE(a.insn_count == 3);
    const auto p = plan(a, k_dest_near, k_near_tramp);

    REQUIRE(p.patch_size == 10);
    CHECK(jump_pair(patch_bytes(p), 0, k_target) == k_dest_near);
    CHECK(half(patch_bytes(p), 8) == k_c_nop);

    // c.li stays 2 bytes; the jump back follows at a 2-aligned address.
    REQUIRE(p.trampoline_size == 14);
    CHECK(half(tramp(p), 0) == k_c_li);
    CHECK(word(tramp(p), 2) == k_addi100);
    CHECK(word(tramp(p), 6) == k_addi100);
    CHECK(jal_target(tramp(p), 10, k_near_tramp + 10) == k_target + 10);

    check_maps(maps(p),
               {{k_target, k_near_tramp},
                {k_target + 2, k_near_tramp + 2},
                {k_target + 6, k_near_tramp + 6}});
    check_maps(back_maps(p),
               {{k_near_tramp, k_target},
                {k_near_tramp + 2, k_target + 2},
                {k_near_tramp + 6, k_target + 6},
                {k_near_tramp + 10, k_target + 10},
                {k_target + 4, k_target}});
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("rv64 abs_indirect at a 2-aligned target", "[rv64]") {
    constexpr std::uintptr_t target = k_target + 2;
    const auto               a      = analyze(jump_form::abs_indirect, le(k_mixed), target);
    // 12 code bytes, a C.NOP to 8-align the literal at target + 14, the literal: 22 bytes,
    // covered by seven instructions ending at 24, so one C.NOP more.
    CHECK(a.patch_size == 22);
    REQUIRE(a.insn_count == 7);
    const auto p = plan(a, k_dest_near, k_mid_tramp);

    REQUIRE(p.patch_size == 24);
    CHECK(word(patch_bytes(p), 0) == k_auipc_t1_0);
    CHECK(word(patch_bytes(p), 4) == k_ld_t1_14);
    CHECK(word(patch_bytes(p), 8) == k_jr_t1);
    CHECK(half(patch_bytes(p), 12) == k_c_nop);
    CHECK(quad(patch_bytes(p), 14) == k_dest_near);
    CHECK(half(patch_bytes(p), 22) == k_c_nop);

    // Copies of 24 bytes, then AUIPC/JALR back through t1 from beyond JAL reach.
    REQUIRE(p.trampoline_size == 32);
    CHECK(jump_pair(tramp(p), 24, k_mid_tramp + 24) == target + 24);
    const auto back = back_maps(p);
    REQUIRE(back.size() == 7 + 2 + 2);
    CHECK(back[9].from == target + 4);
    CHECK(back[9].to == target);
    CHECK(back[10].from == target + 8);
    CHECK(back[10].to == target);
}

TEST_CASE("rv64 inline plan without a scratch register uses JAL x0", "[rv64]") {
    const auto a = analyze(jump_form::rel32, le(k_ret43), k_target, patch_site::any_address);

    SECTION("in reach") {
        const auto p = plan(a, k_dest_near, k_near_tramp);
        REQUIRE(p.patch_size == 4);
        CHECK(jal_target(patch_bytes(p), 0, k_target) == k_dest_near);
        REQUIRE(p.trampoline_size == 8);
        CHECK(word(tramp(p), 0) == k_li_a0);
        CHECK(jal_target(tramp(p), 4, k_near_tramp + 4) == k_target + 4);
        check_maps(back_maps(p), {{k_near_tramp, k_target}, {k_near_tramp + 4, k_target + 4}});
    }
    SECTION("destination out of JAL reach") {
        const auto p = rv64::plan(a, k_dest_mid, at(k_near_tramp));
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error().code == errc::ip_relative_out_of_range);
    }
    SECTION("trampoline out of JAL reach") {
        const auto p = rv64::plan(a, k_dest_near, at(k_mid_tramp));
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error().code == errc::ip_relative_out_of_range);
    }
}

TEST_CASE("rv64 inline plan keeps an AUIPC whose partner lies past the stolen range", "[rv64]") {
    SECTION("the partner addresses code after the range: rd is rebuilt exactly") {
        // nop; auipc a1, 0; lw a0, 28(a1); ret. rel32 steals the nop and the AUIPC.
        const auto a = analyze(jump_form::rel32, le({k_nop, k_auipc, k_lw_past, k_ret}));
        REQUIRE(a.insn_count == 2);
        CHECK(a.next.address == k_target + 8);
        CHECK(a.next.raw == k_lw_past);
        const auto p = plan(a, k_dest_near, k_mid_tramp);
        CHECK(rd_of(word(tramp(p), 4)) == k_a1);
        CHECK(pair_target(k_mid_tramp + 4, word(tramp(p), 4), word(tramp(p), 8)) == k_target + 4);
    }
    SECTION("the partner addresses the stolen range: refused") {
        // nop; auipc a1, 0; lw a0, -4(a1): the load reads the nop the patch replaces.
        const auto a = analyze(jump_form::rel32, le({k_nop, k_auipc, k_lw_back, k_ret}));
        const auto p = rv64::plan(a, k_dest_near, at(k_mid_tramp));
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error().code == errc::unsupported_instruction);
    }
}

TEST_CASE("rv64 inline plan errors", "[rv64]") {
    const auto a = analyze(jump_form::rel32, le(k_ret43));
    const auto err =
        [&](const inline_analysis &an, std::uintptr_t dest, alloc::allocation t) -> errc {
        const auto p = rv64::plan(an, dest, t);
        REQUIRE_FALSE(p.has_value());
        return p.error().code;
    };
    CHECK(err(a, 0, at(k_near_tramp)) == errc::invalid_argument);
    CHECK(err(a, k_dest_near, at(0)) == errc::invalid_argument);
    CHECK(err(a, k_dest_near, at(k_near_tramp + 1)) == errc::invalid_argument);
    CHECK(err(inline_analysis {}, k_dest_near, at(k_near_tramp)) == errc::invalid_argument);
    CHECK(err(a, k_dest_near, at(k_near_tramp, 11)) == errc::not_enough_space);
    CHECK(rv64::plan(a, k_dest_near, at(k_near_tramp, 12)).has_value());
}
#endif
