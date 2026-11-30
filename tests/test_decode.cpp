#include <cstddef>
#include <cstdint>

#include <initializer_list>
#include <span>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>

#include "decode/decoder.hpp"
#include "support/counting_heap.hpp"

namespace {
    using namespace shng::detail::decode;

    struct row {
        std::vector<std::uint8_t>  bytes;
        std::uintptr_t             address;
        std::uint8_t               length;
        shng::detail::decode::kind kind;
        std::uintptr_t             target;
        std::uint8_t               disp_offset;
        std::uint8_t               disp_size;
        std::uint8_t               imm_offset;
        std::uint8_t               imm_size;
        std::uint8_t               cond;
    };

    auto run(isa mode, std::initializer_list<row> rows) -> void {
        auto d = decoder::open(mode);
        REQUIRE(d.has_value());
        for (const auto &r : rows) {
            CAPTURE(r.bytes.front(), r.address);
            const auto i = d->decode(r.address, r.bytes);
            REQUIRE(i.has_value());
            CHECK(i->address == r.address);
            CHECK(i->length == r.length);
            CHECK(i->kind == r.kind);
            CHECK(i->target == r.target);
            CHECK(i->disp_offset == r.disp_offset);
            CHECK(i->disp_size == r.disp_size);
            CHECK(i->imm_offset == r.imm_offset);
            CHECK(i->imm_size == r.imm_size);
            CHECK(i->cond == r.cond);
            CHECK(i->regs == 0);
            for (std::size_t n = 0; n < i->length; ++n) {
                CHECK(i->bytes[n] == r.bytes[n]);
            }
        }
    }
} // namespace

TEST_CASE("decode x64") {
    run(isa::x86_64,
        {
            {{0xEB, 0x05}, 0x1000, 2, kind::rel_jump, 0x1007, 0, 0, 1, 1, 0},
            {{0xE9, 0x00, 0x01, 0x00, 0x00}, 0x1000, 5, kind::rel_jump, 0x1105, 0, 0, 1, 4, 0},
            {{0xE8, 0x10, 0x00, 0x00, 0x00}, 0x2000, 5, kind::rel_call, 0x2015, 0, 0, 1, 4, 0},
            {{0x74, 0x02}, 0x1000, 2, kind::cond_jump, 0x1004, 0, 0, 1, 1, 4},
            {{0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}, 0x1000, 6, kind::cond_jump, 0x1016, 0, 0, 2, 4, 5},
            {{0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00},
             0x1000,
             7,
             kind::pc_rel_mem,
             0x1017,
             3,
             4,
             0,
             0,
             0},
            {{0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}, 0x1000, 6, kind::pc_rel_mem, 0x1006, 2, 4, 0, 0, 0},
            {{0xFF, 0x15, 0x00, 0x01, 0x00, 0x00}, 0x1000, 6, kind::pc_rel_mem, 0x1106, 2, 4, 0, 0, 0},
            {{0xC3}, 0x1000, 1, kind::ret, 0, 0, 0, 0, 0, 0},
            {{0xC2, 0x08, 0x00}, 0x1000, 3, kind::ret, 0, 0, 0, 1, 2, 0},
            {{0xCB}, 0x1000, 1, kind::ret, 0, 0, 0, 0, 0, 0},
            {{0xE2, 0xFE}, 0x1000, 2, kind::loop_like, 0x1000, 0, 0, 1, 1, 0},
            {{0xE3, 0x02}, 0x1000, 2, kind::loop_like, 0x1004, 0, 0, 1, 1, 0},
            {{0xFF, 0xE0}, 0x1000, 2, kind::indirect_branch, 0, 0, 0, 0, 0, 0},
            {{0xFF, 0xD0}, 0x1000, 2, kind::indirect_branch, 0, 0, 0, 0, 0, 0},
            {{0xFF, 0x20}, 0x1000, 2, kind::indirect_branch, 0, 0, 0, 0, 0, 0},
            {{0x2E, 0x74, 0x02}, 0x1000, 3, kind::cond_jump, 0x1005, 0, 0, 2, 1, 4},
            {{0x3E, 0x0F, 0x85, 0x10, 0x00, 0x00, 0x00},
             0x1000,
             7,
             kind::cond_jump,
             0x1017,
             0,
             0,
             3,
             4,
             5},
            {{0x83, 0x3D, 0x10, 0x00, 0x00, 0x00, 0x05},
             0x1000,
             7,
             kind::pc_rel_mem,
             0x1017,
             2,
             4,
             6,
             1,
             0},
            {{0xC7, 0x05, 0x10, 0x00, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12},
             0x1000,
             10,
             kind::pc_rel_mem,
             0x101A,
             2,
             4,
             6,
             4,
             0},
            {{0xC7, 0xF8, 0x10, 0x00, 0x00, 0x00},
             0x1000,
             6,
             kind::unsupported,
             0x1016,
             0,
             0,
             2,
             4,
             0},
            {{0x67, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00},
             0x1000,
             7,
             kind::unsupported,
             0x1017,
             3,
             4,
             0,
             0,
             0},
            {{0x55}, 0x1000, 1, kind::plain, 0, 0, 0, 0, 0, 0},
            {{0x0F, 0x0B}, 0x1000, 2, kind::plain, 0, 0, 0, 0, 0, 0},
        });
}

#if defined(SHNG_ARCH_X64)
TEST_CASE("decode x64 high addresses keep full width") {
    run(isa::x86_64,
        {{{0xE9, 0x00, 0x01, 0x00, 0x00},
          0x7FFF'0000'1000,
          5,
          kind::rel_jump,
          0x7FFF'0000'1105,
          0,
          0,
          1,
          4,
          0},
         {{0x67, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00},
          0x7FFF'0000'1000,
          7,
          kind::unsupported,
          0x1017,
          3,
          4,
          0,
          0,
          0}});
}

#endif

TEST_CASE("decode errors") {
    auto d = decoder::open(isa::x86_64);
    REQUIRE(d.has_value());

    SECTION("invalid encoding") {
        const std::uint8_t bad[] = {0xFF, 0xFF};
        const auto         r     = d->decode(0x1000, bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x1000);
    }
    SECTION("truncated instruction") {
        const std::uint8_t cut[] = {0xE9, 0x00, 0x01};
        const auto         r     = d->decode(0x2000, cut);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x2000);
    }
    SECTION("empty input") {
        const auto r = d->decode(0x3000, {});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x3000);
    }
    SECTION("longer bytes than the instruction") {
        const std::uint8_t two[] = {0x55, 0x55};
        const auto         r     = d->decode(0x1000, two);
        REQUIRE(r.has_value());
        CHECK(r->length == 1);
    }
}

TEST_CASE("decoder is movable") {
    auto a = decoder::open(isa::x86_64);
    REQUIRE(a.has_value());
    auto               b      = std::move(*a);
    const std::uint8_t push[] = {0x55};
    CHECK(b.decode(0, push).has_value());
    auto c = decoder::open(isa::x86_32);
    REQUIRE(c.has_value());
    *c = std::move(b);
    CHECK(c->decode(0, push).has_value());
}

TEST_CASE("decode x86") {
    run(isa::x86_32,
        {
            {{0xE9, 0x00, 0x01, 0x00, 0x00}, 0x1000, 5, kind::rel_jump, 0x1105, 0, 0, 1, 4, 0},
            {{0xEB, 0x05}, 0x1000, 2, kind::rel_jump, 0x1007, 0, 0, 1, 1, 0},
            {{0x74, 0x02}, 0x1000, 2, kind::cond_jump, 0x1004, 0, 0, 1, 1, 4},
            {{0xC3}, 0x1000, 1, kind::ret, 0, 0, 0, 0, 0, 0},
            {{0x66, 0xE9, 0x00, 0x01}, 0x1000, 4, kind::rel_jump, 0x1104, 0, 0, 2, 2, 0},
            {{0xFF, 0x25, 0x78, 0x56, 0x34, 0x12}, 0x1000, 6, kind::indirect_branch, 0, 2, 4, 0, 0, 0},
            {{0xA1, 0x78, 0x56, 0x34, 0x12}, 0x1000, 5, kind::plain, 0, 1, 4, 0, 0, 0},
        });
}

TEST_CASE("decode marks where execution stops falling through", "[decode]") {
    struct flow_row {
        isa                       mode;
        std::vector<std::uint8_t> bytes;
        bool                      ends_flow;
    };
    const std::initializer_list<flow_row> rows {
        {isa::x86_64, {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}, true},
        {isa::x86_64, {0xFF, 0x15, 0x00, 0x00, 0x00, 0x00}, false},
        {isa::x86_64, {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00}, false},
        {isa::x86_64, {0xC3}, true},
        {isa::x86_64, {0xEB, 0x05}, true},
        {isa::x86_64, {0xE9, 0x00, 0x01, 0x00, 0x00}, true},
        {isa::x86_64, {0xE8, 0x10, 0x00, 0x00, 0x00}, false},
        {isa::x86_64, {0x74, 0x02}, false},
        {isa::x86_64, {0xFF, 0xE0}, true},
        {isa::x86_64, {0xFF, 0x20}, true},
        {isa::x86_64, {0x55}, false},
        {isa::x86_32, {0xFF, 0x25, 0x78, 0x56, 0x34, 0x12}, true},
        {isa::x86_32, {0xC3}, true},
        {isa::x86_32, {0x55}, false},
    };
    for (const auto &r : rows) {
        CAPTURE(r.mode == isa::x86_64, r.bytes.front(), r.bytes[1 % r.bytes.size()]);
        auto d = decoder::open(r.mode);
        REQUIRE(d.has_value());
        const auto i = d->decode(0x1000, r.bytes);
        REQUIRE(i.has_value());
        CHECK(i->ends_flow == r.ends_flow);
    }
}

TEST_CASE("native_isa matches the build", "[decode]") {
#if defined(SHNG_ARCH_X64)
    CHECK(native_isa() == isa::x86_64);
#elif defined(SHNG_ARCH_X86)
    CHECK(native_isa() == isa::x86_32);
#elif defined(SHNG_ARCH_RV64)
    CHECK(native_isa() == isa::rv64);
#elif defined(SHNG_ARCH_ARM32)
    CHECK(native_isa() == isa::arm);
#else
    CHECK(native_isa() == isa::aarch64);
#endif
}

TEST_CASE("decoder allocates through the installed heap", "[.isolated_decode]") {
    using shng::test::counting_heap;
    REQUIRE(shng::set_heap(counting_heap::make()).has_value());
    {
        auto d = decoder::open(isa::x86_64);
        REQUIRE(d.has_value());
        const std::uint8_t push[] = {0x55};
        REQUIRE(d->decode(0x1000, push).has_value());
        CHECK(counting_heap::allocations.load() > 0);
    }
    CHECK(counting_heap::allocations.load() == counting_heap::deallocations.load());
}

#ifdef SHNG_CAPSTONE_AARCH64
namespace {
    struct a64_row {
        std::uint32_t              word;
        std::uintptr_t             pc;
        shng::detail::decode::kind kind;
        std::uintptr_t             target;
        std::uint8_t               reg;
        std::uint8_t               cond;
        bool                       ends_flow;
        bool                       simd_literal;
    };

    auto a64_bytes(std::uint32_t w) -> std::vector<std::uint8_t> {
        return {static_cast<std::uint8_t>(w),
                static_cast<std::uint8_t>(w >> 8),
                static_cast<std::uint8_t>(w >> 16),
                static_cast<std::uint8_t>(w >> 24)};
    }
} // namespace

TEST_CASE("decode aarch64", "[decode]") {
    using enum shng::detail::decode::kind;
    const std::initializer_list<a64_row> rows {
        // word, pc, kind, target, reg, cond, ends_flow, simd_literal
        {0x1400'0002, 0x1000, rel_jump, 0x1008, 0, 0, true, false},
        {0x17FF'FFFF, 0x1000, rel_jump, 0x0FFC, 0, 0, true, false},
        {0x1600'0000, 0x1000'0000, rel_jump, 0x0800'0000, 0, 0, true, false},
        {0x9400'0004, 0x1000, rel_call, 0x1010, 0, 0, false, false},
        {0x5400'0041, 0x1000, cond_jump, 0x1008, 0, 1, false, false},
        {0x54FF'FFC0, 0x1000, cond_jump, 0x0FF8, 0, 0, false, false},
        {0x5400'004E, 0x1000, cond_jump, 0x1008, 0, 14, false, false},
        {0xB400'0043, 0x1000, cond_jump, 0x1008, 3, 0, false, false},
        {0x35FF'FFE5, 0x1000, cond_jump, 0x0FFC, 5, 0, false, false},
        {0x3600'0041, 0x1000, cond_jump, 0x1008, 1, 0, false, false},
        {0xB708'0042, 0x1000, cond_jump, 0x1008, 2, 0, false, false},
        {0x3687'FFE3, 0x1000, cond_jump, 0x0FFC, 3, 0, false, false},
        {0x1000'0080, 0x1000, pc_rel_addr, 0x1010, 0, 0, false, false},
        {0x7000'0087, 0x1000, pc_rel_addr, 0x1013, 7, 0, false, false},
        {0xB000'0001, 0x1234, pc_rel_addr, 0x2000, 1, 0, false, false},
        {0xF0FF'FFE2, 0x5800, pc_rel_addr, 0x4000, 2, 0, false, false},
        {0x5800'0040, 0x1000, pc_rel_load, 0x1008, 0, 0, false, false},
        {0x1800'0043, 0x1000, pc_rel_load, 0x1008, 3, 0, false, false},
        {0x9800'0024, 0x1000, pc_rel_load, 0x1004, 4, 0, false, false},
        {0x1C00'0041, 0x1000, pc_rel_load, 0x1008, 1, 0, false, true},
        {0x5C00'0041, 0x1000, pc_rel_load, 0x1008, 1, 0, false, true},
        {0x9C00'0042, 0x1000, pc_rel_load, 0x1008, 2, 0, false, true},
        {0xD800'0042, 0x1000, pc_rel_load, 0x1008, 2, 0, false, false},
        {0xD61F'0200, 0x1000, indirect_branch, 0, 0, 0, true, false},
        {0xD63F'0100, 0x1000, indirect_branch, 0, 0, 0, false, false},
        {0xD61F'083F, 0x1000, indirect_branch, 0, 0, 0, true, false},
        {0xD65F'03C0, 0x1000, ret, 0, 0, 0, true, false},
        {0xD65F'0BFF, 0x1000, ret, 0, 0, 0, true, false},
        {0xD71F'0841, 0x1000, indirect_branch, 0, 0, 0, true, false},
        {0xD73F'0841, 0x1000, indirect_branch, 0, 0, 0, false, false},
        {0xD65F'0FFF, 0x1000, ret, 0, 0, 0, true, false},
        {0xD65F'0BE3, 0x1000, ret, 0, 0, 0, true, false},
        {0xD65F'0FE3, 0x1000, ret, 0, 0, 0, true, false},
        {0xD65F'0BF0, 0x1000, ret, 0, 0, 0, true, false},
        {0x5500'011F, 0x1000, unsupported, 0x0FE0, 0, 0, true, false},
        {0x5520'011F, 0x1000, unsupported, 0x0FE0, 0, 0, true, false},
        {0xF380'021F, 0x1000, unsupported, 0x0FC0, 0, 0, false, false},
        {0xF3A0'021F, 0x1000, unsupported, 0x0FC0, 0, 0, false, false},
        {0xDAC1'A3FE, 0x1000, unsupported, 0, 0, 0, false, false},
        {0xDAC1'A7FE, 0x1000, unsupported, 0, 0, 0, false, false},
        {0xDAC1'907E, 0x1000, plain, 0, 0, 0, false, false},
        {0x5400'0050, 0x1000, cond_jump, 0x1008, 0, 0, false, false},
        {0x10FF'FF80, 0x1000, pc_rel_addr, 0x0FF0, 0, 0, false, false},
        {0xD503'201F, 0x1000, plain, 0, 0, 0, false, false},
        {0x9100'0400, 0x1000, plain, 0, 0, 0, false, false},
    };
    auto d = decoder::open(isa::aarch64);
    REQUIRE(d.has_value());
    for (const auto &r : rows) {
        CAPTURE(r.word, r.pc);
        const auto bytes = a64_bytes(r.word);
        const auto i     = d->decode(r.pc, bytes);
        REQUIRE(i.has_value());
        CHECK(i->address == r.pc);
        CHECK(i->length == 4);
        CHECK(i->raw == r.word);
        CHECK(i->kind == r.kind);
        CHECK(i->target == r.target);
        CHECK(i->reg == r.reg);
        CHECK(i->cond == r.cond);
        CHECK(i->ends_flow == r.ends_flow);
        CHECK(i->simd_literal == r.simd_literal);
        CHECK(i->regs == 0);
        for (std::size_t n = 0; n < 4; ++n) {
            CHECK(i->bytes[n] == bytes[n]);
        }
    }
}

#    if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
TEST_CASE("decode aarch64 high addresses keep full width", "[decode]") {
    auto d = decoder::open(isa::aarch64);
    REQUIRE(d.has_value());
    const auto b = a64_bytes(0x1400'0002);
    const auto i = d->decode(0x7FFF'0000'1000, b);
    REQUIRE(i.has_value());
    CHECK(i->target == 0x7FFF'0000'1008);
    const auto p = a64_bytes(0xB000'0001);
    const auto j = d->decode(0x7FFF'0000'1234, p);
    REQUIRE(j.has_value());
    CHECK(j->target == 0x7FFF'0000'2000);
}
#    endif

TEST_CASE("decode aarch64 errors", "[decode]") {
    auto d = decoder::open(isa::aarch64);
    REQUIRE(d.has_value());
    SECTION("unallocated word") {
        const auto b = a64_bytes(0xDC00'0000);
        const auto r = d->decode(0x1000, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x1000);
    }
    SECTION("truncated word") {
        const std::uint8_t cut[] = {0x1F, 0x20, 0x03};
        const auto         r     = d->decode(0x2000, cut);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
    }
    SECTION("empty input") {
        CHECK_FALSE(d->decode(0x3000, {}).has_value());
    }
    SECTION("FEAT_CMPBR compare and branch is never a plain instruction") {
        // CBGT w0, w1 / x0, x1 (register), CBBGT w0, w1 (byte) and CBGT w0, #1 (immediate),
        // each to pc + 4: a pc-relative imm9 that must not be copied as is.
        for (const std::uint32_t w : {0x7401'0020U, 0xF401'0020U, 0x7401'8020U, 0x7500'8020U}) {
            CAPTURE(w);
            const auto b = a64_bytes(w);
            const auto r = d->decode(0x4000, b);
            CHECK((!r.has_value() || r->kind == kind::unsupported));
        }
    }
}
#endif

#ifdef SHNG_CAPSTONE_RISCV
namespace {
    struct rv_row {
        std::uint32_t              raw;
        std::uint8_t               length;
        shng::detail::decode::kind kind;
        std::uintptr_t             target;
        std::uint8_t               reg;
        bool                       ends_flow;
        std::uint32_t              regs;
    };

    auto rv_bytes(std::uint32_t raw, std::uint8_t length) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> b;
        for (std::uint8_t n = 0; n < length; ++n) {
            b.push_back(static_cast<std::uint8_t>(raw >> (8U * n)));
        }
        return b;
    }

    constexpr auto x(std::initializer_list<unsigned> regs) -> std::uint32_t {
        std::uint32_t m = 0;
        for (const unsigned r : regs) {
            m |= 1U << r;
        }
        return m;
    }
} // namespace

TEST_CASE("decode rv64", "[decode]") {
    using enum shng::detail::decode::kind;
    constexpr std::uintptr_t pc = 0x10000;
    // Encodings from llvm-mc -triple=riscv64 -mattr=+c,+d,+a,+zba,+zbb,+zbs.
    const std::initializer_list<rv_row> rows {
        // raw, length, kind, target, reg, ends_flow, regs
        {0x1234'5317, 4, pc_rel_addr, pc + 0x1234'5000, 6, false, x({6})}, // auipc t1, 0x12345
        {0xFFFF'F517, 4, pc_rel_addr, pc - 0x1000, 10, false, x({10})},    // auipc a0, 0xfffff
        {0x0000'0017, 4, pc_rel_addr, pc, 0, false, x({0, 7})},            // auipc x0, 0 (lpad 0)
        {0x1234'5017, 4, pc_rel_addr, pc + 0x1234'5000, 0, false, x({0, 7})}, // lpad 0x12345
        {0x1000'006F, 4, rel_jump, pc + 0x100, 0, true, x({0})},              // jal x0, +0x100
        {0xFF1F'F0EF, 4, rel_call, pc - 0x10, 1, false, x({1})},              // jal ra, -0x10
        {0x7FF7'F2EF, 4, rel_call, pc + 0x7'FFFE, 5, false, x({5})},          // jal t0, +0x7fffe
        {0x00B5'0863, 4, cond_jump, pc + 0x10, 0, false, x({10, 11})},        // beq a0, a1
        {0xFE73'1CE3, 4, cond_jump, pc - 0x8, 0, false, x({6, 7})},           // bne t1, t2
        {0x7E94'4FE3, 4, cond_jump, pc + 0xFFE, 0, false, x({8, 9})},         // blt s0, s1
        {0x80D6'5063, 4, cond_jump, pc - 0x1000, 0, false, x({12, 13})},      // bge a2, a3
        {0x02F7'6063, 4, cond_jump, pc + 0x20, 0, false, x({14, 15})},        // bltu a4, a5
        {0x01DE'7263, 4, cond_jump, pc + 0x4, 0, false, x({28, 29})},         // bgeu t3, t4
        {0x0000'8067, 4, ret, 0, 0, true, x({0, 1})},                         // jalr x0, 0(ra)
        {0x0003'0067, 4, indirect_branch, 0, 0, true, x({0, 6})},             // jalr x0, 0(t1)
        {0x0087'80E7, 4, indirect_branch, 0, 1, false, x({1, 15})},           // jalr ra, 8(a5)
        {0x0040'8067, 4, indirect_branch, 0, 0, true, x({0, 1})},             // jalr x0, 4(ra)
        {0xA005, 2, rel_jump, pc + 0x20, 0, true, 0},                         // c.j +0x20
        {0xB001, 2, rel_jump, pc - 0x800, 0, true, 0},                        // c.j -0x800
        {0xC801, 2, cond_jump, pc + 0x10, 8, false, x({8})},                  // c.beqz s0
        {0xF381, 2, cond_jump, pc - 0x100, 15, false, x({15})},               // c.bnez a5
        {0x8082, 2, ret, 0, 0, true, x({0, 1})},                              // c.jr ra
        {0x8502, 2, indirect_branch, 0, 0, true, x({0, 10})},                 // c.jr a0
        {0x9302, 2, indirect_branch, 0, 1, false, x({0, 1, 6})},              // c.jalr t1
        {0x7139, 2, plain, 0, 0, false, x({2})},                              // c.addi16sp -64
        {0xE406, 2, plain, 0, 0, false, x({1, 2})},                           // c.sdsp ra, 8(sp)
        {0x0808, 2, plain, 0, 0, false, x({2, 8, 10})},                       // c.addi4spn a0
        {0x6402, 2, plain, 0, 0, false, x({2, 8})},                           // c.ldsp s0, 0(sp)
        {0x851A, 2, plain, 0, 0, false, x({6, 10})},                          // c.mv a0, t1
        {0x93F2, 2, plain, 0, 0, false, x({1, 7, 28})},                       // c.add t2, t3
        {0x424C, 2, plain, 0, 0, false, x({11, 12})},                         // c.lw a1, 4(a2)
        {0xE714, 2, plain, 0, 0, false, x({13, 14})},                         // c.sd a3, 8(a4)
        {0x8CFD, 2, plain, 0, 0, false, x({9, 15})},                          // c.and s1, a5
        {0x890D, 2, plain, 0, 0, false, x({10, 11})},                         // c.andi a0, 3
        {0x4F1D, 2, plain, 0, 0, false, x({30})},                             // c.li t5, 7
        {0x6F85, 2, plain, 0, 0, false, x({31})},                             // c.lui t6, 1
        {0x2505, 2, plain, 0, 0, false, x({10})},                             // c.addiw a0, 1
        {0x0E8E, 2, plain, 0, 0, false, x({29})},                             // c.slli t4, 3
        {0xA42A, 2, plain, 0, 0, false, x({2, 10})},                          // c.fsdsp fa0
        {0x0001, 2, plain, 0, 0, false, x({0})},                              // c.nop
        {0xFE01'0113, 4, plain, 0, 0, false, x({2})},                         // addi sp, sp, -32
        {0x0011'3C23, 4, plain, 0, 0, false, x({1, 2})},                      // sd ra, 24(sp)
        {0x0003'B303, 4, plain, 0, 0, false, x({6, 7})},                      // ld t1, 0(t2)
        {0x01EE'8E33, 4, plain, 0, 0, false, x({28, 29, 30})},                // add t3, t4, t5
        {0x32C5'F543, 4, plain, 0, 0, false, x({6, 10, 11, 12})},             // fmadd.d
        {0x0000'1FB7, 4, plain, 0, 0, false, x({31})},                        // lui t6, 1
        {0x003E'1373, 4, plain, 0, 0, false, x({6, 28})},                     // csrrw t1, fcsr, t3
        {0x01CE'B32F, 4, plain, 0, 0, false, x({6, 28, 29})},                 // amoadd.d
        {0x29E5'4E2F, 4, plain, 0, 0, false, x({10, 28, 29, 30, 31})}, // amocas.q t3, t5, (a0)
        {0x29E5'3E2F, 4, plain, 0, 0, false, x({10, 28, 30})},         // amocas.d t3, t5, (a0)
        {0x20B3'2533, 4, plain, 0, 0, false, x({6, 10, 11})},          // sh1add (Zba)
        {0x41EE'FE33, 4, plain, 0, 0, false, x({28, 29, 30})},         // andn (Zbb)
        {0x283F'1F93, 4, plain, 0, 0, false, x({30, 31})},             // bseti (Zbs)
        {0xD223'7553, 4, plain, 0, 0, false, x({2, 6, 10})},           // fcvt.d.l fa0, t1
        {0xE205'0E53, 4, plain, 0, 0, false, x({0, 10, 28})},          // fmv.x.d t3, fa0
        {0x0000'0073, 4, plain, 0, 0, false, x({0, 5, 10, 11, 12, 13, 14, 15, 16, 17})}, // ecall
        {0x0010'0073, 4, plain, 0, 0, false, x({0, 1})},                                 // ebreak
        {0x0000'0013, 4, plain, 0, 0, false, x({0})},                                    // nop
    };
    auto d = decoder::open(isa::rv64);
    REQUIRE(d.has_value());
    for (const auto &r : rows) {
        CAPTURE(r.raw);
        const auto bytes = rv_bytes(r.raw, r.length);
        const auto i     = d->decode(pc, bytes);
        REQUIRE(i.has_value());
        CHECK(i->address == pc);
        CHECK(i->length == r.length);
        CHECK(i->raw == r.raw);
        CHECK(i->kind == r.kind);
        CHECK(i->target == r.target);
        CHECK(i->reg == r.reg);
        CHECK(i->ends_flow == r.ends_flow);
        CHECK(i->regs == r.regs);
        CHECK(i->cond == 0);
        for (std::size_t n = 0; n < r.length; ++n) {
            CHECK(i->bytes[n] == bytes[n]);
        }
    }
}

TEST_CASE("decode rv64 compressed forms with implicit sp or ra", "[decode]") {
    auto d = decoder::open(isa::rv64);
    REQUIRE(d.has_value());
    // c.addi16sp sp, -64; c.sdsp ra, 8(sp); c.jalr t1.
    const std::uint8_t addi16sp[] = {0x39, 0x71};
    const std::uint8_t sdsp[]     = {0x06, 0xE4};
    const std::uint8_t jalr[]     = {0x02, 0x93};
    const auto         a          = d->decode(0x1000, addi16sp);
    const auto         s          = d->decode(0x1000, sdsp);
    const auto         j          = d->decode(0x1000, jalr);
    REQUIRE(a.has_value());
    REQUIRE(s.has_value());
    REQUIRE(j.has_value());
    CHECK(a->length == 2);
    CHECK((a->regs & x({2})) != 0);
    CHECK((s->regs & x({1, 2})) == x({1, 2}));
    CHECK((j->regs & x({1, 6})) == x({1, 6}));
}

#    if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
TEST_CASE("decode rv64 high addresses keep full width", "[decode]") {
    auto d = decoder::open(isa::rv64);
    REQUIRE(d.has_value());
    // auipc a0, 0x80000 reaches 2 GiB below pc; jal x0, -0x100000 is the most negative JAL.
    const std::uint8_t auipc[] = {0x17, 0x05, 0x00, 0x80};
    const std::uint8_t jal[]   = {0x6F, 0x00, 0x00, 0x80};
    const auto         a       = d->decode(0x7FFF'0000'0000, auipc);
    const auto         j       = d->decode(0x7FFF'0000'0000, jal);
    REQUIRE(a.has_value());
    REQUIRE(j.has_value());
    CHECK(a->target == 0x7FFE'8000'0000);
    CHECK(j->target == 0x7FFE'FFF0'0000);
}
#    endif

TEST_CASE("decode rv64 errors", "[decode]") {
    auto d = decoder::open(isa::rv64);
    REQUIRE(d.has_value());
    SECTION("reserved compressed encoding") {
        // c.addi4spn with a zero immediate is reserved.
        const std::uint8_t b[] = {0x04, 0x00};
        const auto         r   = d->decode(0x1000, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x1000);
    }
    SECTION("unallocated word") {
        const std::uint8_t b[] = {0xFF, 0xFF, 0xFF, 0xFF};
        const auto         r   = d->decode(0x1000, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
    }
    SECTION("first half of a 32-bit instruction") {
        // The full word is auipc t1, 0x12345; only the first two bytes are in bounds.
        const std::uint8_t word[] = {0x17, 0x53, 0x34, 0x12};
        const auto         r      = d->decode(0x2000, std::span {word}.first(2));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x2000);
    }
    SECTION("one byte") {
        const std::uint8_t b[] = {0x01};
        CHECK_FALSE(d->decode(0x3000, b).has_value());
    }
    SECTION("empty input") {
        CHECK_FALSE(d->decode(0x3000, {}).has_value());
    }
    SECTION("longer bytes than a compressed instruction") {
        const std::uint8_t b[] = {0x01, 0x00, 0x13, 0x00, 0x00, 0x00};
        const auto         r   = d->decode(0x1000, b);
        REQUIRE(r.has_value());
        CHECK(r->length == 2);
        CHECK(r->raw == 0x0001);
    }
}
#endif

TEST_CASE("isa_for follows the Thumb bit", "[decode]") {
    CHECK(isa_for(0x1000) == isa::arm);
    CHECK(isa_for(0x1001) == isa::thumb);
    CHECK(isa_for(0x1003) == isa::thumb);
    CHECK(isa_for(0x1002) == isa::arm);
}

#ifdef SHNG_CAPSTONE_ARM32
namespace {
    struct arm_row {
        std::uint32_t              raw;
        std::uint8_t               length;
        std::uintptr_t             pc;
        shng::detail::decode::kind kind;
        std::uintptr_t             target;
        std::uint8_t               reg;
        std::uint8_t               cond;
        bool                       ends_flow;
        bool                       simd_literal;
        std::uint8_t               literal_size;
        std::uint8_t               it_mask;
    };

    /// The instruction's bytes in memory order: the A32 word, or the T32 halfwords in order.
    auto arm_bytes(std::uint32_t raw, std::uint8_t length) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> b;
        for (std::uint8_t n = 0; n < length; ++n) {
            b.push_back(static_cast<std::uint8_t>(raw >> (8U * n)));
        }
        return b;
    }

    auto run_arm(isa mode, std::initializer_list<arm_row> rows) -> void {
        auto d = decoder::open(mode);
        REQUIRE(d.has_value());
        for (const auto &r : rows) {
            CAPTURE(r.raw, r.pc);
            const auto bytes = arm_bytes(r.raw, r.length);
            const auto i     = d->decode(r.pc, bytes);
            REQUIRE(i.has_value());
            CHECK(i->address == r.pc);
            CHECK(i->length == r.length);
            CHECK(i->raw == r.raw);
            CHECK(i->thumb == (mode == isa::thumb));
            CHECK(i->kind == r.kind);
            CHECK(i->target == r.target);
            CHECK(i->reg == r.reg);
            CHECK(i->cond == r.cond);
            CHECK(i->ends_flow == r.ends_flow);
            CHECK(i->simd_literal == r.simd_literal);
            CHECK(i->literal_size == r.literal_size);
            CHECK(i->it_mask == r.it_mask);
            CHECK(i->regs == 0);
            for (std::size_t n = 0; n < r.length; ++n) {
                CHECK(i->bytes[n] == bytes[n]);
            }
        }
    }
} // namespace

TEST_CASE("decode a32", "[decode]") {
    using enum shng::detail::decode::kind;
    constexpr std::uintptr_t pc = 0x1000; // reads as 0x1008
    // Encodings from llvm-mc -triple=armv7a-linux-gnueabihf -mattr=+vfp3,+neon (armv8.2a with
    // +fullfp16 for vldr.16).
    run_arm(isa::arm,
            {
                // raw, length, pc, kind, target, reg, cond, ends_flow, simd, literal_size, it_mask
                {0xEA00'0040, 4, pc, rel_jump, 0x1108, 0, 14, true, false, 0, 0},        // b
                {0x1AFF'FFFE, 4, pc, cond_jump, 0x1000, 0, 1, false, false, 0, 0},       // bne
                {0xEA00'0040, 4, 0xFFFF'FFF0, rel_jump, 0xF8, 0, 14, true, false, 0, 0}, // b, wraps
                {0xEB00'0010, 4, pc, rel_call, 0x1048, 0, 14, false, false, 0, 0},       // bl
                {0xCB00'0010, 4, pc, rel_call, 0x1048, 0, 12, false, false, 0, 0},       // blgt
                {0xFA00'0008, 4, pc, rel_call, 0x1029, 0, 14, false, false, 0, 0},       // blx imm
                {0xFB00'0008, 4, pc, rel_call, 0x102B, 0, 14, false, false, 0, 0},    // blx imm, H
                {0xE59F'0008, 4, pc, pc_rel_load, 0x1010, 0, 14, false, false, 4, 0}, // ldr r0
                {0xE51F'1004, 4, pc, pc_rel_load, 0x1004, 1, 14, false, false, 4, 0}, // ldr r1, -4
                {0xE51F'F004, 4, pc, pc_rel_load, 0x1004, 15, 14, true, false, 4, 0}, // ldr pc
                {0x159F'2010, 4, pc, pc_rel_load, 0x1018, 2, 1, false, false, 4, 0},  // ldrne r2
                {0xE5DF'3003, 4, pc, pc_rel_load, 0x100B, 3, 14, false, false, 1, 0}, // ldrb r3
                {0xE1DF'40B6, 4, pc, pc_rel_load, 0x100E, 4, 14, false, false, 2, 0}, // ldrh r4
                {0xE1DF'50D1, 4, pc, pc_rel_load, 0x1009, 5, 14, false, false, 1, 0}, // ldrsb r5
                {0xE15F'60F2, 4, pc, pc_rel_load, 0x1006, 6, 14, false, false, 2, 0}, // ldrsh r6
                {0xE1CF'00D8, 4, pc, pc_rel_load, 0x1010, 0, 14, false, false, 8, 0}, // ldrd r0
                {0xED9F'0B02, 4, pc, pc_rel_load, 0x1010, 0, 14, false, true, 8, 0},  // vldr d0
                {0xED5F'1A04, 4, pc, pc_rel_load, 0x0FF8, 3, 14, false, true, 4, 0},  // vldr s3
                {0xEDDF'1B01, 4, pc, pc_rel_load, 0x100C, 17, 14, false, true, 8, 0}, // vldr d17
                {0xED9F'0902, 4, pc, pc_rel_load, 0x100C, 0, 14, false, true, 2, 0},  // vldr.16
                {0xF5DF'F010, 4, pc, pc_rel_load, 0x1018, 0, 14, false, false, 0, 0}, // pld
                {0xF45F'F010, 4, pc, pc_rel_load, 0x0FF8, 0, 14, false, false, 0, 0}, // pli
                {0xF59F'F010, 4, pc, pc_rel_load, 0x1018, 0, 14, false, false, 0, 0}, // pldw (+mp)
                {0xE28F'0010, 4, pc, pc_rel_addr, 0x1018, 0, 14, false, false, 0, 0}, // adr r0
                {0xE24F'1010, 4, pc, pc_rel_addr, 0x0FF8, 1, 14, false, false, 0, 0}, // adr r1, -16
                {0xE28F'2B01, 4, pc, pc_rel_addr, 0x1408, 2, 14, false, false, 0, 0}, // add r2, pc
                {0xE24F'3004, 4, pc, pc_rel_addr, 0x1004, 3, 14, false, false, 0, 0}, // sub r3, pc
                {0xE28F'F004, 4, pc, pc_rel_addr, 0x100C, 15, 14, true, false, 0, 0}, // add pc, pc
                {0x128F'F004, 4, pc, pc_rel_addr, 0x100C, 15, 1, false, false, 0, 0}, // addne pc
                {0xE12F'FF1E, 4, pc, ret, 0, 0, 14, true, false, 0, 0},               // bx lr
                {0x112F'FF1E, 4, pc, ret, 0, 0, 1, false, false, 0, 0},               // bxne lr
                {0xE12F'FF13, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0},   // bx r3
                {0xE12F'FF33, 4, pc, indirect_branch, 0, 0, 14, false, false, 0, 0},  // blx r3
                {0xE8BD'8010, 4, pc, ret, 0, 0, 14, true, false, 0, 0},             // pop {r4, pc}
                {0xE8BD'8000, 4, pc, ret, 0, 0, 14, true, false, 0, 0},             // ldm sp!, {pc}
                {0xE49D'F004, 4, pc, ret, 0, 0, 14, true, false, 0, 0},             // pop {pc}
                {0xE890'8002, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // ldm r0
                {0xE1A0'F00E, 4, pc, ret, 0, 0, 14, true, false, 0, 0},             // mov pc, lr
                {0xE1A0'F002, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // mov pc, r2
                {0xE590'F004, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // ldr pc, [r0]
                {0xE790'F101, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // ldr pc,
                                                                                    // [r0,r1]
                {0xE25E'F004, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // subs pc, lr
                {0xE160'006E, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // eret
                {0xE08F'0001, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // add r0, pc, r1
                {0xE1A0'000F, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // mov r0, pc
                {0xE58D'F000, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // str pc, [sp]
                {0xE92D'8001, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // push {r0, pc}
                {0xE79F'0001, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // ldr r0, [pc, r1]
                {0xF42F'070F, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // vld1.8 [pc]
                {0xED9F'5E01, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0}, // ldc [pc, #4]
                {0xE08F'F000, 4, pc, unsupported, 0, 0, 14, true, false, 0, 0},  // add pc, pc, r0
                {0xE12F'FF1F, 4, pc, unsupported, 0, 0, 14, true, false, 0, 0},  // bx pc
                {0xE320'F000, 4, pc, plain, 0, 0, 14, false, false, 0, 0},       // nop
                {0xE081'0002, 4, pc, plain, 0, 0, 14, false, false, 0, 0},       // add r0, r1, r2
                {0xE92D'4010, 4, pc, plain, 0, 0, 14, false, false, 0, 0},       // push {r4, lr}
                {0xE591'0004, 4, pc, plain, 0, 0, 14, false, false, 0, 0},       // ldr r0, [r1, #4]
                {0xEF00'0000, 4, pc, plain, 0, 0, 14, false, false, 0, 0},       // svc #0
                {0x13A0'0001, 4, pc, plain, 0, 0, 1, false, false, 0, 0},        // movne r0, #1
            });
}

TEST_CASE("decode t32", "[decode]") {
    using enum shng::detail::decode::kind;
    // 2 mod 4: pc reads as 0x1006, Align(pc, 4) as 0x1004.
    constexpr std::uintptr_t pc = 0x1002;
    // Encodings from llvm-mc -triple=thumbv7a-linux-gnueabihf -mattr=+vfp3,+neon (armv8.2a with
    // +fullfp16 for vldr.16). raw holds the first halfword in bits 15:0.
    run_arm(isa::thumb,
            {
                // raw, length, pc, kind, target, reg, cond, ends_flow, simd, literal_size, it_mask
                {0xE008, 2, pc, rel_jump, 0x1016, 0, 14, true, false, 0, 0},           // b.n
                {0xE400, 2, pc, rel_jump, 0x0806, 0, 14, true, false, 0, 0},           // b.n -2048
                {0xD0FE, 2, pc, cond_jump, 0x1002, 0, 0, false, false, 0, 0},          // beq.n
                {0xD17F, 2, pc, cond_jump, 0x1104, 0, 1, false, false, 0, 0},          // bne.n
                {0xB800'F001, 4, pc, rel_jump, 0x2006, 0, 14, true, false, 0, 0},      // b.w
                {0x9000'F400, 4, pc, rel_jump, 0xFF00'1006, 0, 14, true, false, 0, 0}, // b.w, wraps
                {0x8080'F300, 4, pc, cond_jump, 0x1106, 0, 12, false, false, 0, 0},    // bgt.w
                {0x8000'F6C0, 4, pc, cond_jump, 0xFFF0'1006, 0, 11, false, false, 0, 0}, // blt.w
                {0xF800'F001, 4, pc, rel_call, 0x2007, 0, 14, false, false, 0, 0},       // bl
                {0xF800'F400, 4, pc, rel_call, 0xFFC0'1007, 0, 14, false, false, 0, 0},  // bl back
                {0xE800'F001, 4, pc, rel_call, 0x2004, 0, 14, false, false, 0, 0},       // blx imm
                {0xEFFC'F7FF, 4, pc, rel_call, 0x0FFC, 0, 14, false, false, 0, 0},       // blx -8
                {0xB140, 2, pc, cond_jump, 0x1016, 0, 14, false, false, 0, 0},           // cbz r0
                {0xBBFF, 2, pc, cond_jump, 0x1084, 7, 14, false, false, 0, 0},           // cbnz r7
                {0x4802, 2, pc, pc_rel_load, 0x100C, 0, 14, false, false, 4, 0},         // ldr r0
                {0x1004'F85F, 4, pc, pc_rel_load, 0x1000, 1, 14, false, false, 4, 0},    // ldr.w r1
                {0xF004'F85F, 4, pc, pc_rel_load, 0x1000, 15, 14, true, false, 4, 0},    // ldr.w pc
                {0x2003'F89F, 4, pc, pc_rel_load, 0x1007, 2, 14, false, false, 1, 0}, // ldrb.w r2
                {0x3006'F83F, 4, pc, pc_rel_load, 0x0FFE, 3, 14, false, false, 2, 0}, // ldrh.w r3
                {0x4001'F99F, 4, pc, pc_rel_load, 0x1005, 4, 14, false, false, 1, 0}, // ldrsb.w r4
                {0x5002'F9BF, 4, pc, pc_rel_load, 0x1006, 5, 14, false, false, 2, 0}, // ldrsh.w r5
                {0x0102'E9DF, 4, pc, pc_rel_load, 0x100C, 0, 14, false, false, 8, 0}, // ldrd r0, r1
                {0x2304'E95F, 4, pc, pc_rel_load, 0x0FF4, 2, 14, false, false, 8, 0}, // ldrd r2,
                                                                                      // -16
                {0x0B02'ED9F, 4, pc, pc_rel_load, 0x100C, 0, 14, false, true, 8, 0},  // vldr d0
                {0x2A03'ED5F, 4, pc, pc_rel_load, 0x0FF8, 5, 14, false, true, 4, 0},  // vldr s5
                {0x0902'ED9F, 4, pc, pc_rel_load, 0x1008, 0, 14, false, true, 2, 0},  // vldr.16
                {0xF010'F89F, 4, pc, pc_rel_load, 0x1014, 0, 14, false, false, 0, 0}, // pld
                {0xF010'F91F, 4, pc, pc_rel_load, 0x0FF4, 0, 14, false, false, 0, 0}, // pli
                {0xA004, 2, pc, pc_rel_addr, 0x1014, 0, 14, false, false, 0, 0},      // adr r0
                {0x0110'F2AF, 4, pc, pc_rel_addr, 0x0FF4, 1, 14, false, false, 0, 0}, // adr.w -16
                {0x1200'F20F, 4, pc, pc_rel_addr, 0x1104, 2, 14, false, false, 0, 0}, // adr.w r2
                {0xBF18, 2, pc, plain, 0, 0, 14, false, false, 0, 1},                 // it ne
                {0xBF04, 2, pc, plain, 0, 0, 14, false, false, 0, 2},                 // itt eq
                {0xBFC6, 2, pc, plain, 0, 0, 14, false, false, 0, 3},                 // itte gt
                {0xBF0B, 2, pc, plain, 0, 0, 14, false, false, 0, 4},                 // itete eq
                {0x4770, 2, pc, ret, 0, 0, 14, true, false, 0, 0},                    // bx lr
                {0x4718, 2, pc, indirect_branch, 0, 0, 14, true, false, 0, 0},        // bx r3
                {0x4798, 2, pc, indirect_branch, 0, 0, 14, false, false, 0, 0},       // blx r3
                {0xBD10, 2, pc, ret, 0, 0, 14, true, false, 0, 0},                    // pop {r4,pc}
                {0x8030'E8BD, 4, pc, ret, 0, 0, 14, true, false, 0, 0},               // pop.w
                {0xFB04'F85D, 4, pc, ret, 0, 0, 14, true, false, 0, 0},               // pop {pc}
                {0x8002'E890, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0},   // ldm.w r0
                {0x46F7, 2, pc, ret, 0, 0, 14, true, false, 0, 0},                    // mov pc, lr
                {0x4697, 2, pc, indirect_branch, 0, 0, 14, true, false, 0, 0},        // mov pc, r2
                {0xF004'F8D0, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0},   // ldr.w pc
                {0xF021'F850, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // ldr.w pc, rr
                {0xF001'E8D0, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // tbb [r0]
                {0x8F04'F3DE, 4, pc, indirect_branch, 0, 0, 14, true, false, 0, 0}, // subs pc, lr
                {0xF011'E8DF, 4, pc, unsupported, 0, 0, 14, true, false, 0, 0},     // tbh [pc]
                {0x4487, 2, pc, unsupported, 0, 0, 14, true, false, 0, 0},          // add pc, r0
                {0x4778, 2, pc, unsupported, 0, 0, 14, true, false, 0, 0},          // bx pc
                {0x4478, 2, pc, unsupported, 0, 0, 14, false, false, 0, 0},         // add r0, pc
                {0x4678, 2, pc, unsupported, 0, 0, 14, false, false, 0, 0},         // mov r0, pc
                {0x070F'F92F, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0},    // vld1.8 [pc]
                {0x5E01'ED9F, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0},    // ldc [pc]
                {0x0902'FD9F, 4, pc, unsupported, 0, 0, 14, false, false, 0, 0},    // ldc2 p9 [pc]
                {0xBF00, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // nop
                {0x1888, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // adds
                {0xB510, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // push
                {0x6848, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // ldr [r1]
                {0x0001'F04F, 4, pc, plain, 0, 0, 14, false, false, 0, 0},          // mov.w r0
                {0x2034'F241, 4, pc, plain, 0, 0, 14, false, false, 0, 0},          // movw r0
                {0xDF00, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // svc #0
                {0xDE00, 2, pc, plain, 0, 0, 14, false, false, 0, 0},               // udf #0
            });
}

TEST_CASE("decode t32 literal loads read Align(pc, 4)", "[decode]") {
    auto d = decoder::open(isa::thumb);
    REQUIRE(d.has_value());
    // ldr r0, [pc, #8]: both a 0 mod 4 and a 2 mod 4 address see the literal at 0x100C.
    const std::uint8_t ldr[] = {0x02, 0x48};
    const auto         a     = d->decode(0x1000, ldr);
    const auto         b     = d->decode(0x1002, ldr);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->target == 0x100C);
    CHECK(b->target == 0x100C);
    CHECK(b->length == 2);
}

TEST_CASE("decode arm32 errors", "[decode]") {
    SECTION("first half of a 32-bit T32 instruction") {
        auto d = decoder::open(isa::thumb);
        REQUIRE(d.has_value());
        // The full instruction is bl #0x1000; only its first halfword is in bounds.
        const std::uint8_t bl[] = {0x01, 0xF0, 0x00, 0xF8};
        const auto         r    = d->decode(0x2000, std::span {bl}.first(2));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
        CHECK(r.error().address == 0x2000);
    }
    SECTION("longer bytes than a 16-bit T32 instruction") {
        auto d = decoder::open(isa::thumb);
        REQUIRE(d.has_value());
        const std::uint8_t b[] = {0x70, 0x47, 0x01, 0xF0, 0x00, 0xF8};
        const auto         r   = d->decode(0x1000, b);
        REQUIRE(r.has_value());
        CHECK(r->length == 2);
        CHECK(r->raw == 0x4770);
    }
    SECTION("one byte of T32") {
        auto d = decoder::open(isa::thumb);
        REQUIRE(d.has_value());
        const std::uint8_t b[] = {0x70};
        CHECK_FALSE(d->decode(0x1000, b).has_value());
    }
    SECTION("truncated A32 word") {
        auto d = decoder::open(isa::arm);
        REQUIRE(d.has_value());
        const std::uint8_t b[] = {0x1E, 0xFF, 0x2F};
        const auto         r   = d->decode(0x1000, b);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_decode);
    }
    SECTION("empty input") {
        auto d = decoder::open(isa::arm);
        REQUIRE(d.has_value());
        CHECK_FALSE(d->decode(0x1000, {}).has_value());
    }
}
#endif
