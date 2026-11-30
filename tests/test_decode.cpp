#include <cstddef>
#include <cstdint>

#include <initializer_list>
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
