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

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("native_isa matches the build", "[decode]") {
#    if defined(SHNG_ARCH_X64)
    CHECK(native_isa() == isa::x86_64);
#    else
    CHECK(native_isa() == isa::x86_32);
#    endif
}
#endif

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
