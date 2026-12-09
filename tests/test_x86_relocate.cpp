#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <span>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/os.hpp>

#include "arch/x86/jumps.hpp"
#include "arch/x86/relocate.hpp"
#include "decode/decoder.hpp"
#include "support/code_buffer.hpp"

namespace {
    using namespace shng::detail;
    using decode::insn;
    using decode::kind;

    auto decode_all(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::vector<insn> {
        auto d = decode::decoder::open(decode::native_isa());
        REQUIRE(d.has_value());
        std::vector<insn> out;
        std::size_t       off = 0;
        while (off < bytes.size()) {
            const auto i = d->decode(address + off, bytes.subspan(off));
            REQUIRE(i.has_value());
            out.push_back(*i);
            off += i->length;
        }
        return out;
    }

    auto output(const x86::relocated &r, std::uintptr_t dest) -> std::vector<insn> {
        return decode_all(dest, std::span {r.code}.first(r.size));
    }

    auto bytes_of(const x86::relocated &r) -> std::vector<std::uint8_t> {
        return {r.code.begin(), r.code.begin() + static_cast<std::ptrdiff_t>(r.size)};
    }

#if defined(SHNG_ARCH_X64)
    auto read_u64(const x86::relocated &r, std::size_t off) -> std::uint64_t {
        std::uint64_t v = 0;
        std::memcpy(&v, r.code.data() + off, sizeof(v));
        return v;
    }

    auto le64(std::uint64_t v) -> std::array<std::uint8_t, 8> {
        std::array<std::uint8_t, 8> b {};
        std::memcpy(b.data(), &v, b.size());
        return b;
    }
#endif

    constexpr std::uintptr_t k_a = 0x1000'0000;
} // namespace

TEST_CASE("encode_short_jmp", "[x86]") {
    CHECK(x86::encode_short_jmp(-2) == std::array<std::uint8_t, 2> {0xEB, 0xFE});
    CHECK(x86::encode_short_jmp(0x7F) == std::array<std::uint8_t, 2> {0xEB, 0x7F});
}

TEST_CASE("encode_jmp_rel32", "[x86]") {
    auto fwd = x86::encode_jmp_rel32(0x1000, 0x2000);
    REQUIRE(fwd.has_value());
    CHECK(*fwd == std::array<std::uint8_t, 5> {0xE9, 0xFB, 0x0F, 0x00, 0x00});
    auto back = x86::encode_jmp_rel32(0x2000, 0x1000);
    REQUIRE(back.has_value());
    CHECK(*back == std::array<std::uint8_t, 5> {0xE9, 0xFB, 0xEF, 0xFF, 0xFF});
}

#if defined(SHNG_ARCH_X64)
TEST_CASE("fits_rel32 boundaries on x64", "[x86]") {
    constexpr std::uintptr_t from = 0x1'0000'0000;
    CHECK(x86::fits_rel32(from, from + 0x7FFF'FFFF));
    CHECK_FALSE(x86::fits_rel32(from, from + 0x8000'0000));
    CHECK(x86::fits_rel32(from, from - 0x8000'0000));
    CHECK_FALSE(x86::fits_rel32(from, from - 0x8000'0001));
}

TEST_CASE("encode_jmp_rel32 out of range on x64", "[x86]") {
    const auto r = x86::encode_jmp_rel32(0x1000, 0x1'0000'1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == shng::errc::ip_relative_out_of_range);
    CHECK(r.error().address == 0x1000);
}

TEST_CASE("encode_jmp_abs", "[x86]") {
    CHECK(x86::encode_jmp_abs(0x1122'3344'5566'7788) == std::array<std::uint8_t, 14> {0xFF,
                                                                                      0x25,
                                                                                      0x00,
                                                                                      0x00,
                                                                                      0x00,
                                                                                      0x00,
                                                                                      0x88,
                                                                                      0x77,
                                                                                      0x66,
                                                                                      0x55,
                                                                                      0x44,
                                                                                      0x33,
                                                                                      0x22,
                                                                                      0x11});
}
#else
TEST_CASE("rel32 always reaches on x86", "[x86]") {
    CHECK(x86::fits_rel32(0x10, 0xFFFF'FF00));
    CHECK(x86::fits_rel32(0xFFFF'FF00, 0x10));
    auto wrap = x86::encode_jmp_rel32(0xFFFF'FFF0, 0x10);
    REQUIRE(wrap.has_value());
    CHECK(*wrap == std::array<std::uint8_t, 5> {0xE9, 0x1B, 0x00, 0x00, 0x00});
}
#endif

TEST_CASE("short jmp widens to rel32", "[x86]") {
    const std::uint8_t in[] = {0xEB, 0x10};
    const auto         ins  = decode_all(k_a, in);
    const auto         r    = x86::relocate(ins, k_a + 0x1000);
    REQUIRE(r.has_value());
    const auto out = output(*r, k_a + 0x1000);
    REQUIRE(out.size() == 1);
    CHECK(out[0].bytes[0] == 0xE9);
    CHECK(out[0].kind == kind::rel_jump);
    CHECK(out[0].target == k_a + 0x12);
}

TEST_CASE("near jmp and call stay rel32 when reachable", "[x86]") {
    const std::uint8_t in[] = {0xE9, 0x00, 0x01, 0x00, 0x00, 0xE8, 0x00, 0xF0, 0xFF, 0xFF};
    const auto         ins  = decode_all(k_a, in);
    const auto         r    = x86::relocate(ins, k_a - 0x4000);
    REQUIRE(r.has_value());
    CHECK(r->size == 10);
    const auto out = output(*r, k_a - 0x4000);
    REQUIRE(out.size() == 2);
    CHECK(out[0].bytes[0] == 0xE9);
    CHECK(out[0].target == ins[0].target);
    CHECK(out[1].bytes[0] == 0xE8);
    CHECK(out[1].kind == kind::rel_call);
    CHECK(out[1].target == ins[1].target);
}

TEST_CASE("jcc short widens to near", "[x86]") {
    for (std::uint8_t cc = 0; cc < 16; ++cc) {
        CAPTURE(cc);
        const std::uint8_t in[] = {static_cast<std::uint8_t>(0x70 | cc), 0x10};
        const auto         ins  = decode_all(k_a, in);
        const auto         r    = x86::relocate(ins, k_a + 0x1000);
        REQUIRE(r.has_value());
        const auto out = output(*r, k_a + 0x1000);
        REQUIRE(out.size() == 1);
        CHECK(out[0].length == 6);
        CHECK(out[0].bytes[0] == 0x0F);
        CHECK(out[0].bytes[1] == (0x80 | cc));
        CHECK(out[0].kind == kind::cond_jump);
        CHECK(out[0].cond == cc);
        CHECK(out[0].target == k_a + 0x12);
    }
}

TEST_CASE("prefixed branches are re-encoded without prefixes", "[x86]") {
    // 2E/3E branch hints and F2 (bnd) carry no semantics the relocated copy needs.
    const std::uint8_t in[] = {0x3E, 0x74, 0x10, 0xF2, 0xE9, 0x00, 0x01, 0x00, 0x00};
    const auto         ins  = decode_all(k_a, in);
    const auto         r    = x86::relocate(ins, k_a + 0x1000);
    REQUIRE(r.has_value());
    const auto out = output(*r, k_a + 0x1000);
    REQUIRE(out.size() == 2);
    CHECK(out[0].bytes[0] == 0x0F);
    CHECK(out[0].target == ins[0].target);
    CHECK(out[1].bytes[0] == 0xE9);
    CHECK(out[1].target == ins[1].target);
}

TEST_CASE("plain instructions are copied byte for byte", "[x86]") {
    const std::uint8_t in[] = {0x55, 0x89, 0xE5, 0x83, 0xEC, 0x10, 0xC2, 0x08, 0x00};
    const auto         ins  = decode_all(k_a, in);
    const auto         r    = x86::relocate(ins, k_a + 0x1234);
    REQUIRE(r.has_value());
    CHECK(bytes_of(*r) == std::vector<std::uint8_t>(std::begin(in), std::end(in)));
}

TEST_CASE("internal branch into stolen range is retargeted", "[x86]") {
    constexpr std::uintptr_t dest = k_a + 0x1000;

    SECTION("forward jcc") {
        const std::uint8_t in[] = {0x74, 0x02, 0x90, 0x90, 0xC3};
        const auto         ins  = decode_all(k_a, in);
        const auto         r    = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 4);
        CHECK(out[0].kind == kind::cond_jump);
        CHECK(out[0].target == out[3].address);
        CHECK(out[3].bytes[0] == 0xC3);
    }
    SECTION("backward jmp to the first instruction") {
        const std::uint8_t in[] = {0x90, 0xEB, 0xFD};
        const auto         ins  = decode_all(k_a, in);
        REQUIRE(ins[1].target == k_a);
        const auto r = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 2);
        CHECK(out[1].bytes[0] == 0xE9);
        CHECK(out[1].target == dest);
    }
    SECTION("call to a later stolen instruction") {
        const std::uint8_t in[] = {0x90, 0xE8, 0x01, 0x00, 0x00, 0x00, 0x90, 0x90};
        const auto         ins  = decode_all(k_a, in);
        const auto         r    = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 4);
        CHECK(out[1].kind == kind::rel_call);
        CHECK(out[1].target == out[3].address);
    }
    SECTION("target exactly at the end stays external") {
        const std::uint8_t in[] = {0x74, 0x01, 0x90};
        const auto         ins  = decode_all(k_a, in);
        const auto         r    = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 2);
        CHECK(out[0].target == k_a + 3);
    }
}

TEST_CASE("call $+5 relocation", "[x86]") {
    constexpr std::uintptr_t dest = k_a + 0x1000;
    // call $+5; pop ebx, with the pop stolen and with the pop at end
    const std::uint8_t with_pop[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B};
    for (const auto bytes : {std::span<const std::uint8_t> {with_pop},
                             std::span<const std::uint8_t> {with_pop}.first(5)}) {
        CAPTURE(bytes.size());
        const auto ins = decode_all(k_a, bytes);
        const auto r   = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == ins.size());
#if defined(SHNG_ARCH_X64)
        CHECK(out[0].kind == kind::rel_call);
        CHECK(out[0].target == (ins.size() == 2 ? dest + 5 : k_a + 5));
#else
        CHECK(std::vector<std::uint8_t>(r->code.begin(), r->code.begin() + 5) ==
              std::vector<std::uint8_t> {0x68, 0x05, 0x00, 0x00, 0x10});
        CHECK(r->size == bytes.size());
#endif
    }
}

TEST_CASE("branch into the middle of a stolen instruction fails", "[x86]") {
    const std::uint8_t in[] = {0x90, 0xEB, 0x01, 0xB8, 0x00, 0x00, 0x00, 0x00};
    const auto         ins  = decode_all(k_a, in);
    REQUIRE(ins[1].target == k_a + 4);
    const auto r = x86::relocate(ins, k_a + 0x1000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == shng::errc::unsupported_instruction);
    CHECK(r.error().address == k_a + 1);
}

TEST_CASE("loop is rejected", "[x86]") {
    const std::uint8_t loop[]   = {0x90, 0xE2, 0xFE};
    const std::uint8_t jecxz[]  = {0xE3, 0x00};
    const std::uint8_t xbegin[] = {0xC7, 0xF8, 0x00, 0x00, 0x00, 0x00};
    for (const auto bytes : {std::span<const std::uint8_t> {loop},
                             std::span<const std::uint8_t> {jecxz},
                             std::span<const std::uint8_t> {xbegin}}) {
        CAPTURE(bytes[0]);
        const auto ins = decode_all(k_a, bytes);
        REQUIRE((ins.back().kind == kind::loop_like || ins.back().kind == kind::unsupported));
        const auto r = x86::relocate(ins, k_a + 0x1000);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::unsupported_instruction);
        CHECK(r.error().address == ins.back().address);
    }
}

TEST_CASE("ip maps cover every instruction start", "[x86]") {
    constexpr std::uintptr_t dest = k_a + 0x1000;
    const std::uint8_t       in[] = {0x55, 0x74, 0x02, 0x90, 0x90, 0xEB, 0x00, 0xC3};
    const auto               ins  = decode_all(k_a, in);
    const auto               r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    const auto out = output(*r, dest);
    REQUIRE(r->map_count == ins.size());
    REQUIRE(out.size() == ins.size());
    for (std::size_t i = 0; i < ins.size(); ++i) {
        CAPTURE(i);
        CHECK(r->maps[i].from == ins[i].address);
        CHECK(r->maps[i].to == out[i].address);
    }
}

TEST_CASE("back maps reverse the ip maps for single-instruction forms", "[x86]") {
    constexpr std::uintptr_t dest = k_a + 0x1000;
    const std::uint8_t       in[] = {0x55, 0x74, 0x02, 0x90, 0x90, 0xEB, 0x00, 0xC3};
    const auto               ins  = decode_all(k_a, in);
    const auto               r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    REQUIRE(r->back_count == r->map_count);
    for (std::size_t i = 0; i < r->map_count; ++i) {
        CAPTURE(i);
        CHECK(r->back_maps[i].from == r->maps[i].to);
        CHECK(r->back_maps[i].to == r->maps[i].from);
    }
}

TEST_CASE("relocate input limits", "[x86]") {
    SECTION("empty input") {
        const auto r = x86::relocate({}, k_a);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::invalid_argument);
    }
    SECTION("16 instructions fit") {
        const std::vector<std::uint8_t> nops(16, 0x90);
        const auto                      r = x86::relocate(decode_all(k_a, nops), k_a + 0x1000);
        REQUIRE(r.has_value());
        CHECK(r->size == 16);
        CHECK(r->map_count == 16);
    }
    SECTION("17 instructions do not") {
        const std::vector<std::uint8_t> nops(17, 0x90);
        const auto                      r = x86::relocate(decode_all(k_a, nops), k_a + 0x1000);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::not_enough_space);
    }
}

#if defined(SHNG_ARCH_X86)
TEST_CASE("66-prefixed branches are rejected", "[x86]") {
    // 66 E9 rel16, 66 E8 rel16, 66 0F 84 rel16, 66 EB rel8, 66 74 rel8, 3E 66 74 rel8
    const std::uint8_t jmp[]      = {0x90, 0x66, 0xE9, 0x00, 0x01};
    const std::uint8_t call[]     = {0x90, 0x66, 0xE8, 0x00, 0x02};
    const std::uint8_t jcc[]      = {0x90, 0x66, 0x0F, 0x84, 0x00, 0x03};
    const std::uint8_t jmp8[]     = {0x90, 0x66, 0xEB, 0x02};
    const std::uint8_t jcc8[]     = {0x90, 0x66, 0x74, 0x02};
    const std::uint8_t hint_jcc[] = {0x90, 0x3E, 0x66, 0x74, 0x02};
    for (const auto bytes : {std::span<const std::uint8_t> {jmp},
                             std::span<const std::uint8_t> {call},
                             std::span<const std::uint8_t> {jcc},
                             std::span<const std::uint8_t> {jmp8},
                             std::span<const std::uint8_t> {jcc8},
                             std::span<const std::uint8_t> {hint_jcc}}) {
        CAPTURE(bytes.size(), bytes[2]);
        const auto ins = decode_all(k_a, bytes);
        REQUIRE(ins.size() == 2);
        REQUIRE((ins[1].kind == kind::rel_jump || ins[1].kind == kind::rel_call ||
                 ins[1].kind == kind::cond_jump));
        const auto r = x86::relocate(ins, k_a + 0x2000);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::unsupported_instruction);
        CHECK(r.error().address == k_a + 1);
    }
}

TEST_CASE("x86 rel32 wraps instead of using absolute forms", "[x86]") {
    const std::uint8_t in[] = {0xE9, 0x00, 0x01, 0x00, 0x00, 0x74, 0x00};
    const auto         ins  = decode_all(0x10, in);
    const auto         r    = x86::relocate(ins, 0xF000'0000);
    REQUIRE(r.has_value());
    CHECK(r->size == 11);
    const auto out = output(*r, 0xF000'0000);
    REQUIRE(out.size() == 2);
    CHECK(out[0].target == 0x115);
    CHECK(out[1].target == 0x17);
}
#endif

#if defined(SHNG_ARCH_X64)
TEST_CASE("rip-relative displacement is rewritten", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    constexpr std::uintptr_t dest = a + 0x7000'0000;
    // mov rax, [rip+0x10]; mov dword [rip+0x10], 0x12345678; lock inc qword [rip-0x20]
    const std::uint8_t in[] = {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xC7, 0x05,
                               0x10, 0x00, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12, 0xF0,
                               0x48, 0xFF, 0x05, 0xE0, 0xFF, 0xFF, 0xFF};
    const auto         ins  = decode_all(a, in);
    REQUIRE(ins.size() == 3);
    const auto r = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    CHECK(r->size == sizeof(in));
    const auto out = output(*r, dest);
    REQUIRE(out.size() == 3);
    for (std::size_t i = 0; i < 3; ++i) {
        CAPTURE(i);
        CHECK(out[i].kind == kind::pc_rel_mem);
        CHECK(out[i].target == ins[i].target);
        CHECK(out[i].length == ins[i].length);
        for (std::size_t b = 0; b < ins[i].length; ++b) {
            if (b < ins[i].disp_offset || b >= ins[i].disp_offset + 4u) {
                CHECK(out[i].bytes[b] == ins[i].bytes[b]);
            }
        }
    }
}

TEST_CASE("rip-relative out of range fails", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    const std::uint8_t       in[] = {0x90, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00};
    const auto               ins  = decode_all(a, in);
    const auto               r    = x86::relocate(ins, ins[1].target + 0xC000'0000);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == shng::errc::ip_relative_out_of_range);
    CHECK(r.error().address == a + 1);
}

TEST_CASE("rip-relative reach boundary", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    const std::uint8_t       in[] = {0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00};
    const auto               ins  = decode_all(a, in);
    const auto               t    = ins[0].target;
    // new displacement = t - (dest + 7)
    CHECK(x86::relocate(ins, t - 7 - 0x7FFF'FFFF).has_value());
    CHECK_FALSE(x86::relocate(ins, t - 7 - 0x8000'0000).has_value());
    CHECK(x86::relocate(ins, t - 7 + 0x8000'0000).has_value());
    CHECK_FALSE(x86::relocate(ins, t - 7 + 0x8000'0001).has_value());
}

TEST_CASE("far jmp uses absolute form", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    const std::uint8_t       in[] = {0xE9, 0x00, 0x01, 0x00, 0x00};
    const auto               ins  = decode_all(a, in);
    const auto               dest = ins[0].target + 0xC000'0000;
    const auto               r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    REQUIRE(r->size == 14);
    const auto out = decode_all(dest, std::span {r->code}.first(6));
    REQUIRE(out.size() == 1);
    CHECK(out[0].bytes[0] == 0xFF);
    CHECK(out[0].bytes[1] == 0x25);
    CHECK(out[0].target == dest + 6);
    CHECK(read_u64(*r, 6) == ins[0].target);
}

TEST_CASE("far jmp reach boundary", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    const std::uint8_t       in[] = {0xEB, 0x10};
    const auto               ins  = decode_all(a, in);
    const auto               t    = ins[0].target;
    const auto               size = [&](std::uintptr_t dest) {
        const auto r = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        return r->size;
    };
    CHECK(size(t - 5 - 0x7FFF'FFFF) == 5);
    CHECK(size(t - 5 - 0x8000'0000) == 14);
    CHECK(size(t - 5 + 0x8000'0000) == 5);
    CHECK(size(t - 5 + 0x8000'0001) == 14);
}

TEST_CASE("far call uses absolute form", "[x86]") {
    constexpr std::uintptr_t a    = 0x7FF0'0000'0000;
    const std::uint8_t       in[] = {0xE8, 0x00, 0x01, 0x00, 0x00};
    const auto               ins  = decode_all(a, in);
    const auto               dest = ins[0].target - 0xC000'0000;
    const auto               r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    std::vector<std::uint8_t> expect = {0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08};
    for (const auto b : le64(ins[0].target)) {
        expect.push_back(b);
    }
    CHECK(bytes_of(*r) == expect);
    const auto out = decode_all(dest, std::span {r->code}.first(8));
    REQUIRE(out.size() == 2);
    CHECK(out[0].kind == kind::pc_rel_mem);
    CHECK(out[0].target == dest + 8);
    CHECK(out[1].kind == kind::rel_jump);
    CHECK(out[1].target == dest + 16);
}

TEST_CASE("far jcc uses inverted short jcc over absolute jmp", "[x86]") {
    constexpr std::uintptr_t a     = 0x7FF0'0000'0000;
    const std::uint8_t       in0[] = {0x74, 0x10};
    const std::uint8_t       in1[] = {0x0F, 0x8D, 0x00, 0x01, 0x00, 0x00};
    for (const auto bytes :
         {std::span<const std::uint8_t> {in0}, std::span<const std::uint8_t> {in1}}) {
        const auto ins  = decode_all(a, bytes);
        const auto dest = ins[0].target + 0xC000'0000;
        const auto r    = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        REQUIRE(r->size == 16);
        std::vector<std::uint8_t> expect = {static_cast<std::uint8_t>(0x70 | (ins[0].cond ^ 1)),
                                            0x0E,
                                            0xFF,
                                            0x25,
                                            0x00,
                                            0x00,
                                            0x00,
                                            0x00};
        for (const auto b : le64(ins[0].target)) {
            expect.push_back(b);
        }
        CHECK(bytes_of(*r) == expect);
        const auto out = decode_all(dest, std::span {r->code}.first(8));
        REQUIRE(out.size() == 2);
        CHECK(out[0].kind == kind::cond_jump);
        CHECK(out[0].cond == (ins[0].cond ^ 1));
        CHECK(out[0].target == dest + 16);
        CHECK(out[1].target == dest + 8);
    }
}

TEST_CASE("back maps cover every instruction boundary of far forms", "[x86]") {
    constexpr std::uintptr_t a = 0x7FF0'0000'0000;
    // jz far; call far; nop
    const std::uint8_t in[] =
        {0x0F, 0x84, 0x00, 0x00, 0x00, 0x10, 0xE8, 0x00, 0x00, 0x00, 0x10, 0x90};
    const auto ins  = decode_all(a, in);
    const auto dest = a + 0xC000'0000;
    const auto r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    REQUIRE(r->size == 16 + 16 + 1);
    const std::vector<std::pair<std::uintptr_t, std::uintptr_t>> expect {
        // Inverted jcc; a thread past it took the branch.
        {dest, ins[0].address},
        {dest + 2, ins[0].target},
        // call [rip+2]; past it the call has returned and resumes after the original call.
        {dest + 16, ins[1].address},
        {dest + 22, ins[1].address + ins[1].length},
        {dest + 32, ins[2].address},
    };
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> got;
    for (std::size_t i = 0; i < r->back_count; ++i) {
        got.emplace_back(r->back_maps[i].from, r->back_maps[i].to);
    }
    CHECK(got == expect);
}

TEST_CASE("far forms keep internal branches and ip maps consistent", "[x86]") {
    constexpr std::uintptr_t a = 0x7FF0'0000'0000;
    // jz far; jmp -> the nop; nop
    const std::uint8_t in[] = {0x0F, 0x84, 0x00, 0x00, 0x00, 0x10, 0xEB, 0x00, 0x90};
    const auto         ins  = decode_all(a, in);
    const auto         dest = a + 0xC000'0000;
    const auto         r    = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    REQUIRE(r->size == 16 + 5 + 1);
    REQUIRE(r->map_count == 3);
    CHECK(r->maps[0].to == dest);
    CHECK(r->maps[1].to == dest + 16);
    CHECK(r->maps[2].to == dest + 21);
    const auto jmp = decode_all(dest + 16, std::span {r->code}.subspan(16, 5));
    CHECK(jmp[0].target == dest + 21);
}

TEST_CASE("relocated output size limit", "[x86]") {
    constexpr std::uintptr_t  a = 0x7FF0'0000'0000;
    std::vector<std::uint8_t> in;
    for (int i = 0; i < 13; ++i) {
        for (const std::uint8_t b :
             std::to_array<std::uint8_t>({0x0F, 0x84, 0x00, 0x00, 0x00, 0x10})) {
            in.push_back(b);
        }
    }
    const auto all  = decode_all(a, in);
    const auto dest = a + 0xC000'0000;
    SECTION("12 far jcc fill k_max_reloc exactly") {
        const auto r = x86::relocate(std::span {all}.first(12), dest);
        REQUIRE(r.has_value());
        CHECK(r->size == x86::k_max_reloc);
    }
    SECTION("13 overflow") {
        const auto r = x86::relocate(all, dest);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::not_enough_space);
    }
}
#endif

namespace {
    /// Copies `code` into a fresh executable buffer at offset 0, relocates its first
    /// `stolen` instructions to offset 0x100, overwrites the originals with int3 and
    /// calls the copy, which jumps back after the stolen range. `base_out` receives the buffer
    /// address.
    auto run_relocated(std::span<const std::uint8_t> code,
                       std::size_t                   stolen,
                       std::uintptr_t               *base_out = nullptr) -> int {
        std::vector<std::uint8_t> image(0x200, 0xCC);
        std::memcpy(image.data(), code.data(), code.size());
        auto buf = shng::test::make_code(image);
        REQUIRE(buf.address() != 0);
        if (base_out != nullptr) {
            *base_out = buf.address();
        }
        auto d = decode::decoder::open(decode::native_isa());
        REQUIRE(d.has_value());
        std::vector<insn> ins;
        std::size_t       end = 0;
        while (ins.size() < stolen) {
            const auto i = d->decode(buf.address() + end, code.subspan(end));
            REQUIRE(i.has_value());
            ins.push_back(*i);
            end += i->length;
        }
        const auto dest = buf.address() + 0x100;
        const auto r    = x86::relocate(ins, dest);
        REQUIRE(r.has_value());
        auto *base = reinterpret_cast<std::uint8_t *>(buf.address());
        std::memcpy(base + 0x100, r->code.data(), r->size);
        const auto back = x86::encode_jmp_rel32(dest + r->size, buf.address() + end);
        REQUIRE(back.has_value());
        std::memcpy(base + 0x100 + r->size, back->data(), back->size());
        std::memset(base, 0xCC, end);
        shng::os::flush_icache(buf.address(), image.size());
        return reinterpret_cast<int (*)()>(dest)();
    }
} // namespace

TEST_CASE("relocated code executes", "[x86]") {
    SECTION("jmp out of the stolen range") {
        // mov eax, 1; jmp +5; mov eax, 2; ret
        const std::uint8_t code[] =
            {0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x05, 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
        CHECK(run_relocated(code, 2) == 1);
    }
    SECTION("internal jcc taken") {
        // xor eax, eax; jz +2; inc eax; ret
        const std::uint8_t code[] = {0x31, 0xC0, 0x74, 0x02, 0xFF, 0xC0, 0xC3};
        CHECK(run_relocated(code, 4) == 0);
    }
    SECTION("internal jcc not taken") {
        // xor eax, eax; inc eax; jz +2; inc eax; ret
        const std::uint8_t code[] = {0x31, 0xC0, 0xFF, 0xC0, 0x74, 0x02, 0xFF, 0xC0, 0xC3};
        CHECK(run_relocated(code, 5) == 2);
    }
    SECTION("call out of the stolen range") {
        // call +2; ret; int3; mov eax, 7; ret
        const std::uint8_t code[] =
            {0xE8, 0x02, 0x00, 0x00, 0x00, 0xC3, 0xCC, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
        CHECK(run_relocated(code, 2) == 7);
    }
    SECTION("call $+5; pop ebx") {
        // push ebx; call $+5; pop ebx; mov eax, ebx; pop ebx; ret
        const std::uint8_t code[] =
            {0x53, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B, 0x89, 0xD8, 0x5B, 0xC3};
        for (const std::size_t stolen : {std::size_t {6}, std::size_t {3}, std::size_t {2}}) {
            CAPTURE(stolen);
            std::uintptr_t base = 0;
            const auto     got  = static_cast<std::uint32_t>(run_relocated(code, stolen, &base));
#if defined(SHNG_ARCH_X64)
            CHECK(got == static_cast<std::uint32_t>(base + 0x100 + 6));
#else
            CHECK(got == static_cast<std::uint32_t>(base + 6));
#endif
        }
    }
#if defined(SHNG_ARCH_X64)
    SECTION("rip-relative load") {
        // mov eax, [rip+0x10]; ret; ...; dd 0x1234 at offset 0x16
        std::array<std::uint8_t, 0x1A> code {};
        code.fill(0xCC);
        const std::uint8_t head[] = {0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xC3};
        std::memcpy(code.data(), head, sizeof(head));
        const std::uint32_t value = 0x1234;
        std::memcpy(code.data() + 0x16, &value, sizeof(value));
        CHECK(run_relocated(code, 2) == 0x1234);
    }
#endif
}

namespace {
    struct thunk_call {
        shng::test::code_buffer buf;
        insn                    call;
    };

    /// Buffer with `call +0x40` at offset 0 and `thunk` at offset 0x40.
    auto make_thunk_call(std::span<const std::uint8_t> thunk) -> thunk_call {
        std::vector<std::uint8_t> image(0x200, 0xCC);
        const std::uint8_t        call[] = {0xE8, 0x3B, 0x00, 0x00, 0x00, 0xC3};
        std::memcpy(image.data(), call, sizeof(call));
        std::memcpy(image.data() + 0x40, thunk.data(), thunk.size());
        thunk_call out {.buf = shng::test::make_code(image), .call = {}};
        REQUIRE(out.buf.address() != 0);
        const auto ins = decode_all(out.buf.address(), std::span {image}.first(5));
        REQUIRE(ins.size() == 1);
        REQUIRE(ins[0].target == out.buf.address() + 0x40);
        out.call = ins[0];
        return out;
    }
} // namespace

TEST_CASE("get_pc_thunk calls become a mov of the original return address", "[x86]") {
    const std::uint8_t ebx[] = {0x8B, 0x1C, 0x24, 0xC3};
    const std::uint8_t eax[] = {0x8B, 0x04, 0x24, 0xC3};
    for (const auto &[thunk, op] : {std::pair {std::span<const std::uint8_t> {ebx}, 0xBB},
                                    std::pair {std::span<const std::uint8_t> {eax}, 0xB8}}) {
        CAPTURE(op);
        const auto t    = make_thunk_call(thunk);
        const auto dest = t.buf.address() + 0x100;
        const auto r    = x86::relocate(std::span {&t.call, 1}, dest);
        REQUIRE(r.has_value());
#if defined(SHNG_ARCH_X86)
        const auto ret = static_cast<std::uint32_t>(t.buf.address() + 5);
        CHECK(bytes_of(*r) == std::vector<std::uint8_t> {static_cast<std::uint8_t>(op),
                                                         static_cast<std::uint8_t>(ret),
                                                         static_cast<std::uint8_t>(ret >> 8),
                                                         static_cast<std::uint8_t>(ret >> 16),
                                                         static_cast<std::uint8_t>(ret >> 24)});
#else
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 1);
        CHECK(out[0].kind == kind::rel_call);
        CHECK(out[0].target == t.call.target);
#endif
    }
}

TEST_CASE("get_pc_thunk relocation executes", "[x86]") {
    // call thunk; ret, with the thunk mov eax, [esp]; ret
    const std::uint8_t thunk[] = {0x8B, 0x04, 0x24, 0xC3};
    const auto         t       = make_thunk_call(thunk);
    const auto         dest    = t.buf.address() + 0x100;
    auto               ins     = decode_all(
        t.buf.address(),
        std::span<const std::uint8_t> {reinterpret_cast<const std::uint8_t *>(t.buf.address()), 6});
    REQUIRE(ins.size() == 2);
    const auto r = x86::relocate(ins, dest);
    REQUIRE(r.has_value());
    auto *base = reinterpret_cast<std::uint8_t *>(t.buf.address());
    std::memcpy(base + 0x100, r->code.data(), r->size);
    std::memset(base, 0xCC, 6);
    shng::os::flush_icache(t.buf.address(), 0x200);
    const auto got = static_cast<std::uint32_t>(reinterpret_cast<int (*)()>(dest)());
#if defined(SHNG_ARCH_X86)
    CHECK(got == static_cast<std::uint32_t>(t.buf.address() + 5));
#else
    CHECK(got == static_cast<std::uint32_t>(dest + 5));
#endif
}

TEST_CASE("calls to anything but a get_pc_thunk stay calls", "[x86]") {
    // no ret; mov esp, [esp]; mov ebx, [esp+4]; push ebp
    const std::uint8_t no_ret[]   = {0x8B, 0x1C, 0x24, 0x90};
    const std::uint8_t esp[]      = {0x8B, 0x24, 0x24, 0xC3};
    const std::uint8_t disp8[]    = {0x8B, 0x5C, 0x24, 0x04, 0xC3};
    const std::uint8_t prologue[] = {0x55, 0x89, 0xE5};
    for (const auto thunk : {std::span<const std::uint8_t> {no_ret},
                             std::span<const std::uint8_t> {esp},
                             std::span<const std::uint8_t> {disp8},
                             std::span<const std::uint8_t> {prologue}}) {
        CAPTURE(thunk[1]);
        const auto t    = make_thunk_call(thunk);
        const auto dest = t.buf.address() + 0x100;
        const auto r    = x86::relocate(std::span {&t.call, 1}, dest);
        REQUIRE(r.has_value());
        const auto out = output(*r, dest);
        REQUIRE(out.size() == 1);
        CHECK(out[0].kind == kind::rel_call);
        CHECK(out[0].target == t.call.target);
    }
}
