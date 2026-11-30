// The RV64 encoders and relocator are pure computation; these run on every host whose Capstone
// carries the RISC-V module. Inputs are decoded through the RV64 decoder. The output is decoded
// again and run, next to the original, on a small interpreter of the address and control-flow
// instructions the relocator emits, so each case checks behaviour and not just bytes. The
// encoder cases compare against words assembled by clang (`--target=riscv64-linux-gnu
// -march=rv64gc`).
#include <catch2/catch_test_macros.hpp>

#ifdef SHNG_CAPSTONE_RISCV
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <initializer_list>
#    include <span>
#    include <utility>
#    include <vector>

#    include <safetyhook-ng/error.hpp>

#    include "arch/rv64/jumps.hpp"
#    include "arch/rv64/relocate.hpp"
#    include "decode/decoder.hpp"

namespace {
    using namespace shng::detail;
    using decode::insn;
    using decode::kind;

    // Every address but k_beyond fits 32 bits, so most cases also run on an x86_32 host.
    constexpr std::uintptr_t k_src = 0x1000'0000;
    // Inside the 12-bit branch field from k_src.
    constexpr std::uintptr_t k_near = k_src + 0x100;
    // 512 KiB away: outside the branch field, inside JAL reach.
    constexpr std::uintptr_t k_mid = k_src + 0x8'0000;
    // 1 GiB away: outside JAL reach, inside AUIPC reach.
    constexpr std::uintptr_t k_far = k_src + 0x4000'0000;
#    if UINTPTR_MAX > 0xFFFF'FFFFU
#        define SHNG_TEST_BEYOND_2G 1
    // 6 GiB away, 8-aligned: beyond AUIPC reach. Only a 64-bit host can name it.
    constexpr std::uintptr_t k_beyond = 0x1'8000'0000;
#    endif

    constexpr std::uint8_t k_ra = 1;
    constexpr std::uint8_t k_t0 = 5;
    constexpr std::uint8_t k_t1 = 6;
    constexpr std::uint8_t k_a0 = 10;
    constexpr std::uint8_t k_a1 = 11;
    constexpr std::uint8_t k_s2 = 18;
    constexpr std::uint8_t k_t3 = 28;
    constexpr std::uint8_t k_t4 = 29;

    // Reference encodings, assembled by clang.
    constexpr std::uint32_t k_c_nop       = 0x0001U;
    constexpr std::uint32_t k_nop         = 0x0000'0013U;
    constexpr std::uint32_t k_auipc_a0    = 0x1234'5517U; // auipc a0, 0x12345
    constexpr std::uint32_t k_auipc_a0_m1 = 0xFFFF'F517U; // auipc a0, 0xfffff
    constexpr std::uint32_t k_auipc_a0_0  = 0x0000'0517U; // auipc a0, 0
    constexpr std::uint32_t k_auipc_x0    = 0x1234'5017U; // auipc zero, 0x12345
    constexpr std::uint32_t k_addi_a0_16  = 0x0105'0513U; // addi a0, a0, 0x10
    constexpr std::uint32_t k_beq_800     = 0x00B5'00E3U; // beq a0, a1, .+0x800
    constexpr std::uint32_t k_jal_ra_800  = 0x0010'00EFU; // jal ra, .+0x800
    constexpr std::uint32_t k_jal_t0_800  = 0x0010'02EFU; // jal t0, .+0x800
    constexpr std::uint32_t k_j_800       = 0x0010'006FU; // jal zero, .+0x800
    constexpr std::uint32_t k_c_beqz_40   = 0xC121U;      // c.beqz a0, .+0x40
    constexpr std::uint32_t k_c_bnez_m40  = 0xF161U;      // c.bnez a0, .-0x40
    constexpr std::uint32_t k_c_j_100     = 0xA201U;      // c.j .+0x100

    constexpr auto bit(std::uint8_t r) -> std::uint32_t {
        return 1U << r;
    }

    auto le_bytes(std::initializer_list<std::uint32_t> words) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t w : words) {
            // Low bits 11 mark a 32-bit instruction; anything else is a compressed halfword.
            const std::size_t n = (w & 3U) == 3U ? 4 : 2;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(w >> (8 * b)));
            }
        }
        return out;
    }

    auto open_decoder() -> decode::decoder {
        auto d = decode::decoder::open(decode::isa::rv64);
        REQUIRE(d.has_value());
        return std::move(*d);
    }

    auto decode_at(std::span<const std::uint8_t> code, std::size_t off, std::uintptr_t pc) -> insn {
        const auto d = open_decoder();
        auto       i = d.decode(pc, code.subspan(off));
        REQUIRE(i.has_value());
        return *i;
    }

    /// `words` laid out from `at` and decoded one by one.
    auto decode_words(std::uintptr_t at, std::initializer_list<std::uint32_t> words)
        -> std::vector<insn> {
        const auto        code = le_bytes(words);
        std::vector<insn> out;
        for (std::size_t off = 0; off < code.size();) {
            out.push_back(decode_at(code, off, at + off));
            off += out.back().length;
        }
        return out;
    }

    auto relocate_words(std::uintptr_t                       dest,
                        std::initializer_list<std::uint32_t> words,
                        std::uint8_t                         scratch = k_t1,
                        const insn                          *next    = nullptr) -> rv64::relocated {
        const auto in = decode_words(k_src, words);
        auto       r  = rv64::relocate(in, next, dest, scratch);
        REQUIRE(r.has_value());
        return *r;
    }

    auto relocate_error(std::uintptr_t                       dest,
                        std::initializer_list<std::uint32_t> words,
                        std::uint8_t                         scratch,
                        const insn                          *next = nullptr) -> shng::error {
        const auto in = decode_words(k_src, words);
        auto       r  = rv64::relocate(in, next, dest, scratch);
        REQUIRE_FALSE(r.has_value());
        return r.error();
    }

    auto code_of(const rv64::relocated &r) -> std::span<const std::uint8_t> {
        return std::span {r.code}.first(r.size);
    }

    auto half(std::span<const std::uint8_t> code, std::size_t off) -> std::uint32_t {
        REQUIRE(off + 2 <= code.size());
        return code[off] | (static_cast<std::uint32_t>(code[off + 1]) << 8);
    }

    auto word(const rv64::relocated &r, std::size_t off) -> std::uint32_t {
        const auto code = code_of(r);
        REQUIRE(off + 4 <= code.size());
        return half(code, off) | (half(code, off + 2) << 16);
    }

    [[maybe_unused]] auto quad(const rv64::relocated &r, std::size_t off) -> std::uint64_t {
        return word(r, off) | (static_cast<std::uint64_t>(word(r, off + 4)) << 32);
    }

    auto out_insn(const rv64::relocated &r, std::uintptr_t dest, std::size_t off) -> insn {
        return decode_at(code_of(r), off, dest + off);
    }

    struct machine {
        std::array<std::uint64_t, 32> x {};
        std::uint64_t                 pc {};
        /// Registers written, x0 excepted.
        std::uint32_t written {};
        std::size_t   steps {};
    };

    /// Every register holds a distinct value, a0 and a1 those given.
    auto start(std::uint64_t pc, std::uint64_t a0 = 0, std::uint64_t a1 = 0) -> machine {
        machine m {};
        for (std::size_t n = 1; n < m.x.size(); ++n) {
            m.x.at(n) = 0x5A5A'0000U + n;
        }
        m.x.at(k_a0) = a0;
        m.x.at(k_a1) = a1;
        m.pc         = pc;
        return m;
    }

    auto sext12(std::uint32_t w) -> std::int64_t {
        return static_cast<std::int32_t>(w) >> 20;
    }

    /// Runs `code`, placed at `base`, from m.pc until control leaves it. AUIPC, ADDI, LD, JAL,
    /// JALR and the conditional branches are interpreted, with targets from the decoder; LD must
    /// be 8-aligned and read inside `code`. Any other instruction only advances pc and counts as
    /// writing every register it names.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto run(std::span<const std::uint8_t> code, std::uintptr_t base, machine &m) -> void {
        const auto d = open_decoder();
        for (int step = 0; step < 64; ++step) {
            if (m.pc < base || m.pc >= base + code.size()) {
                return;
            }
            const auto off = static_cast<std::size_t>(m.pc - base);
            auto       got = d.decode(static_cast<std::uintptr_t>(m.pc), code.subspan(off));
            REQUIRE(got.has_value());
            const insn         &i    = *got;
            const std::uint32_t w    = i.raw;
            const std::uint64_t next = m.pc + i.length;
            const std::uint32_t rd   = (w >> 7) & 0x1FU;
            const std::uint32_t rs1  = (w >> 15) & 0x1FU;
            const std::uint32_t rs2  = (w >> 20) & 0x1FU;
            const std::uint32_t f3   = (w >> 12) & 7U;
            const auto          set  = [&m](std::uint32_t r, std::uint64_t v) -> void {
                if (r != 0) {
                    m.x.at(r) = v;
                    m.written |= 1U << r;
                }
            };
            ++m.steps;
            switch (i.kind) {
                case kind::pc_rel_addr:
                    set(i.reg, i.target);
                    m.pc = next;
                    break;
                case kind::rel_jump:
                case kind::rel_call:
                    set(i.reg, next);
                    m.pc = i.target;
                    break;
                case kind::cond_jump: {
                    std::uint64_t a  = 0;
                    std::uint64_t b  = 0;
                    std::uint32_t op = f3;
                    if (i.length == 2) {
                        a  = m.x.at(i.reg);
                        op = ((w >> 13) & 7U) == 6 ? 0 : 1;
                    } else {
                        a = m.x.at(rs1);
                        b = m.x.at(rs2);
                    }
                    const auto sa    = static_cast<std::int64_t>(a);
                    const auto sb    = static_cast<std::int64_t>(b);
                    bool       taken = false;
                    switch (op) {
                        case 0:
                            taken = a == b;
                            break;
                        case 1:
                            taken = a != b;
                            break;
                        case 4:
                            taken = sa < sb;
                            break;
                        case 5:
                            taken = sa >= sb;
                            break;
                        case 6:
                            taken = a < b;
                            break;
                        case 7:
                            taken = a >= b;
                            break;
                        default:
                            FAIL("bad branch funct3");
                    }
                    m.pc = taken ? static_cast<std::uint64_t>(i.target) : next;
                    break;
                }
                case kind::ret:
                case kind::indirect_branch:
                    if (i.length == 2) {
                        const std::uint64_t to = m.x.at(rd);
                        if (i.reg != 0) {
                            set(k_ra, next);
                        }
                        m.pc = to;
                    } else {
                        const std::uint64_t to =
                            (m.x.at(rs1) + static_cast<std::uint64_t>(sext12(w))) & ~1ULL;
                        set(rd, next);
                        m.pc = to;
                    }
                    break;
                default:
                    if (i.length == 4 && (w & 0x7FU) == 0x13U && f3 == 0) {
                        set(rd, m.x.at(rs1) + static_cast<std::uint64_t>(sext12(w)));
                    } else if (i.length == 4 && (w & 0x7FU) == 0x03U && f3 == 3) {
                        const std::uint64_t at =
                            m.x.at(rs1) + static_cast<std::uint64_t>(sext12(w));
                        CAPTURE(at);
                        REQUIRE(at % 8 == 0);
                        REQUIRE(at >= base);
                        REQUIRE(at + 8 <= base + code.size());
                        std::uint64_t v = 0;
                        for (std::size_t n = 0; n < 8; ++n) {
                            v |= static_cast<std::uint64_t>(
                                     code[static_cast<std::size_t>(at - base) + n])
                                 << (8 * n);
                        }
                        set(rd, v);
                    } else {
                        m.written |= i.regs & ~1U;
                    }
                    m.pc = next;
                    break;
            }
        }
        FAIL("control never left the code");
    }

    /// Runs the original `words` at k_src.
    auto run_original(std::initializer_list<std::uint32_t> words, machine m) -> machine {
        const auto code = le_bytes(words);
        run(code, k_src, m);
        return m;
    }

    auto run_relocated(const rv64::relocated &r, std::uintptr_t dest, machine m) -> machine {
        run(code_of(r), dest, m);
        return m;
    }

    auto check_back(const rv64::relocated &r, const std::vector<shng::threads::ip_map> &expected)
        -> void {
        REQUIRE(r.back_count == expected.size());
        std::size_t n = 0;
        for (const shng::threads::ip_map &m : expected) {
            CAPTURE(n);
            CHECK(r.back_maps.at(n).from == m.from);
            CHECK(r.back_maps.at(n).to == m.to);
            ++n;
        }
    }

    auto check_maps(const rv64::relocated &r, const std::vector<shng::threads::ip_map> &expected)
        -> void {
        REQUIRE(r.map_count == expected.size());
        std::size_t n = 0;
        for (const shng::threads::ip_map &m : expected) {
            CAPTURE(n);
            CHECK(r.maps.at(n).from == m.from);
            CHECK(r.maps.at(n).to == m.to);
            ++n;
        }
    }

    /// The low 20 bits of a 32-bit word: opcode, rd, funct3 and rs1 of an I-type.
    constexpr auto i_head(std::uint32_t w) -> std::uint32_t {
        return w & 0xF'FFFFU;
    }
} // namespace

TEST_CASE("rv64 fits", "[rv64]") {
    CHECK(rv64::fits_jal(k_src, k_src + 0xF'FFFE));
    CHECK_FALSE(rv64::fits_jal(k_src, k_src + 0x10'0000));
    CHECK(rv64::fits_jal(k_src, k_src - 0x10'0000));
    CHECK_FALSE(rv64::fits_jal(k_src, k_src - 0x10'0002));
    CHECK_FALSE(rv64::fits_jal(k_src, k_src + 1));

    CHECK(rv64::fits_branch(k_src, k_src + 0xFFE));
    CHECK_FALSE(rv64::fits_branch(k_src, k_src + 0x1000));
    CHECK(rv64::fits_branch(k_src, k_src - 0x1000));
    CHECK_FALSE(rv64::fits_branch(k_src, k_src - 0x1002));
    CHECK_FALSE(rv64::fits_branch(k_src, k_src + 3));

    // AUIPC reaches [-2 GiB, 2 GiB - 4 KiB]; the low part adds [-2 KiB, 2 KiB).
    CHECK(rv64::fits_pcrel32(k_src, k_src + 0x7FFF'F7FFU));
    CHECK_FALSE(rv64::fits_pcrel32(k_src, k_src + 0x7FFF'F800U));
    CHECK(rv64::fits_pcrel32(k_src + 0x8000'0000U, k_src));
#    ifdef SHNG_TEST_BEYOND_2G
    CHECK(rv64::fits_pcrel32(k_beyond, k_beyond - 0x8000'0800U));
    CHECK_FALSE(rv64::fits_pcrel32(k_beyond, k_beyond - 0x8000'0801U));
    CHECK_FALSE(rv64::fits_pcrel32(k_src, k_beyond));
#    endif
}

TEST_CASE("rv64 encoders match the assembler", "[rv64]") {
    CHECK(rv64::k_nop == k_nop);
    CHECK(rv64::k_c_nop == k_c_nop);

    CHECK(rv64::encode_jal(k_src, k_src + 0xF'FFFE, 0) == 0x7FFF'F06FU);
    CHECK(rv64::encode_jal(k_src, k_src - 0x10'0000, k_ra) == 0x8000'00EFU);
    CHECK(rv64::encode_jal(k_src, k_src + 0x7F2, k_t0) == 0x7F20'02EFU);
    const auto far = rv64::encode_jal(k_src, k_src + 0x10'0000, 0);
    REQUIRE_FALSE(far.has_value());
    CHECK(far.error().code == shng::errc::ip_relative_out_of_range);

    CHECK(rv64::encode_auipc_jalr(k_src, k_src + 0x1234'5000U - 0x123, k_t1, 0) ==
          std::array<std::uint32_t, 2> {0x1234'5317U, 0xEDD3'0067U});
    CHECK(rv64::encode_auipc_jalr(k_src, k_src - 0x1000 + 0x7FF, k_ra, k_ra) ==
          std::array<std::uint32_t, 2> {0xFFFF'F097U, 0x7FF0'80E7U});
    // A low part of 0x800 rounds the high part up.
    CHECK(rv64::encode_auipc_jalr(k_src, k_src + 0x800, k_t1, 0) ==
          std::array<std::uint32_t, 2> {0x0000'1317U, 0x8003'0067U});

    CHECK(rv64::split_pcrel(0x800).hi20 == 1);
    CHECK(rv64::split_pcrel(0x800).lo12 == -0x800);
    CHECK(rv64::split_pcrel(-1).hi20 == 0);
    CHECK(rv64::split_pcrel(-1).lo12 == -1);
}

TEST_CASE("rv64 encode_abs_jump keeps the literal 8-aligned", "[rv64]") {
    constexpr std::uintptr_t to = 0x8765'4320U;
    struct shape {
        std::uintptr_t             at;
        std::uint8_t               reg;
        std::size_t                size;
        std::vector<std::uint32_t> head; // AUIPC, LD, JALR, then the pad, by halfword count
    };
    const std::vector<shape> shapes {
        // auipc t1, 0; ld t1, 16(t1); jalr zero, 0(t1); nop
        {.at   = k_src,
         .reg  = k_t1,
         .size = 24,
         .head = {0x0000'0317U, 0x0103'3303U, 0x0003'0067U, k_nop}},
        // ld t1, 12(t1), no pad
        {.at   = k_src + 4,
         .reg  = k_t1,
         .size = 20,
         .head = {0x0000'0317U, 0x00C3'3303U, 0x0003'0067U}},
        // ld t1, 14(t1); c.nop
        {.at   = k_src + 2,
         .reg  = k_t1,
         .size = 22,
         .head = {0x0000'0317U, 0x00E3'3303U, 0x0003'0067U, k_c_nop}},
        // ld t1, 18(t1); nop; c.nop
        {.at   = k_src + 6,
         .reg  = k_t1,
         .size = 26,
         .head = {0x0000'0317U, 0x0123'3303U, 0x0003'0067U, k_nop, k_c_nop}},
        // auipc t3, 0; ld t3, 16(t3); jalr zero, 0(t3); nop
        {.at   = k_src,
         .reg  = k_t3,
         .size = 24,
         .head = {0x0000'0E17U, 0x010E'3E03U, 0x000E'0067U, k_nop}},
    };
    for (const shape &s : shapes) {
        CAPTURE(s.at, s.reg);
        const rv64::abs_jump j = rv64::encode_abs_jump(s.at, s.reg, to);
        REQUIRE(j.size == s.size);
        CHECK(rv64::abs_jump_size(s.at) == s.size);
        const std::span<const std::uint8_t> code {j.bytes.data(), j.size};
        std::size_t                         off = 0;
        for (const std::uint32_t w : s.head) {
            CAPTURE(off);
            if ((w & 3U) == 3U) {
                CHECK((half(code, off) | (half(code, off + 2) << 16)) == w);
                off += 4;
            } else {
                CHECK(half(code, off) == w);
                off += 2;
            }
        }
        REQUIRE(off == s.size - 8);
        CHECK((s.at + off) % 8 == 0);
        std::uint64_t lit = 0;
        for (std::size_t n = 0; n < 8; ++n) {
            lit |= static_cast<std::uint64_t>(code[off + n]) << (8 * n);
        }
        CHECK(lit == to);

        machine m = start(s.at);
        run(code, s.at, m);
        CHECK(m.pc == to);
        CHECK(m.written == bit(s.reg));
    }
}

TEST_CASE("rv64 AUIPC near is rebuilt as AUIPC+ADDI", "[rv64]") {
    // A dest whose low 12 bits make the low part negative, too.
    for (const std::uintptr_t dest : {k_far, k_far + 0x902, std::uintptr_t {0x0800'0000}}) {
        for (const std::uint32_t w : {k_auipc_a0, k_auipc_a0_m1}) {
            CAPTURE(dest, w);
            const auto r = relocate_words(dest, {w}, 0);
            REQUIRE(r.size == 8);
            const insn au = out_insn(r, dest, 0);
            CHECK(au.kind == kind::pc_rel_addr);
            CHECK(au.reg == k_a0);
            // addi a0, a0, lo
            CHECK(i_head(word(r, 4)) == 0x0005'0513U);

            const machine orig = run_original({w}, start(k_src));
            const machine copy = run_relocated(r, dest, start(dest));
            CHECK(copy.x.at(k_a0) == orig.x.at(k_a0));
            CHECK(copy.written == bit(k_a0));
            CHECK(copy.pc == dest + 8);
        }
    }
    // The %pcrel_lo partner is not pc-relative and is copied.
    const auto r = relocate_words(k_far, {k_auipc_a0, k_addi_a0_16});
    REQUIRE(r.size == 12);
    CHECK(word(r, 8) == k_addi_a0_16);
    const machine orig = run_original({k_auipc_a0, k_addi_a0_16}, start(k_src));
    const machine copy = run_relocated(r, k_far, start(k_far));
    CHECK(copy.x.at(k_a0) == orig.x.at(k_a0));
    CHECK(copy.x.at(k_a0) == k_src + 0x1234'5000U + 0x10);
}

#    ifdef SHNG_TEST_BEYOND_2G
TEST_CASE("rv64 AUIPC far uses an 8-aligned literal", "[rv64]") {
    // k C.NOPs put the AUIPC at offset 2k, covering every alignment mod 8.
    struct shape {
        std::size_t prefix;
        std::size_t size;
        std::size_t literal;
    };
    for (const shape s : {shape {.prefix = 0, .size = 24, .literal = 16},
                          shape {.prefix = 1, .size = 24, .literal = 16},
                          shape {.prefix = 2, .size = 24, .literal = 16},
                          shape {.prefix = 3, .size = 32, .literal = 24}}) {
        CAPTURE(s.prefix);
        std::vector<insn> in;
        for (std::size_t n = 0; n < s.prefix; ++n) {
            in.push_back(decode_words(k_src + (2 * n), {k_c_nop}).front());
        }
        const std::uintptr_t at = k_src + (2 * s.prefix);
        in.push_back(decode_words(at, {k_auipc_a0}).front());
        auto got = rv64::relocate(in, nullptr, k_beyond, k_t1);
        REQUIRE(got.has_value());
        const rv64::relocated &r = *got;
        REQUIRE(r.size == s.size);

        const std::size_t base = 2 * s.prefix;
        const insn        au   = out_insn(r, k_beyond, base);
        CHECK(au.kind == kind::pc_rel_addr);
        CHECK(au.reg == k_a0);
        CHECK(au.target == k_beyond + base);
        // ld a0, literal(a0)
        CHECK(i_head(word(r, base + 4)) == 0x0005'3503U);
        const insn j = out_insn(r, k_beyond, base + 8);
        CHECK(j.kind == kind::rel_jump);
        CHECK(j.target == k_beyond + s.size);
        CHECK((k_beyond + s.literal) % 8 == 0);
        CHECK(quad(r, s.literal) == at + 0x1234'5000U);

        machine m = start(k_beyond);
        run(code_of(r), k_beyond, m);
        CHECK(m.x.at(k_a0) == at + 0x1234'5000U);
        CHECK(m.written == bit(k_a0));
        CHECK(m.pc == k_beyond + s.size);
        check_back(r, [&] {
            std::vector<shng::threads::ip_map> b;
            for (std::size_t n = 0; n < s.prefix; ++n) {
                b.push_back({.from = k_beyond + (2 * n), .to = k_src + (2 * n)});
            }
            for (std::size_t n = 0; n < 3; ++n) {
                b.push_back({.from = k_beyond + base + (4 * n), .to = at});
            }
            return b;
        }());
    }
}
#    endif

TEST_CASE("rv64 AUIPC x0 is copied", "[rv64]") {
    const auto r = relocate_words(k_far, {k_auipc_x0}, 0);
    REQUIRE(r.size == 4);
    CHECK(word(r, 0) == k_auipc_x0);
}

TEST_CASE("rv64 JAL ra far keeps the return path through ra only", "[rv64]") {
    for (const std::uint8_t scratch : {std::uint8_t {0}, k_t1}) {
        for (const auto &[w, rd] :
             {std::pair {k_jal_ra_800, k_ra}, std::pair {k_jal_t0_800, k_t0}}) {
            CAPTURE(scratch, rd);
            // Within JAL reach the call stays direct.
            const auto near = relocate_words(k_mid, {w}, scratch);
            REQUIRE(near.size == 4);
            CHECK(out_insn(near, k_mid, 0).kind == kind::rel_call);
            CHECK(out_insn(near, k_mid, 0).target == k_src + 0x800);

            const auto r = relocate_words(k_far, {w}, scratch);
            REQUIRE(r.size == 8);
            const insn au = out_insn(r, k_far, 0);
            CHECK(au.kind == kind::pc_rel_addr);
            CHECK(au.reg == rd);
            // jalr rd, lo(rd)
            CHECK(i_head(word(r, 4)) ==
                  ((std::uint32_t {rd} << 15) | (std::uint32_t {rd} << 7) | 0x67U));
            const machine m = run_relocated(r, k_far, start(k_far));
            CHECK(m.pc == k_src + 0x800);
            CHECK(m.x.at(rd) == k_far + 8);
            CHECK(m.written == bit(rd));
            check_back(r, {{.from = k_far, .to = k_src}, {.from = k_far + 4, .to = k_src}});
        }
    }
#    ifdef SHNG_TEST_BEYOND_2G
    for (const auto &[w, rd] : {std::pair {k_jal_ra_800, k_ra}, std::pair {k_jal_t0_800, k_t0}}) {
        CAPTURE(rd);
        const auto r = relocate_words(k_beyond, {w}, 0);
        // AUIPC, LD, JALR, JAL, literal at 16.
        REQUIRE(r.size == 24);
        CHECK(quad(r, 16) == k_src + 0x800);
        machine m = run_relocated(r, k_beyond, start(k_beyond));
        CHECK(m.pc == k_src + 0x800);
        CHECK(m.x.at(rd) == k_beyond + 12);
        CHECK(m.written == bit(rd));
        // The callee returns to the JAL over the literal.
        m.pc = m.x.at(rd);
        m    = run_relocated(r, k_beyond, m);
        CHECK(m.pc == k_beyond + 24);
        CHECK(m.written == bit(rd));
        check_back(r,
                   {{.from = k_beyond, .to = k_src},
                    {.from = k_beyond + 4, .to = k_src},
                    {.from = k_beyond + 8, .to = k_src},
                    {.from = k_beyond + 12, .to = k_src + 4}});
    }
    // At an offset 2 mod 8 the literal is padded to the next 8-byte boundary.
    const auto in = std::vector<insn> {decode_words(k_src, {k_c_nop}).front(),
                                       decode_words(k_src + 2, {k_jal_ra_800}).front()};
    auto       r  = rv64::relocate(in, nullptr, k_beyond, 0);
    REQUIRE(r.has_value());
    REQUIRE(r->size == 2 + 24 + 6);
    CHECK(quad(*r, 24) == k_src + 2 + 0x800);
    const machine m = run_relocated(*r, k_beyond, start(k_beyond));
    CHECK(m.pc == k_src + 2 + 0x800);
    CHECK(m.x.at(k_ra) == k_beyond + 14);
#    endif
}

TEST_CASE("rv64 JAL x0 far uses the scratch register", "[rv64]") {
    for (const auto &[w, to] :
         {std::pair {k_j_800, k_src + 0x800}, std::pair {k_c_j_100, k_src + 0x100}}) {
        CAPTURE(w);
        const auto near = relocate_words(k_mid, {w}, 0);
        REQUIRE(near.size == 4);
        CHECK(out_insn(near, k_mid, 0).kind == kind::rel_jump);
        CHECK(out_insn(near, k_mid, 0).target == to);

        for (const std::uint8_t scratch : {k_t1, k_t3}) {
            CAPTURE(scratch);
            const auto r = relocate_words(k_far, {w}, scratch);
            REQUIRE(r.size == 8);
            CHECK(out_insn(r, k_far, 0).reg == scratch);
            CHECK(out_insn(r, k_far, 4).kind == kind::indirect_branch);
            const machine m = run_relocated(r, k_far, start(k_far));
            CHECK(m.pc == to);
            CHECK(m.written == bit(scratch));
            check_back(r, {{.from = k_far, .to = k_src}, {.from = k_far + 4, .to = k_src}});
        }

        const shng::error e = relocate_error(k_far, {w}, 0);
        CHECK(e.code == shng::errc::ip_relative_out_of_range);
        CHECK(e.address == k_src);

#    ifdef SHNG_TEST_BEYOND_2G
        const auto           r = relocate_words(k_beyond, {w}, k_t1);
        const rv64::abs_jump j = rv64::encode_abs_jump(k_beyond, k_t1, to);
        REQUIRE(r.size == j.size);
        for (std::size_t n = 0; n < j.size; ++n) {
            CHECK(r.code.at(n) == j.bytes.at(n));
        }
        const machine m = run_relocated(r, k_beyond, start(k_beyond));
        CHECK(m.pc == to);
        CHECK(m.written == bit(k_t1));
        check_back(r,
                   {{.from = k_beyond, .to = k_src},
                    {.from = k_beyond + 4, .to = k_src},
                    {.from = k_beyond + 8, .to = k_src}});
        CHECK(relocate_error(k_beyond, {w}, 0).code == shng::errc::ip_relative_out_of_range);
#    endif
    }
}

namespace {
    /// Runs the original branch and its relocation for several a0/a1 pairs: both must leave to
    /// the same place (fall-through to the end of each), and the copy may write only `clobber`
    /// and only on the taken path. Both outcomes must occur.
    auto check_branch_equivalent(std::uint32_t          w,
                                 const rv64::relocated &r,
                                 std::uintptr_t         dest,
                                 std::uint32_t          clobber) -> void {
        const std::size_t len   = (w & 3U) == 3U ? 4 : 2;
        bool              taken = false;
        bool              fell  = false;
        constexpr std::array<std::pair<std::uint64_t, std::uint64_t>, 6> pairs {{
            {1, 1},
            {1, 2},
            {2, 1},
            {~0ULL, 1},
            {1, ~0ULL},
            {0, 0},
        }};
        for (const auto &[a0, a1] : pairs) {
            CAPTURE(a0, a1);
            const machine orig = run_original({w}, start(k_src, a0, a1));
            const machine copy = run_relocated(r, dest, start(dest, a0, a1));
            if (orig.pc == k_src + len) {
                fell = true;
                CHECK(copy.pc == dest + r.size);
                CHECK(copy.written == 0);
            } else {
                taken = true;
                CHECK(copy.pc == orig.pc);
                CHECK((copy.written & ~clobber) == 0);
            }
        }
        CHECK(taken);
        CHECK(fell);
    }

    constexpr auto with_funct3(std::uint32_t w, std::uint32_t f3) -> std::uint32_t {
        return (w & ~0x7000U) | (f3 << 12);
    }
} // namespace

TEST_CASE("rv64 branch far uses inverted skip over JAL", "[rv64]") {
    for (const std::uint32_t f3 : {0U, 1U, 4U, 5U, 6U, 7U}) {
        const std::uint32_t w = with_funct3(k_beq_800, f3);
        CAPTURE(f3);
        // In reach of the 12-bit field it stays a single branch.
        const auto near = relocate_words(k_near, {w}, 0);
        REQUIRE(near.size == 4);
        CHECK(out_insn(near, k_near, 0).target == k_src + 0x800);
        check_branch_equivalent(w, near, k_near, 0);

        const auto r = relocate_words(k_mid, {w}, 0);
        REQUIRE(r.size == 8);
        const insn inv = out_insn(r, k_mid, 0);
        CHECK(inv.kind == kind::cond_jump);
        CHECK(((inv.raw >> 12) & 7U) == (f3 ^ 1U));
        CHECK((inv.raw & 0x01FF'807FU) == (w & 0x01FF'807FU));
        CHECK(inv.target == k_mid + 8);
        const insn j = out_insn(r, k_mid, 4);
        CHECK(j.kind == kind::rel_jump);
        CHECK(j.target == k_src + 0x800);
        check_branch_equivalent(w, r, k_mid, 0);
        check_back(r, {{.from = k_mid, .to = k_src}, {.from = k_mid + 4, .to = k_src + 0x800}});
    }
}

TEST_CASE("rv64 branch far uses inverted skip over the scratch form", "[rv64]") {
    for (const std::uint32_t f3 : {0U, 1U, 4U, 5U, 6U, 7U}) {
        const std::uint32_t w = with_funct3(k_beq_800, f3);
        CAPTURE(f3);
        const auto r = relocate_words(k_far, {w}, k_t1);
        REQUIRE(r.size == 12);
        const insn inv = out_insn(r, k_far, 0);
        CHECK(((inv.raw >> 12) & 7U) == (f3 ^ 1U));
        CHECK(inv.target == k_far + 12);
        CHECK(out_insn(r, k_far, 4).reg == k_t1);
        check_branch_equivalent(w, r, k_far, bit(k_t1));
        check_back(r,
                   {{.from = k_far, .to = k_src},
                    {.from = k_far + 4, .to = k_src + 0x800},
                    {.from = k_far + 8, .to = k_src + 0x800}});

        const shng::error e = relocate_error(k_far, {w}, 0);
        CHECK(e.code == shng::errc::ip_relative_out_of_range);
        CHECK(e.address == k_src);

#    ifdef SHNG_TEST_BEYOND_2G
        const auto abs = relocate_words(k_beyond, {w}, k_t3);
        // The inverted branch, then the absolute jump at an offset 4 mod 8: no pad.
        REQUIRE(abs.size == 4 + 20);
        CHECK(out_insn(abs, k_beyond, 0).target == k_beyond + 24);
        check_branch_equivalent(w, abs, k_beyond, bit(k_t3));
        check_back(abs,
                   {{.from = k_beyond, .to = k_src},
                    {.from = k_beyond + 4, .to = k_src + 0x800},
                    {.from = k_beyond + 8, .to = k_src + 0x800},
                    {.from = k_beyond + 12, .to = k_src + 0x800}});
#    endif
    }
}

TEST_CASE("rv64 C.BEQZ and C.J are expanded", "[rv64]") {
    // Near: the 32-bit BEQ/BNE rs1', x0 and JAL x0.
    const auto beqz = relocate_words(k_near, {k_c_beqz_40}, 0);
    REQUIRE(beqz.size == 4);
    // beq a0, zero
    CHECK((word(beqz, 0) & ~0xFE00'0F80U) == 0x0005'0063U);
    CHECK(out_insn(beqz, k_near, 0).target == k_src + 0x40);
    check_branch_equivalent(k_c_beqz_40, beqz, k_near, 0);

    const auto bnez = relocate_words(k_near, {k_c_bnez_m40}, 0);
    REQUIRE(bnez.size == 4);
    // bne a0, zero
    CHECK((word(bnez, 0) & ~0xFE00'0F80U) == 0x0005'1063U);
    CHECK(out_insn(bnez, k_near, 0).target == k_src - 0x40);
    check_branch_equivalent(k_c_bnez_m40, bnez, k_near, 0);

    const auto j = relocate_words(k_near, {k_c_j_100}, 0);
    REQUIRE(j.size == 4);
    CHECK((word(j, 0) & 0xFFFU) == 0x06FU);
    CHECK(out_insn(j, k_near, 0).target == k_src + 0x100);

    // Beyond the 12-bit field: inverted over JAL, then over the scratch form.
    for (const std::uint32_t w : {k_c_beqz_40, k_c_bnez_m40}) {
        CAPTURE(w);
        const auto mid = relocate_words(k_mid, {w}, 0);
        REQUIRE(mid.size == 8);
        CHECK((word(mid, 0) & 0x7FU) == 0x63U);
        check_branch_equivalent(w, mid, k_mid, 0);
        const auto far = relocate_words(k_far, {w}, k_t1);
        REQUIRE(far.size == 12);
        check_branch_equivalent(w, far, k_far, bit(k_t1));
    }
}

TEST_CASE("rv64 compressed plain instructions stay 2 bytes", "[rv64]") {
    // c.addi a1, 1; c.mv a2, a3; c.ldsp a4, 8(sp); c.nop
    const std::initializer_list<std::uint32_t> words {0x0585U, 0x8636U, 0x6722U, k_c_nop};
    const auto                                 r   = relocate_words(k_far, words, 0);
    const auto                                 src = le_bytes(words);
    REQUIRE(r.size == src.size());
    for (std::size_t n = 0; n < src.size(); ++n) {
        CHECK(r.code.at(n) == src.at(n));
    }
    check_maps(r,
               {{.from = k_src, .to = k_far},
                {.from = k_src + 2, .to = k_far + 2},
                {.from = k_src + 4, .to = k_far + 4},
                {.from = k_src + 6, .to = k_far + 6}});
}

TEST_CASE("rv64 indirect jumps and returns are copied", "[rv64]") {
    // jalr ra, 0(a5); c.jr a5; c.jalr a5; c.jr ra; ret
    const std::initializer_list<std::uint32_t> words {0x0007'80E7U,
                                                      0x8782U,
                                                      0x9782U,
                                                      0x8082U,
                                                      0x0000'8067U};
    const auto                                 r   = relocate_words(k_far, words, 0);
    const auto                                 src = le_bytes(words);
    REQUIRE(r.size == src.size());
    for (std::size_t n = 0; n < src.size(); ++n) {
        CHECK(r.code.at(n) == src.at(n));
    }
}

TEST_CASE("rv64 internal branch retargeted", "[rv64]") {
    // 0: beq a0, a1, .+8 (-> 8)   4: auipc a2, 1   8: c.beqz a0, .-8 (-> 0)
    // 10: c.j .-6 (-> 4)          12: jal zero, .+4 (-> 16, the end: not internal)
    const auto r =
        relocate_words(k_far, {0x00B5'0463U, 0x0000'1617U, 0xDD65U, 0xBFEDU, 0x0040'006FU});
    // BEQ 4, AUIPC+ADDI 8, BEQ 4, JAL 4, AUIPC t1+JALR 8.
    REQUIRE(r.size == 28);
    CHECK(out_insn(r, k_far, 0).kind == kind::cond_jump);
    CHECK(out_insn(r, k_far, 0).target == k_far + 12);
    CHECK(out_insn(r, k_far, 12).kind == kind::cond_jump);
    CHECK(out_insn(r, k_far, 12).target == k_far);
    CHECK(out_insn(r, k_far, 16).kind == kind::rel_jump);
    CHECK(out_insn(r, k_far, 16).target == k_far + 4);
    CHECK(out_insn(r, k_far, 20).reg == k_t1);
    machine m = start(k_far);
    m.pc      = k_far + 20;
    m         = run_relocated(r, k_far, m);
    CHECK(m.pc == k_src + 16);

    // Internal targets need no scratch register.
    const auto in = relocate_words(k_far, {0x00B5'0463U, 0x0000'1617U, 0xDD65U, 0xBFEDU}, 0);
    CHECK(in.size == 20);
}

TEST_CASE("rv64 branch into the middle of an instruction refused", "[rv64]") {
    // beq a0, a1, .+2; nop
    const shng::error e = relocate_error(k_far, {0x00B5'0163U, k_nop}, k_t1);
    CHECK(e.code == shng::errc::unsupported_instruction);
    CHECK(e.address == k_src);
}

TEST_CASE("rv64 AUIPC partner addressing the stolen range refused", "[rv64]") {
    // auipc a0, 0 makes V = k_src; each partner below takes a0 as base and its offset lands
    // inside the two-instruction range.
    for (const std::uint32_t partner : {
             0x0045'0513U, // addi a0, a0, 4
             0x0025'3507U, // fld fa0, 2(a0)
             0x00B5'3223U, // sd a1, 4(a0)
             0x00A5'3127U, // fsd fa0, 2(a0)
             0x0509U,      // c.addi a0, 2
             0x610CU,      // c.ld a1, 0(a0)
             0x414CU,      // c.lw a1, 4(a0)
             0x8502U,      // c.jr a0
             0x9502U,      // c.jalr a0
         }) {
        CAPTURE(partner);
        const shng::error e = relocate_error(k_far, {k_auipc_a0_0, partner}, k_t1);
        CHECK(e.code == shng::errc::unsupported_instruction);
        CHECK(e.address == k_src);
    }
}

TEST_CASE("rv64 AUIPC without a partner into the range accepted", "[rv64]") {
    for (const std::uint32_t partner : {
             k_nop,
             0x0045'8593U, // addi a1, a1, 4: another base register
             0x0105'0513U, // addi a0, a0, 0x10: past the range
             0xE50CU,      // c.sd a1, 8(a0): the range is 6 bytes
             0x350CU,      // c.fld fa1, 0x28(a0)
             0xC16CU,      // c.sw a1, 0x44(a0)
             0x614CU,      // c.ld a1, 0x80(a0)
         }) {
        CAPTURE(partner);
        const auto r = relocate_words(k_far, {k_auipc_a0_0, partner}, k_t1);
        // AUIPC+ADDI rebuilds V; the partner is copied.
        const std::size_t len = (partner & 3U) == 3U ? 4 : 2;
        REQUIRE(r.size == 8 + len);
        CHECK((len == 4 ? word(r, 8) : half(code_of(r), 8)) == partner);
        machine m = start(k_far);
        run(code_of(r).first(8), k_far, m);
        CHECK(m.x.at(k_a0) == k_src);
        CHECK(m.written == bit(k_a0));
    }
    // An unrelaxed call: auipc ra, 0; jalr ra, 0x40(ra).
    const auto call = relocate_words(k_far, {0x0000'0097U, 0x0400'80E7U}, k_t1);
    REQUIRE(call.size == 12);
    CHECK(word(call, 8) == 0x0400'80E7U);
    const machine m = run_relocated(call, k_far, start(k_far));
    CHECK(m.pc == k_src + 0x40);
}

TEST_CASE("rv64 AUIPC partner past the stolen range", "[rv64]") {
    // nop; auipc a0, 0 (V = k_src + 4); the range is [k_src, k_src + 8) and the partner is the
    // instruction at k_src + 8.
    const auto next = [](std::uint32_t w) -> insn {
        return decode_words(k_src + 8, {w}).front();
    };
    for (const std::uint32_t w : {
             0xFFC5'3583U, // ld a1, -4(a0)
             0xFFC5'0513U, // addi a0, a0, -4
             0x1571U,      // c.addi a0, -4
         }) {
        CAPTURE(w);
        const insn        p = next(w);
        const shng::error e = relocate_error(k_far, {k_nop, k_auipc_a0_0}, k_t1, &p);
        CHECK(e.code == shng::errc::unsupported_instruction);
        CHECK(e.address == k_src + 4);
    }
    for (const std::uint32_t w : {
             0x0045'0513U, // addi a0, a0, 4: exactly the end
             0x0105'0513U, // addi a0, a0, 0x10
             k_nop,
         }) {
        CAPTURE(w);
        const insn p = next(w);
        const auto r = relocate_words(k_far, {k_nop, k_auipc_a0_0}, k_t1, &p);
        CHECK(r.size == 12);
    }
    // No next instruction known: no partner.
    CHECK(relocate_words(k_far, {k_nop, k_auipc_a0_0}, k_t1).size == 12);
}

TEST_CASE("rv64 ip maps cover every 2-byte boundary", "[rv64]") {
    // 0: c.nop   2: auipc a0, 0x12345   6: c.beqz a0, .+0x40   8: jal ra, .+0x800
    // 12: c.j .+0x100   14: c.addi a1, 1
    const auto r =
        relocate_words(k_far, {k_c_nop, k_auipc_a0, k_c_beqz_40, k_jal_ra_800, k_c_j_100, 0x0585U});
    // C.NOP 2, AUIPC+ADDI 8, BNE+AUIPC+JALR 12, AUIPC+JALR 8, AUIPC+JALR 8, C.ADDI 2.
    REQUIRE(r.size == 40);
    check_maps(r,
               {{.from = k_src, .to = k_far},
                {.from = k_src + 2, .to = k_far + 2},
                {.from = k_src + 6, .to = k_far + 10},
                {.from = k_src + 8, .to = k_far + 22},
                {.from = k_src + 12, .to = k_far + 30},
                {.from = k_src + 14, .to = k_far + 38}});
    check_back(r,
               {{.from = k_far, .to = k_src},
                {.from = k_far + 2, .to = k_src + 2},
                {.from = k_far + 6, .to = k_src + 2},
                // The taken path resumes at the branch target.
                {.from = k_far + 10, .to = k_src + 6},
                {.from = k_far + 14, .to = k_src + 6 + 0x40},
                {.from = k_far + 18, .to = k_src + 6 + 0x40},
                {.from = k_far + 22, .to = k_src + 8},
                {.from = k_far + 26, .to = k_src + 8},
                {.from = k_far + 30, .to = k_src + 12},
                {.from = k_far + 34, .to = k_src + 12},
                {.from = k_far + 38, .to = k_src + 14}});
    // Every back map starts an instruction of the copy, and walking the copy meets them in order.
    std::size_t n = 0;
    for (std::size_t off = 0; off < r.size; off += out_insn(r, k_far, off).length) {
        CAPTURE(off);
        REQUIRE(n < r.back_count);
        CHECK(r.back_maps.at(n).from == k_far + off);
        ++n;
    }
    CHECK(n == r.back_count);

#    ifdef SHNG_TEST_BEYOND_2G
    // Literal forms: padding and literals get no entry.
    // 0: c.nop   2: auipc a0, 0x12345   6: jal ra, .+0x800   10: beq a0, a1, .+0x800
    // 14: c.j .+0x100
    const auto abs =
        relocate_words(k_beyond, {k_c_nop, k_auipc_a0, k_jal_ra_800, k_beq_800, k_c_j_100}, k_t3);
    // C.NOP 2; AUIPC far 22 (literal 16); JAL far 24 (literal 40); BNE + abs 24 (literal 64);
    // abs 24 (literal 88).
    REQUIRE(abs.size == 96);
    CHECK(quad(abs, 16) == k_src + 2 + 0x1234'5000U);
    CHECK(quad(abs, 40) == k_src + 6 + 0x800);
    CHECK(quad(abs, 64) == k_src + 10 + 0x800);
    CHECK(quad(abs, 88) == k_src + 14 + 0x100);
    check_maps(abs,
               {{.from = k_src, .to = k_beyond},
                {.from = k_src + 2, .to = k_beyond + 2},
                {.from = k_src + 6, .to = k_beyond + 24},
                {.from = k_src + 10, .to = k_beyond + 48},
                {.from = k_src + 14, .to = k_beyond + 72}});
    check_back(abs,
               {{.from = k_beyond, .to = k_src},
                {.from = k_beyond + 2, .to = k_src + 2},
                {.from = k_beyond + 6, .to = k_src + 2},
                {.from = k_beyond + 10, .to = k_src + 2},
                {.from = k_beyond + 24, .to = k_src + 6},
                {.from = k_beyond + 28, .to = k_src + 6},
                {.from = k_beyond + 32, .to = k_src + 6},
                {.from = k_beyond + 36, .to = k_src + 10},
                {.from = k_beyond + 48, .to = k_src + 10},
                {.from = k_beyond + 52, .to = k_src + 10 + 0x800},
                {.from = k_beyond + 56, .to = k_src + 10 + 0x800},
                {.from = k_beyond + 60, .to = k_src + 10 + 0x800},
                {.from = k_beyond + 72, .to = k_src + 14},
                {.from = k_beyond + 76, .to = k_src + 14},
                {.from = k_beyond + 80, .to = k_src + 14}});
#    endif
}

TEST_CASE("rv64 pick_scratch skips referenced registers", "[rv64]") {
    // addi t1, t1, 1; addi t3, t3, 1; addi t4..t6; addi s2, s2, 1
    constexpr std::uint32_t t1 = 0x0013'0313U;
    constexpr std::uint32_t t3 = 0x001E'0E13U;
    constexpr std::uint32_t t4 = 0x001E'8E93U;
    constexpr std::uint32_t t5 = 0x001F'0F13U;
    constexpr std::uint32_t t6 = 0x001F'8F93U;
    constexpr std::uint32_t s2 = 0x0019'0913U;

    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), k_t1, true) == k_t1);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t3}), k_t1, true) == k_t1);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1}), k_t1, true) == k_t3);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1, t3}), k_t1, true) == k_t4);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1, t3, t4, t5}), k_t1, true) == 31);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1, t3, t4, t5, t6}), k_t1, true) == 0);
    // A user register is screened the same way.
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1}), k_s2, true) == k_s2);
    CHECK(rv64::pick_scratch(decode_words(k_src, {s2}), k_s2, true) == k_t3);
    CHECK(rv64::pick_scratch(decode_words(k_src, {s2, t3, t4, t5, t6}), k_s2, true) == 0);
    // No preferred register: only t3..t6.
    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), 0, true) == k_t3);
    // A mid hook: only the user's register, and none without one.
    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), 0, false) == 0);
    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), k_s2, false) == k_s2);
    CHECK(rv64::pick_scratch(decode_words(k_src, {s2}), k_s2, false) == 0);
    CHECK(rv64::pick_scratch(decode_words(k_src, {t1}), k_t1, false) == 0);
    // Out of range is never free.
    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), 32, false) == 0);
    CHECK(rv64::pick_scratch(decode_words(k_src, {k_nop}), 255, true) == k_t3);
    // Implicit uses count: c.jalr links through ra, jal t0 writes t0; neither touches t1.
    CHECK(rv64::pick_scratch(decode_words(k_src, {0x9782U, k_jal_t0_800}), k_t1, true) == k_t1);
}

TEST_CASE("rv64 relocate errors", "[rv64]") {
    CHECK(rv64::relocate({}, nullptr, k_far, k_t1).error().code == shng::errc::invalid_argument);
    const auto one = decode_words(k_src, {k_nop});
    CHECK(rv64::relocate(one, nullptr, k_far + 1, k_t1).error().code ==
          shng::errc::invalid_argument);
    // A 2-aligned dest is fine.
    CHECK(rv64::relocate(one, nullptr, k_far + 2, k_t1).has_value());

    std::vector<insn> in;
    for (std::size_t n = 0; n < 17; ++n) {
        in.push_back(decode_words(k_src + (2 * n), {k_c_nop}).front());
    }
    CHECK(rv64::relocate(in, nullptr, k_far, k_t1).error().code == shng::errc::not_enough_space);
    in.pop_back();
    const auto r = rv64::relocate(in, nullptr, k_far, k_t1);
    REQUIRE(r.has_value());
    CHECK(r->size == 32);
}
#endif
