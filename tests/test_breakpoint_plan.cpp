#include <shng/config.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)

#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <span>
#    include <vector>

#    include <catch2/catch_test_macros.hpp>

#    include <shng/detail/engine.hpp>
#    include <shng/error.hpp>
#    include <shng/os.hpp>
#    include <shng/policy/alloc.hpp>

#    include "decode/decoder.hpp"
#    include "support/code_buffer.hpp"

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

    auto slot_bytes(const breakpoint_plan &p) -> std::span<const std::uint8_t> {
        return std::span {p.slot}.first(p.slot_size);
    }

    struct planned {
        breakpoint_analysis a;
        breakpoint_plan     p;
    };

    /// Plans a breakpoint at `target` into a slot at `slot_at`; the slot is never written.
    auto plan_at(std::uintptr_t target, std::uintptr_t slot_at) -> planned {
        const auto a = analyze_breakpoint(target);
        REQUIRE(a.has_value());
        const auto p = plan_breakpoint(
            *a,
            shng::alloc::allocation {.exec = slot_at, .write = slot_at, .size = a->slot_size});
        REQUIRE(p.has_value());
        return {.a = *a, .p = *p};
    }

    // Only the x64 cases reach that far.
    [[maybe_unused]] constexpr std::uintptr_t k_gib = std::uintptr_t {1} << 30;

#    ifdef SHNG_ARCH_X64
    constexpr std::array<std::uint8_t, 8> k_plain {0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0x90, 0x90};
    constexpr std::size_t                 k_plain_len = 3;
#    else
    constexpr std::array<std::uint8_t, 8> k_plain {0x89, 0xE5, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    constexpr std::size_t                 k_plain_len = 2;
#    endif
    constexpr std::uintptr_t k_near = 0x10000;
} // namespace

TEST_CASE("breakpoint trap is int3 over the first byte", "[breakpoint]") {
    const auto code = shng::test::make_code(k_plain);
    REQUIRE(code.address() != 0);
    const auto [a, p] = plan_at(code.address(), code.address() + k_near);
    CHECK(a.trap_size == 1);
    CHECK(p.trap_size == 1);
    CHECK(p.trap_address == code.address());
    CHECK(p.trap[0] == 0xCC);
    CHECK(p.original[0] == k_plain[0]);
}

TEST_CASE("breakpoint plan marks a target inside a two-byte int 3", "[breakpoint]") {
    // xor eax, eax; xor ecx, ecx; mov cl, 0xCD; add eax, ecx; ret
    constexpr std::array<std::uint8_t, 9>
               k_cd_03 {0x31, 0xC0, 0x31, 0xC9, 0xB1, 0xCD, 0x03, 0xC1, 0xC3};
    const auto code = shng::test::make_code(k_cd_03);
    REQUIRE(code.address() != 0);
    CHECK(plan_at(code.address() + 6, code.address() + k_near).p.in_two_byte_int3);
    CHECK_FALSE(plan_at(code.address() + 4, code.address() + k_near).p.in_two_byte_int3);

    // The same mov and add with the add starting a page: the CD is on the page before.
    const std::size_t         page = shng::os::info().page_size;
    std::vector<std::uint8_t> split_bytes(page + 3, 0x90);
    split_bytes.at(page - 2) = 0xB1;
    split_bytes.at(page - 1) = 0xCD;
    split_bytes.at(page)     = 0x03;
    split_bytes.at(page + 1) = 0xC1;
    split_bytes.at(page + 2) = 0xC3;
    const auto split         = shng::test::make_code(split_bytes);
    REQUIRE(split.address() != 0);
    CHECK_FALSE(plan_at(split.address() + page, split.address() + k_near).p.in_two_byte_int3);
}

TEST_CASE("breakpoint slot copies a plain instruction and jumps back with rel32", "[breakpoint]") {
    const auto code = shng::test::make_code(k_plain);
    REQUIRE(code.address() != 0);
    const auto slot_at = code.address() + k_near;
    const auto [a, p]  = plan_at(code.address(), slot_at);

    CHECK(a.insn.length == k_plain_len);
    CHECK(p.resume == code.address() + k_plain_len);
    CHECK(p.slot_entry == slot_at);
    CHECK(p.return_trap == 0);
    REQUIRE(p.slot_size == k_plain_len + 5);
    CHECK(std::memcmp(p.slot.data(), k_plain.data(), k_plain_len) == 0);
    CHECK(p.slot.data()[k_plain_len] == 0xE9);
    const auto insns = decode_all(slot_at, slot_bytes(p));
    REQUIRE(insns.size() == 2);
    CHECK(insns[1].kind == kind::rel_jump);
    CHECK(insns[1].target == p.resume);
}

#    ifdef SHNG_ARCH_X64
TEST_CASE("breakpoint slot relocates a rip-relative operand", "[breakpoint]") {
    SECTION("mov rax, [rip+disp]") {
        constexpr std::array<std::uint8_t, 7> bytes {0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00};
        const auto                            code = shng::test::make_code(bytes);
        REQUIRE(code.address() != 0);
        const auto slot_at = code.address() + k_gib;
        const auto [a, p]  = plan_at(code.address(), slot_at);
        const auto insns   = decode_all(slot_at, slot_bytes(p));
        REQUIRE(insns.size() == 2);
        CHECK(insns[0].kind == kind::pc_rel_mem);
        CHECK(insns[0].target == code.address() + bytes.size() + 0x100);
        CHECK(a.insn.target == insns[0].target);
    }
}

TEST_CASE("x64 breakpoint slot emulates a relative call", "[breakpoint]") {
    // call +0x40
    constexpr std::array<std::uint8_t, 5> bytes {0xE8, 0x40, 0x00, 0x00, 0x00};
    const auto                            code = shng::test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t callee = code.address() + bytes.size() + 0x40;

    constexpr std::size_t                 k_push = 6;
    constexpr std::array<std::uint8_t, 2> push_rip {0xFF, 0x35};

    /// The return address the slot's `push qword [rip + disp]` pushes.
    const auto pushed = [&](const breakpoint_plan &p) -> std::uint64_t {
        std::uint32_t disp = 0;
        std::memcpy(&disp, p.slot.data() + push_rip.size(), sizeof(disp));
        REQUIRE(k_push + disp + sizeof(std::uint64_t) <= p.slot_size);
        std::uint64_t value = 0;
        std::memcpy(&value, p.slot.data() + k_push + disp, sizeof(value));
        return value;
    };
    const auto check_maps = [&](const breakpoint_plan &p, std::uintptr_t slot_at) {
        REQUIRE(p.back_count == 2);
        CHECK(p.back_maps[0].from == slot_at);
        CHECK(p.back_maps[0].to == code.address());
        CHECK(p.back_maps[1].from == slot_at + k_push);
        CHECK(p.back_maps[1].to == callee);
    };

    SECTION("callee in rel32 reach") {
        const auto slot_at = code.address() + k_gib;
        const auto [a, p]  = plan_at(code.address(), slot_at);
        CHECK(p.resume == code.address() + bytes.size());
        CHECK_FALSE(p.slot_pinned);
        REQUIRE(p.slot_size == k_push + 5 + 8);
        CHECK(std::memcmp(p.slot.data(), push_rip.data(), push_rip.size()) == 0);
        CHECK(pushed(p) == p.resume);
        // The push, then a jump to the callee; no call and no way back.
        const auto insns = decode_all(slot_at, slot_bytes(p).first(k_push + 5));
        REQUIRE(insns.size() == 2);
        CHECK(insns[0].kind == kind::pc_rel_mem);
        CHECK(insns[0].target == slot_at + k_push + 5);
        CHECK(insns[1].kind == kind::rel_jump);
        CHECK(insns[1].target == callee);
        check_maps(p, slot_at);
    }
    SECTION("callee out of rel32 reach") {
        const auto slot_at = code.address() + 3 * k_gib;
        const auto [a, p]  = plan_at(code.address(), slot_at);
        CHECK_FALSE(p.slot_pinned);
        REQUIRE(p.slot_size == k_push + 14 + 8);
        CHECK(pushed(p) == p.resume);
        constexpr std::array<std::uint8_t, 6> ff25 {0xFF, 0x25, 0, 0, 0, 0};
        CHECK(std::memcmp(p.slot.data() + k_push, ff25.data(), ff25.size()) == 0);
        std::uint64_t abs = 0;
        std::memcpy(&abs, p.slot.data() + k_push + ff25.size(), sizeof(abs));
        CHECK(abs == callee);
        check_maps(p, slot_at);
    }
}

TEST_CASE("breakpoint slot falls back to FF 25 when rel32 does not reach", "[breakpoint]") {
    const auto code = shng::test::make_code(k_plain);
    REQUIRE(code.address() != 0);
    const auto slot_at = code.address() + 3 * k_gib;
    const auto [a, p]  = plan_at(code.address(), slot_at);

    REQUIRE(p.slot_size == k_plain_len + 14);
    constexpr std::array<std::uint8_t, 6> ff25 {0xFF, 0x25, 0, 0, 0, 0};
    CHECK(std::memcmp(p.slot.data() + k_plain_len, ff25.data(), ff25.size()) == 0);
    std::uint64_t abs = 0;
    std::memcpy(&abs, p.slot.data() + k_plain_len + ff25.size(), sizeof(abs));
    CHECK(abs == code.address() + k_plain_len);
    CHECK(p.return_trap == 0);
}
#    endif

#    ifdef SHNG_ARCH_X86
TEST_CASE("x86 breakpoint slot jumps back with rel32", "[breakpoint]") {
    const auto code = shng::test::make_code(k_plain);
    REQUIRE(code.address() != 0);
    const auto slot_at = code.address() + 0x40000000;
    const auto [a, p]  = plan_at(code.address(), slot_at);
    REQUIRE(p.slot_size == k_plain_len + 5);
    CHECK(p.slot.data()[k_plain_len] == 0xE9);
    const auto insns = decode_all(slot_at, slot_bytes(p));
    CHECK(insns.back().target == code.address() + k_plain_len);
}
#    endif

#    ifdef SHNG_ARCH_X86
TEST_CASE("x86 breakpoint slot emulates a relative call", "[breakpoint]") {
    // call +0x40
    constexpr std::array<std::uint8_t, 5> bytes {0xE8, 0x40, 0x00, 0x00, 0x00};
    const auto                            code = shng::test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t callee  = code.address() + bytes.size() + 0x40;
    const auto           slot_at = code.address() + 0x40000000;
    const auto [a, p]            = plan_at(code.address(), slot_at);

    CHECK(p.resume == code.address() + bytes.size());
    CHECK_FALSE(p.slot_pinned);
    // push imm32; jmp rel32. No call and no way back.
    REQUIRE(p.slot_size == 10);
    CHECK(p.slot.data()[0] == 0x68);
    std::uint32_t pushed = 0;
    std::memcpy(&pushed, p.slot.data() + 1, sizeof(pushed));
    CHECK(pushed == p.resume);
    const auto insns = decode_all(slot_at, slot_bytes(p));
    REQUIRE(insns.size() == 2);
    CHECK(insns[1].kind == kind::rel_jump);
    CHECK(insns[1].target == callee);

    REQUIRE(p.back_count == 2);
    CHECK(p.back_maps[0].from == slot_at);
    CHECK(p.back_maps[0].to == code.address());
    CHECK(p.back_maps[1].from == slot_at + 5);
    CHECK(p.back_maps[1].to == callee);
}
#    endif

TEST_CASE("breakpoint slot of a call that is not relative is pinned", "[breakpoint]") {
    // call eax / call rax; nops
    constexpr std::array<std::uint8_t, 8> bytes {0xFF, 0xD0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    const auto                            code = shng::test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const auto slot_at = code.address() + k_near;
    const auto [a, p]  = plan_at(code.address(), slot_at);
    // Copied, with the way back after it: the return address is the slot's.
    CHECK(p.slot_pinned);
    CHECK(p.slot.data()[0] == 0xFF);
    CHECK(p.slot.data()[1] == 0xD0);
    const auto insns = decode_all(slot_at, slot_bytes(p));
    REQUIRE(insns.size() == 2);
    CHECK(insns[1].target == p.resume);

    // An ordinary instruction's slot is not.
    const auto plain = shng::test::make_code(k_plain);
    REQUIRE(plain.address() != 0);
    CHECK_FALSE(plan_at(plain.address(), plain.address() + k_near).p.slot_pinned);
}

TEST_CASE("breakpoint back_maps cover the slot", "[breakpoint]") {
    const auto code = shng::test::make_code(k_plain);
    REQUIRE(code.address() != 0);
    const auto slot_at = code.address() + k_near;
    const auto [a, p]  = plan_at(code.address(), slot_at);

    const auto insns = decode_all(slot_at, slot_bytes(p));
    REQUIRE(p.back_count == insns.size());
    for (const auto &i : insns) {
        bool found = false;
        for (const auto &m : std::span {p.back_maps}.first(p.back_count)) {
            if (m.from != i.address) {
                continue;
            }
            found              = true;
            const bool is_back = i.address == slot_at + k_plain_len;
            CHECK(m.to == (is_back ? p.resume : code.address()));
        }
        CHECK(found);
    }
}

#endif

// The AArch64 planner is pure computation, like the relocator: these run on every host whose
// Capstone carries the AArch64 module.
#ifdef SHNG_CAPSTONE_AARCH64
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <span>

#    include <catch2/catch_test_macros.hpp>

#    include <shng/detail/engine.hpp>
#    include <shng/error.hpp>
#    include <shng/policy/alloc.hpp>

#    include "arch/arm64/breakpoint.hpp"
#    include "arch/arm64/jumps.hpp"
#    include "decode/decoder.hpp"

namespace {
    namespace a64 {
        using namespace shng::detail;

        // Every address fits 32 bits, as in the relocator's tests.
        constexpr std::uintptr_t k_src = 0x1000'0000;
        // Close enough for every field.
        constexpr std::uintptr_t k_near = k_src + 0x1000;
        // 64 MiB away: inside imm26 reach, outside imm19 reach.
        constexpr std::uintptr_t k_mid = k_src + 0x0400'0000;
        // 1.75 GiB away: out of reach of every branch field.
        constexpr std::uintptr_t k_far = 0x8000'0000;

        constexpr std::uint32_t k_nop    = 0xD503'201FU;
        constexpr std::uint32_t k_bti_c  = 0xD503'245FU;
        constexpr std::uint32_t k_marker = arm64::k_return_marker;

        auto le(std::uint32_t w) -> std::array<std::uint8_t, 4> {
            return {static_cast<std::uint8_t>(w),
                    static_cast<std::uint8_t>(w >> 8),
                    static_cast<std::uint8_t>(w >> 16),
                    static_cast<std::uint8_t>(w >> 24)};
        }

        auto decode_word(std::uint32_t w, std::uintptr_t pc) -> decode::insn {
            auto d = decode::decoder::open(decode::isa::aarch64);
            REQUIRE(d.has_value());
            const auto b = le(w);
            auto       i = d->decode(pc, b);
            REQUIRE(i.has_value());
            return *i;
        }

        struct planned {
            breakpoint_analysis a;
            breakpoint_plan     p;
        };

        /// Plans a breakpoint on `w` at k_src into a slot at `slot_at`.
        auto plan(std::uint32_t w, std::uintptr_t slot_at) -> planned {
            const auto a = arm64::analyze_breakpoint(decode_word(w, k_src));
            REQUIRE(a.has_value());
            const auto p = arm64::plan_breakpoint(
                *a,
                shng::alloc::allocation {.exec = slot_at, .write = slot_at, .size = a->slot_size});
            REQUIRE(p.has_value());
            return {.a = *a, .p = *p};
        }

        auto word(const breakpoint_plan &p, std::size_t off) -> std::uint32_t {
            REQUIRE(off + 4 <= p.slot_size);
            std::uint32_t w = 0;
            for (std::size_t n = 0; n < 4; ++n) {
                w |= static_cast<std::uint32_t>(p.slot.at(off + n)) << (8 * n);
            }
            return w;
        }

        auto quad(const breakpoint_plan &p, std::size_t off) -> std::uint64_t {
            return word(p, off) | (static_cast<std::uint64_t>(word(p, off + 4)) << 32);
        }

        /// The slot word at `off`, decoded where it runs.
        auto slot_insn(const breakpoint_plan &p, std::size_t off) -> decode::insn {
            return decode_word(word(p, off), p.slot_entry + off);
        }

        /// The address `from` maps back to, or 0 if it has no map.
        auto back_of(const breakpoint_plan &p, std::uintptr_t from) -> std::uintptr_t {
            for (const auto &m : std::span {p.back_maps}.first(p.back_count)) {
                if (m.from == from) {
                    return m.to;
                }
            }
            return 0;
        }

        /// A return trap at slot offset `off` that continues at `to`.
        void check_trap(const breakpoint_plan &p, std::size_t off, std::uintptr_t to) {
            CHECK(word(p, off) == arm64::brk(arm64::k_return_imm));
            CHECK(word(p, off + 4) == k_marker);
            CHECK(quad(p, off + 8) == to);
            CHECK(back_of(p, p.slot_entry + off) == to);
        }

        auto contains(const shng::alloc::near_range &r, std::uintptr_t at, std::size_t size)
            -> bool {
            return r.lo <= at && at + size <= r.hi;
        }

        // Inside the namespace, so its names hide the x86 cases' ones.

        TEST_CASE("arm64 trap is BRK with the step-7 immediate", "[breakpoint]") {
            const auto [a, p] = plan(k_nop, k_near);
            CHECK(a.trap_size == 4);
            CHECK(p.trap_address == k_src);
            CHECK(p.trap_size == 4);
            CHECK(p.trap == le(arm64::brk(arm64::k_trap_imm)));
            CHECK(p.trap == le(0xD420'0000U | (arm64::k_trap_imm << 5)));
            CHECK(arm64::is_brk(arm64::brk(arm64::k_trap_imm)));
            CHECK(p.original == le(k_nop));
#    ifdef SHNG_OS_WINDOWS
            // The one immediate Windows raises EXCEPTION_BREAKPOINT for.
            CHECK(arm64::k_trap_imm == 0xF000);
            CHECK(arm64::k_return_imm == 0xF000);
#    else
            // Not one the kernel or a compiler uses, and the return trap is told apart by its own.
            for (const std::uint32_t taken : {0x0U, 0x1U, 0x3E8U, 0xF000U}) {
                CHECK(arm64::k_trap_imm != taken);
                CHECK(arm64::k_return_imm != taken);
            }
            for (const std::uint32_t imm : {arm64::k_trap_imm, arm64::k_return_imm}) {
                CHECK_FALSE((imm >= 0x4U && imm <= 0x7U));
                CHECK_FALSE((imm == 0x100U || imm == 0x400U || imm == 0x401U || imm == 0x800U));
                CHECK_FALSE((imm >= 0x900U && imm <= 0x9FFU));
                CHECK_FALSE((imm >= 0x5500U && imm <= 0x55FFU));
                CHECK_FALSE((imm >= 0x8000U && imm <= 0x83FFU));
            }
            CHECK(arm64::k_trap_imm != arm64::k_return_imm);
#    endif
            // A misaligned target has no instruction.
            auto odd = decode_word(k_nop, k_src);
            odd.address += 2;
            CHECK(arm64::analyze_breakpoint(odd).error().code == shng::errc::invalid_argument);
        }

        TEST_CASE("arm64 slot ends in B when it reaches", "[breakpoint]") {
            for (const std::uint32_t w : {k_nop, k_bti_c}) {
                const auto [a, p] = plan(w, k_near);
                CHECK(p.slot_entry == k_near);
                CHECK(p.resume == k_src + 4);
                CHECK(p.return_trap == 0);
                CHECK(p.branch_trap == 0);
                CHECK_FALSE(p.slot_pinned);
                REQUIRE(p.slot_size == 8);
                // The instruction itself (a BTI pad too: the slot is not a guarded page), then B.
                CHECK(word(p, 0) == w);
                const auto back = slot_insn(p, 4);
                CHECK(back.kind == decode::kind::rel_jump);
                CHECK(back.target == p.resume);
                CHECK(p.back_count == 2);
                CHECK(back_of(p, k_near) == k_src);
                CHECK(back_of(p, k_near + 4) == p.resume);
                // Near the target is where the slot is tried first, and the far one is not.
                CHECK(contains(a.preferred_range, k_near, a.slot_size));
                CHECK_FALSE(contains(a.preferred_range, k_far, a.slot_size));
                CHECK(contains(a.slot_range, k_far, a.slot_size));
            }
        }

        TEST_CASE("arm64 slot ends in the return trap beyond B reach", "[breakpoint]") {
            const auto [a, p] = plan(k_nop, k_far);
            CHECK(p.slot_entry == k_far);
            CHECK(p.resume == k_src + 4);
            CHECK(word(p, 0) == k_nop);
            // One instruction, then the trap.
            CHECK(p.return_trap == k_far + (4 * 1));
            check_trap(p, 4, p.resume);
            CHECK(p.slot_size == 4 + arm64::k_return_trap_size);
            CHECK(p.slot_size <= a.slot_size);
            CHECK(p.branch_trap == 0);
            CHECK(back_of(p, k_far) == k_src);
            CHECK(p.back_count == 2);
        }

        TEST_CASE("arm64 slot relocates ADRP, LDR literal, B.cond and BL", "[breakpoint]") {
            SECTION("ADRP: the page it computed at the target") {
                // ADRP x1, #0x1000
                const auto [a, p] = plan(0xB000'0001U, k_far);
                const auto load   = slot_insn(p, 0);
                CHECK(load.kind == decode::kind::pc_rel_load);
                CHECK(load.reg == 1);
                CHECK(quad(p, 8) == k_src + 0x1000);
                CHECK(back_of(p, k_far) == k_src);
                CHECK(back_of(p, k_far + 4) == k_src);
                check_trap(p, 16, k_src + 4);
                CHECK(p.return_trap == k_far + 16);
            }
            SECTION("LDR literal: direct in reach, through its own register beyond") {
                // LDR x2, #8
                const std::uint32_t ldr = 0x5800'0042U;
                {
                    const auto [a, p] = plan(ldr, k_near);
                    const auto load   = slot_insn(p, 0);
                    CHECK(load.kind == decode::kind::pc_rel_load);
                    CHECK(load.target == k_src + 8);
                    CHECK(slot_insn(p, 4).target == k_src + 4);
                }
                {
                    const auto [a, p] = plan(ldr, k_far);
                    // LDR x2, #12; LDR x2, [x2]; B #12; .quad address
                    const auto load = slot_insn(p, 0);
                    CHECK(load.kind == decode::kind::pc_rel_load);
                    CHECK(load.reg == 2);
                    CHECK(word(p, 4) == 0xF940'0042U);
                    CHECK(quad(p, 12) == k_src + 8);
                    check_trap(p, 20, k_src + 4);
                }
                // An S/D/Q literal has no form without x17: its slot must stay within LDR reach.
                const auto q = arm64::analyze_breakpoint(decode_word(0x9C00'0040U, k_src));
                REQUIRE(q.has_value());
                CHECK(contains(q->slot_range, k_near, q->slot_size));
                CHECK_FALSE(contains(q->slot_range, k_mid, q->slot_size));
            }
            SECTION("B.cond: direct, over a B, over a trap") {
                // B.EQ #16
                const std::uint32_t  beq   = 0x5400'0080U;
                const std::uintptr_t taken = k_src + 16;
                {
                    const auto [a, p] = plan(beq, k_near);
                    const auto c      = slot_insn(p, 0);
                    CHECK(c.kind == decode::kind::cond_jump);
                    CHECK(c.cond == 0);
                    CHECK(c.target == taken);
                    CHECK(slot_insn(p, 4).target == k_src + 4);
                    CHECK(p.branch_trap == 0);
                }
                {
                    const auto [a, p] = plan(beq, k_mid);
                    // B.NE over the B.
                    const auto c = slot_insn(p, 0);
                    CHECK(c.cond == 1);
                    CHECK(c.target == k_mid + 8);
                    const auto b = slot_insn(p, 4);
                    CHECK(b.kind == decode::kind::rel_jump);
                    CHECK(b.target == taken);
                    CHECK(back_of(p, k_mid) == k_src);
                    CHECK(back_of(p, k_mid + 4) == taken);
                    CHECK(slot_insn(p, 8).target == k_src + 4);
                    CHECK(p.branch_trap == 0);
                }
                {
                    const auto [a, p] = plan(beq, k_far);
                    // B.NE over the trap that stands for the taken branch.
                    const auto c = slot_insn(p, 0);
                    CHECK(c.cond == 1);
                    CHECK(c.target == k_far + 4 + arm64::k_return_trap_size);
                    CHECK(p.branch_trap == k_far + 4);
                    CHECK(p.branch_target == taken);
                    check_trap(p, 4, taken);
                    CHECK(p.return_trap == k_far + 4 + arm64::k_return_trap_size);
                    check_trap(p, 4 + arm64::k_return_trap_size, k_src + 4);
                    CHECK(back_of(p, k_far) == k_src);
                }
                // CBZ and TBZ invert to CBNZ and TBNZ.
                {
                    const auto [a, p] = plan(0xB400'0045U, k_far);
                    CHECK(word(p, 0) == (0xB500'0005U | (5U << 5)));
                    CHECK(p.branch_target == k_src + 8);
                }
                {
                    const auto [a, p] = plan(0x3618'0046U, k_far);
                    CHECK(word(p, 0) == (0x3718'0006U | (5U << 5)));
                    CHECK(p.branch_target == k_src + 8);
                }
            }
            SECTION("BL: x30 from a literal, then the callee") {
                // BL #0x100
                const std::uint32_t  bl     = 0x9400'0040U;
                const std::uintptr_t callee = k_src + 0x100;
                {
                    const auto [a, p] = plan(bl, k_near);
                    const auto lr     = slot_insn(p, 0);
                    CHECK(lr.kind == decode::kind::pc_rel_load);
                    CHECK(lr.reg == 30);
                    CHECK(lr.target == k_near + 8);
                    CHECK(quad(p, 8) == k_src + 4);
                    const auto b = slot_insn(p, 4);
                    CHECK(b.kind == decode::kind::rel_jump);
                    CHECK(b.target == callee);
                    CHECK(p.slot_size == 16);
                    CHECK(p.return_trap == 0);
                    // Before the load the thread is at the BL; after it, x30 is what the BL would
                    // have left, so it is at the callee's entry.
                    CHECK(back_of(p, k_near) == k_src);
                    CHECK(back_of(p, k_near + 4) == callee);
                    CHECK(p.back_count == 2);
                    CHECK_FALSE(p.slot_pinned);
                }
                {
                    const auto [a, p] = plan(bl, k_far);
                    const auto lr     = slot_insn(p, 0);
                    CHECK(lr.reg == 30);
                    CHECK(quad(p, lr.target - k_far) == k_src + 4);
                    CHECK(p.branch_trap == k_far + 4);
                    CHECK(p.branch_target == callee);
                    check_trap(p, 4, callee);
                    CHECK(p.return_trap == 0);
                    CHECK(p.back_count == 2);
                    CHECK_FALSE(p.slot_pinned);
                }
            }
            SECTION("B: direct, or a trap beyond reach") {
                // B #0x40
                const std::uint32_t  b  = 0x1400'0010U;
                const std::uintptr_t to = k_src + 0x40;
                {
                    const auto [a, p] = plan(b, k_mid);
                    CHECK(slot_insn(p, 0).target == to);
                    CHECK(p.branch_trap == 0);
                }
                {
                    const auto [a, p] = plan(b, k_far);
                    CHECK(p.branch_trap == k_far);
                    CHECK(p.branch_target == to);
                    check_trap(p, 0, to);
                }
            }
        }

        TEST_CASE("arm64 slot of an indirect call is pinned", "[breakpoint]") {
            // BLR x3: its return address is the slot's.
            const auto [a, p] = plan(0xD63F'0060U, k_near);
            CHECK(word(p, 0) == 0xD63F'0060U);
            CHECK(p.slot_pinned);
            // BR x3 and RET are not calls.
            CHECK_FALSE(plan(0xD61F'0060U, k_near).p.slot_pinned);
            CHECK_FALSE(plan(0xD65F'03C0U, k_near).p.slot_pinned);
        }
    } // namespace a64
} // namespace
#endif

// The RV64 planner likewise, on every host whose Capstone carries the RISC-V module.
#ifdef SHNG_CAPSTONE_RISCV
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <span>
#    include <utility>

#    include <catch2/catch_test_macros.hpp>

#    include <shng/detail/engine.hpp>
#    include <shng/error.hpp>
#    include <shng/policy/alloc.hpp>

#    include "arch/rv64/breakpoint.hpp"
#    include "arch/rv64/jumps.hpp"
#    include "decode/decoder.hpp"

namespace {
    namespace rv {
        using namespace shng::detail;

        // Every address but k_beyond fits 32 bits, as in the relocator's tests.
        constexpr std::uintptr_t k_src = 0x1000'0000;
        // Inside the 12-bit branch field from k_src.
        constexpr std::uintptr_t k_near = k_src + 0x100;
        // 512 KiB away: outside the branch field, inside JAL reach.
        constexpr std::uintptr_t k_mid = k_src + 0x8'0000;
        // 1.75 GiB away, 16-aligned: outside JAL reach, inside AUIPC reach.
        constexpr std::uintptr_t k_far = 0x8000'0000;

        // Assembled by clang (--target=riscv64-linux-gnu -march=rv64gc).
        constexpr std::uint32_t k_nop        = 0x0000'0013U; // nop
        constexpr std::uint32_t k_addiw      = 0x0015'051BU; // addiw a0, a0, 1
        constexpr std::uint32_t k_c_addi     = 0x0505U;      // c.addi a0, 1
        constexpr std::uint32_t k_auipc_a0   = 0x0000'1517U; // auipc a0, 0x1
        constexpr std::uint32_t k_auipc_a0_0 = 0x0000'0517U; // auipc a0, 0
        constexpr std::uint32_t k_lw_a1_a0   = 0x0005'2583U; // lw a1, 0(a0)
        constexpr std::uint32_t k_addi_16    = 0x0105'0513U; // addi a0, a0, 0x10
        constexpr std::uint32_t k_beq_800    = 0x00B5'00E3U; // beq a0, a1, .+0x800
        constexpr std::uint32_t k_c_beqz_40  = 0xC121U;      // c.beqz a0, .+0x40
        constexpr std::uint32_t k_c_bnez_40  = 0xE121U;      // c.bnez a0, .+0x40
        constexpr std::uint32_t k_blt_800    = 0x00B5'40E3U; // blt a0, a1, .+0x800
        constexpr std::uint32_t k_bge_800    = 0x00B5'50E3U; // bge a0, a1, .+0x800
        constexpr std::uint32_t k_bltu_800   = 0x00B5'60E3U; // bltu a0, a1, .+0x800
        constexpr std::uint32_t k_bgeu_800   = 0x00B5'70E3U; // bgeu a0, a1, .+0x800
        constexpr std::uint32_t k_jal_ra_800 = 0x0010'00EFU; // jal ra, .+0x800
        constexpr std::uint32_t k_jal_t0_800 = 0x0010'02EFU; // jal t0, .+0x800
        constexpr std::uint32_t k_j_800      = 0x0010'006FU; // jal zero, .+0x800
        constexpr std::uint32_t k_c_j_100    = 0xA201U;      // c.j .+0x100
        constexpr std::uint32_t k_jalr_ra_a5 = 0x0007'80E7U; // jalr ra, 0(a5)
        constexpr std::uint32_t k_c_jalr_a5  = 0x9782U;      // c.jalr a5
        constexpr std::uint32_t k_jr_a5      = 0x0007'8067U; // jr a5
        constexpr std::uint32_t k_ret        = 0x0000'8067U; // ret
        constexpr std::uint32_t k_c_jr_a5    = 0x8782U;      // c.jr a5

        auto length_of(std::uint32_t w) -> std::size_t {
            return (w & 3U) == 3U ? 4 : 2;
        }

        auto le(std::uint32_t w) -> std::array<std::uint8_t, 4> {
            return {static_cast<std::uint8_t>(w),
                    static_cast<std::uint8_t>(w >> 8),
                    static_cast<std::uint8_t>(w >> 16),
                    static_cast<std::uint8_t>(w >> 24)};
        }

        auto decode_word(std::uint32_t w, std::uintptr_t pc) -> decode::insn {
            auto d = decode::decoder::open(decode::isa::rv64);
            REQUIRE(d.has_value());
            const auto b = le(w);
            auto       i = d->decode(pc, std::span {b}.first(length_of(w)));
            REQUIRE(i.has_value());
            return *i;
        }

        struct planned {
            breakpoint_analysis a;
            breakpoint_plan     p;
        };

        /// Plans a breakpoint on `w` at `at` (k_src unless given), with `next` after it, into a
        /// slot at `slot_at`.
        auto plan(std::uint32_t  w,
                  std::uintptr_t slot_at,
                  std::uintptr_t at   = k_src,
                  std::uint32_t  next = k_nop) -> planned {
            const decode::insn following = decode_word(next, at + length_of(w));
            const auto         a         = rv64::analyze_breakpoint(decode_word(w, at), &following);
            REQUIRE(a.has_value());
            const auto p = rv64::plan_breakpoint(
                *a,
                shng::alloc::allocation {.exec = slot_at, .write = slot_at, .size = a->slot_size});
            REQUIRE(p.has_value());
            return {.a = *a, .p = *p};
        }

        auto half(const breakpoint_plan &p, std::size_t off) -> std::uint32_t {
            REQUIRE(off + 2 <= p.slot_size);
            return static_cast<std::uint32_t>(p.slot.at(off)) |
                   (static_cast<std::uint32_t>(p.slot.at(off + 1)) << 8);
        }

        auto word(const breakpoint_plan &p, std::size_t off) -> std::uint32_t {
            return half(p, off) | (half(p, off + 2) << 16);
        }

        auto quad(const breakpoint_plan &p, std::size_t off) -> std::uint64_t {
            return word(p, off) | (static_cast<std::uint64_t>(word(p, off + 4)) << 32);
        }

        /// The slot instruction at `off`, decoded where it runs.
        auto slot_insn(const breakpoint_plan &p, std::size_t off) -> decode::insn {
            const std::uint32_t h = half(p, off);
            return decode_word((h & 3U) == 3U ? word(p, off) : h, p.slot_entry + off);
        }

        /// The address `from` maps back to, or 0 if it has no map.
        auto back_of(const breakpoint_plan &p, std::uintptr_t from) -> std::uintptr_t {
            for (const auto &m : std::span {p.back_maps}.first(p.back_count)) {
                if (m.from == from) {
                    return m.to;
                }
            }
            return 0;
        }

        /// A return trap at slot offset `off` that continues at `to`, 16-aligned, with every
        /// padding instruction before it from `from` on mapped to `to` as well.
        void check_trap(const breakpoint_plan &p,
                        std::size_t            from,
                        std::size_t            off,
                        std::uintptr_t         to) {
            CHECK((p.slot_entry + off) % rv64::k_return_trap_align == 0);
            CHECK(word(p, off) == rv64::k_ebreak);
            CHECK(word(p, off + 4) == rv64::k_return_marker);
            CHECK(quad(p, off + 8) == static_cast<std::uint64_t>(to));
            CHECK(back_of(p, p.slot_entry + off) == to);
            for (std::size_t at = from; at < off;) {
                const auto pad = slot_insn(p, at);
                CHECK(pad.kind == decode::kind::plain);
                CHECK(back_of(p, p.slot_entry + at) == to);
                at += pad.length;
            }
        }

        auto contains(const shng::alloc::near_range &r, std::uintptr_t at, std::size_t size)
            -> bool {
            return r.lo <= at && at + size <= r.hi;
        }

        TEST_CASE("rv64 trap is EBREAK over a 32-bit instruction", "[breakpoint]") {
            // 4-aligned, and 2 mod 4, where the store is not single-copy atomic.
            for (const std::uintptr_t at : {k_src, k_src + 2}) {
                const auto [a, p] = plan(k_addiw, k_near, at);
                CHECK(a.trap_size == 4);
                CHECK(p.trap_address == at);
                CHECK(p.trap_size == 4);
                CHECK(p.trap == le(rv64::k_ebreak));
                CHECK(p.original == le(k_addiw));
                CHECK(p.resume == at + 4);
            }
            CHECK(rv64::is_ebreak(0x0073, 0x0010));
            CHECK_FALSE(rv64::is_ebreak(0x0073, 0x0000)); // ecall
            CHECK_FALSE(rv64::is_ebreak(0x0013, 0x0010));
            // An odd address holds no instruction.
            auto odd = decode_word(k_nop, k_src);
            odd.address += 1;
            CHECK(rv64::analyze_breakpoint(odd, nullptr).error().code ==
                  shng::errc::invalid_argument);
        }

        TEST_CASE("rv64 slot for a 32-bit instruction must be 4-byte aligned", "[breakpoint]") {
            // Its padding and way back are 32-bit, which a core without the C extension
            // cannot run at 2 mod 4.
            const decode::insn following = decode_word(k_nop, k_src + 4);
            const auto a = rv64::analyze_breakpoint(decode_word(k_addiw, k_src), &following);
            REQUIRE(a.has_value());
            const auto at = k_far + 2;
            const auto p  = rv64::plan_breakpoint(
                *a,
                shng::alloc::allocation {.exec = at, .write = at, .size = a->slot_size});
            REQUIRE_FALSE(p.has_value());
            CHECK(p.error().code == shng::errc::invalid_argument);
            // A compressed instruction's copy may start there.
            const decode::insn next = decode_word(k_nop, k_src + 2);
            const auto         c    = rv64::analyze_breakpoint(decode_word(k_c_addi, k_src), &next);
            REQUIRE(c.has_value());
            CHECK(rv64::plan_breakpoint(
                      *c,
                      shng::alloc::allocation {.exec = at, .write = at, .size = c->slot_size})
                      .has_value());
        }

        TEST_CASE("rv64 trap is C.EBREAK over a compressed instruction", "[breakpoint]") {
            const auto [a, p] = plan(k_c_addi, k_near);
            CHECK(a.trap_size == 2);
            CHECK(p.trap_size == 2);
            // Only the compressed instruction is covered; the next one stays as it is.
            CHECK(p.trap[0] == 0x02);
            CHECK(p.trap[1] == 0x90);
            CHECK(p.original[0] == 0x05);
            CHECK(p.original[1] == 0x05);
            CHECK(rv64::is_ebreak(rv64::k_c_ebreak, 0));
            CHECK(p.resume == k_src + 2);
            // The copy stays compressed, and the JAL back follows it.
            CHECK(half(p, 0) == k_c_addi);
            const auto back = slot_insn(p, 2);
            CHECK(back.kind == decode::kind::rel_jump);
            CHECK(back.target == k_src + 2);
            CHECK(p.slot_size == 6);
            CHECK(back_of(p, k_near) == k_src);
            CHECK(back_of(p, k_near + 2) == k_src + 2);
        }

        TEST_CASE("rv64 slot ends in JAL when it reaches, else the return trap", "[breakpoint]") {
            {
                const auto [a, p] = plan(k_nop, k_near);
                CHECK(p.slot_entry == k_near);
                CHECK(p.resume == k_src + 4);
                CHECK(p.return_trap == 0);
                CHECK(p.branch_trap == 0);
                CHECK_FALSE(p.slot_pinned);
                REQUIRE(p.slot_size == 8);
                CHECK(word(p, 0) == k_nop);
                const auto back = slot_insn(p, 4);
                CHECK(back.kind == decode::kind::rel_jump);
                CHECK(back.reg == 0);
                CHECK(back.target == p.resume);
                CHECK(p.back_count == 2);
                CHECK(back_of(p, k_near) == k_src);
                CHECK(back_of(p, k_near + 4) == p.resume);
                // Within JAL reach is where the slot is tried first, and the far one is not.
                CHECK(contains(a.preferred_range, k_near, a.slot_size));
                CHECK(contains(a.preferred_range, k_mid, a.slot_size));
                CHECK_FALSE(contains(a.preferred_range, k_far, a.slot_size));
                CHECK(contains(a.slot_range, k_far, a.slot_size));
            }
            {
                // The trap goes on a 16-byte boundary, after NOPs that count as the trap.
                const auto [a, p] = plan(k_nop, k_far);
                CHECK(word(p, 0) == k_nop);
                CHECK(p.return_trap == k_far + 16);
                check_trap(p, 4, 16, k_src + 4);
                CHECK(p.slot_size == 32);
                CHECK(p.slot_size <= a.slot_size);
                CHECK(back_of(p, k_far) == k_src);
            }
            {
                // After a compressed copy the padding starts with a C.NOP.
                const auto [a, p] = plan(k_c_addi, k_far);
                CHECK(half(p, 0) == k_c_addi);
                CHECK(half(p, 2) == rv64::k_c_nop);
                CHECK(p.return_trap == k_far + 16);
                check_trap(p, 2, 16, k_src + 2);
            }
            {
                // A slot that does not start on 16 bytes still gets an aligned trap.
                const auto [a, p] = plan(k_nop, k_far + 8);
                CHECK(p.return_trap == k_far + 16);
                check_trap(p, 4, 8, k_src + 4);
            }
        }

        TEST_CASE("rv64 slot relocates AUIPC pairs and branches", "[breakpoint]") {
            SECTION("AUIPC: the value it computed at the target") {
                const std::uintptr_t value = k_src + 0x1000;
                {
                    // auipc a0, hi; addi a0, a0, lo, rebuilding the value from the slot.
                    const auto [a, p] = plan(k_auipc_a0, k_far);
                    const auto hi     = slot_insn(p, 0);
                    CHECK(hi.kind == decode::kind::pc_rel_addr);
                    CHECK(hi.reg == 10);
                    const std::uint32_t lo = word(p, 4);
                    CHECK((lo & 0xFFFFFU) == 0x5'0513U); // addi a0, a0, imm
                    const auto imm = static_cast<std::int32_t>(lo) >> 20;
                    CHECK(hi.target +
                              static_cast<std::uintptr_t>(static_cast<std::intptr_t>(imm)) ==
                          value);
                    CHECK(back_of(p, k_far) == k_src);
                    CHECK(back_of(p, k_far + 4) == k_src);
                    check_trap(p, 8, 16, k_src + 4);
                }
#    if UINTPTR_MAX > 0xFFFF'FFFFU
                {
                    // Beyond AUIPC reach (only a 64-bit host can name it): the value as a
                    // literal, loaded into a0 itself.
                    constexpr std::uintptr_t k_beyond = 0x1'8000'0000;
                    const auto [a, p]                 = plan(k_auipc_a0, k_beyond);
                    CHECK(word(p, 0) == k_auipc_a0_0);
                    const std::uint32_t load = word(p, 4);
                    CHECK((load & 0xFFFFFU) == 0x5'3503U); // ld a0, imm(a0)
                    CHECK(quad(p, load >> 20) == value);
                    CHECK(slot_insn(p, 8).kind == decode::kind::rel_jump);
                }
#    endif
                // A partner that addresses the hooked instruction itself would read the trap.
                const decode::insn reads_self = decode_word(k_lw_a1_a0, k_src + 4);
                CHECK(rv64::analyze_breakpoint(decode_word(k_auipc_a0_0, k_src), &reads_self)
                          .error()
                          .code == shng::errc::unsupported_instruction);
                // One that addresses something else is fine.
                const auto [a, p] = plan(k_auipc_a0_0, k_near, k_src, k_addi_16);
                const auto lo =
                    static_cast<std::intptr_t>(static_cast<std::int32_t>(word(p, 4)) >> 20);
                CHECK(slot_insn(p, 0).target + static_cast<std::uintptr_t>(lo) == k_src);
            }
            SECTION("conditional branch: direct, over a JAL, over a trap") {
                const std::uintptr_t taken = k_src + 0x800;
                {
                    const auto [a, p] = plan(k_beq_800, k_near);
                    const auto c      = slot_insn(p, 0);
                    CHECK(c.kind == decode::kind::cond_jump);
                    // beq a0, a1, whatever the displacement.
                    CHECK((word(p, 0) & 0x01FF'F07FU) == (k_beq_800 & 0x01FF'F07FU));
                    CHECK(c.target == taken);
                    CHECK(slot_insn(p, 4).target == k_src + 4);
                    CHECK(p.branch_trap == 0);
                }
                {
                    const auto [a, p] = plan(k_beq_800, k_mid);
                    // bne a0, a1 over the JAL.
                    const auto c = slot_insn(p, 0);
                    CHECK(((word(p, 0) >> 12) & 7U) == 1U);
                    CHECK(c.target == k_mid + 8);
                    const auto j = slot_insn(p, 4);
                    CHECK(j.kind == decode::kind::rel_jump);
                    CHECK(j.target == taken);
                    CHECK(back_of(p, k_mid) == k_src);
                    CHECK(back_of(p, k_mid + 4) == taken);
                    CHECK(slot_insn(p, 8).target == k_src + 4);
                    CHECK(p.branch_trap == 0);
                }
                {
                    const auto [a, p] = plan(k_beq_800, k_far);
                    // bne a0, a1 over the trap that stands for the taken branch.
                    const auto c = slot_insn(p, 0);
                    CHECK(((word(p, 0) >> 12) & 7U) == 1U);
                    CHECK(c.target == k_far + 32);
                    CHECK(p.branch_trap == k_far + 16);
                    CHECK(p.branch_target == taken);
                    check_trap(p, 4, 16, taken);
                    CHECK(p.return_trap == k_far + 32);
                    check_trap(p, 32, 32, k_src + 4);
                    CHECK(back_of(p, k_far) == k_src);
                }
                {
                    // c.beqz a0 is widened to beq a0, zero; inverted to bne.
                    const auto [a, p]     = plan(k_c_beqz_40, k_mid);
                    const std::uint32_t w = word(p, 0);
                    CHECK(((w >> 12) & 7U) == 1U);
                    CHECK(((w >> 15) & 0x1FU) == 10U);
                    CHECK(((w >> 20) & 0x1FU) == 0U);
                    CHECK(slot_insn(p, 4).target == k_src + 0x40);
                    CHECK(slot_insn(p, 8).target == k_src + 2);
                }
                {
                    // c.bnez a0 is widened to bne a0, zero; inverted to beq.
                    const auto [a, p]     = plan(k_c_bnez_40, k_mid);
                    const std::uint32_t w = word(p, 0);
                    CHECK(((w >> 12) & 7U) == 0U);
                    CHECK(((w >> 15) & 0x1FU) == 10U);
                    CHECK(((w >> 20) & 0x1FU) == 0U);
                    CHECK(slot_insn(p, 4).target == k_src + 0x40);
                    CHECK(slot_insn(p, 8).target == k_src + 2);
                }
                // BLT <-> BGE and BLTU <-> BGEU, over the JAL and over the trap.
                for (const auto &[w, inverse] : {std::pair {k_blt_800, 5U},
                                                 std::pair {k_bge_800, 4U},
                                                 std::pair {k_bltu_800, 7U},
                                                 std::pair {k_bgeu_800, 6U}}) {
                    for (const std::uintptr_t slot_at : {k_mid, k_far}) {
                        const auto [a, p]     = plan(w, slot_at);
                        const std::uint32_t c = word(p, 0);
                        CHECK(((c >> 12) & 7U) == inverse);
                        CHECK(((c >> 15) & 0x1FU) == 10U);
                        CHECK(((c >> 20) & 0x1FU) == 11U);
                    }
                }
            }
            SECTION("JAL with a link: the link from a literal, then the callee") {
                const std::uintptr_t callee = k_src + 0x800;
                for (const std::uint32_t call : {k_jal_ra_800, k_jal_t0_800}) {
                    const std::uint32_t rd = (call >> 7) & 0x1FU;
                    {
                        const auto [a, p] = plan(call, k_near);
                        CHECK(word(p, 0) == ((rd << 7) | 0x17U)); // auipc rd, 0
                        const std::uint32_t load = word(p, 4);
                        CHECK((load & 0xFFFFFU) == ((rd << 15) | (3U << 12) | (rd << 7) | 0x03U));
                        CHECK(quad(p, load >> 20) == k_src + 4);
                        const auto j = slot_insn(p, 8);
                        CHECK(j.kind == decode::kind::rel_jump);
                        CHECK(j.target == callee);
                        CHECK(p.return_trap == 0);
                        // Before the load rd may hold the slot's address and the thread is at
                        // the JAL; after it, rd is what the JAL would have left, so it is at
                        // the callee's entry.
                        CHECK(back_of(p, k_near) == k_src);
                        CHECK(back_of(p, k_near + 4) == k_src);
                        CHECK(back_of(p, k_near + 8) == callee);
                        CHECK(p.back_count == 3);
                        CHECK_FALSE(p.slot_pinned);
                    }
                    {
                        const auto [a, p]        = plan(call, k_far);
                        const std::uint32_t load = word(p, 4);
                        CHECK(quad(p, load >> 20) == k_src + 4);
                        CHECK(p.branch_trap == k_far + 16);
                        CHECK(p.branch_target == callee);
                        check_trap(p, 8, 16, callee);
                        CHECK(p.return_trap == 0);
                        CHECK_FALSE(p.slot_pinned);
                    }
                }
            }
            SECTION("JAL without a link and C.J: direct, or a trap beyond reach") {
                for (const std::uint32_t j : {k_j_800, k_c_j_100}) {
                    const std::uintptr_t to = k_src + (j == k_j_800 ? 0x800 : 0x100);
                    {
                        const auto [a, p] = plan(j, k_mid);
                        const auto jump   = slot_insn(p, 0);
                        CHECK(jump.kind == decode::kind::rel_jump);
                        CHECK(jump.target == to);
                        CHECK(p.branch_trap == 0);
                    }
                    {
                        const auto [a, p] = plan(j, k_far);
                        CHECK(p.branch_trap == k_far);
                        CHECK(p.branch_target == to);
                        check_trap(p, 0, 0, to);
                    }
                }
            }
        }

        TEST_CASE("rv64 slot of an indirect call is pinned", "[breakpoint]") {
            // Its return address is the slot's.
            for (const std::uint32_t call : {k_jalr_ra_a5, k_c_jalr_a5}) {
                const auto [a, p] = plan(call, k_near);
                CHECK(p.slot_pinned);
                CHECK(half(p, 0) == (call & 0xFFFFU));
            }
            // Jumps through a register, returns included, are not calls.
            for (const std::uint32_t jump : {k_jr_a5, k_ret, k_c_jr_a5}) {
                CHECK_FALSE(plan(jump, k_near).p.slot_pinned);
            }
        }
    } // namespace rv
} // namespace
#endif

// The ARM32 planner likewise, on every host whose Capstone carries the ARM module. Inputs are
// llvm-mc encodings (--triple=armv7a-linux-gnueabihf or thumbv7a-linux-gnueabihf); a T32
// instruction is given in decode::insn::raw layout, first halfword in bits 15:0.
#ifdef SHNG_CAPSTONE_ARM32
#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <span>
#    include <vector>

#    include <catch2/catch_test_macros.hpp>

#    include <shng/detail/engine.hpp>
#    include <shng/error.hpp>
#    include <shng/policy/alloc.hpp>

#    include "arch/arm32/breakpoint.hpp"
#    include "arch/arm32/jumps.hpp"
#    include "arch/arm32/relocate.hpp"
#    include "decode/decoder.hpp"

namespace {
    namespace a32 {
        using namespace shng::detail;

        constexpr std::uintptr_t k_src = 0x1000'0000;
        // Inside every branch field but CBZ's.
        constexpr std::uintptr_t k_near = k_src + 0x1000;
        // 1.75 GiB away: out of reach of every ARM32 branch.
        constexpr std::uintptr_t k_far = 0x8000'0000;

        // A32.
        constexpr std::uint32_t k_a_add     = 0xE280'0001U; // add r0, r0, #1
        constexpr std::uint32_t k_a_nop     = 0xE320'F000U; // nop
        constexpr std::uint32_t k_a_ldr_r1  = 0xE59F'1008U; // ldr r1, [pc, #8]
        constexpr std::uint32_t k_a_adr_r0  = 0xE28F'0008U; // adr r0, #8
        constexpr std::uint32_t k_a_bl      = 0xEB00'0040U; // bl #0x100
        constexpr std::uint32_t k_a_blne    = 0x1B00'0040U; // blne #0x100
        constexpr std::uint32_t k_a_blx_imm = 0xFA00'0040U; // blx #0x100
        constexpr std::uint32_t k_a_bne     = 0x1A00'0010U; // bne #64
        constexpr std::uint32_t k_a_b_self  = 0xEAFF'FFFEU; // b .
        constexpr std::uint32_t k_a_blx_r3  = 0xE12F'FF33U; // blx r3
        constexpr std::uint32_t k_a_bx_lr   = 0xE12F'FF1EU; // bx lr
        // A32 `ldr<c> pc, [pc, #-4]`, condition in bits 31:28.
        constexpr std::uint32_t k_a_ldr_pc = 0x051F'F004U;

        // T32.
        constexpr std::uint32_t k_t_add_w   = 0x0001'F100U; // add.w r0, r0, #1
        constexpr std::uint32_t k_t_adds    = 0x1840U;      // adds r0, r0, r1
        constexpr std::uint32_t k_t_nop_w   = 0x8000'F3AFU; // nop.w
        constexpr std::uint32_t k_t_ldr_r1  = 0x4902U;      // ldr r1, [pc, #8]
        constexpr std::uint32_t k_t_adr_r0  = 0xA002U;      // adr r0, #8
        constexpr std::uint32_t k_t_bl      = 0xF880'F000U; // bl #0x100
        constexpr std::uint32_t k_t_blx_imm = 0xE880'F000U; // blx #0x100
        constexpr std::uint32_t k_t_bne_n   = 0xD120U;      // bne.n #64
        constexpr std::uint32_t k_t_cbz     = 0xB143U;      // cbz r3, #16
        constexpr std::uint32_t k_t_b_self  = 0xE7FEU;      // b.n .
        constexpr std::uint32_t k_t_blx_r3  = 0x4798U;      // blx r3
        constexpr std::uint32_t k_t_it_eq   = 0xBF08U;      // it eq
        constexpr std::uint32_t k_t_ldr_w   = 0xF8DFU;      // ldr.w rt, [pc, #imm], first half

        constexpr std::uint8_t k_lr = 14;
        constexpr std::uint8_t k_pc = 15;
        /// The literal every literal load in these cases reads.
        constexpr std::uint32_t k_literal = 0x1234'5678U;

        auto t32_length(std::uint32_t raw) -> std::size_t {
            return ((raw & 0xFFFFU) >> 11) >= 0x1DU ? 4 : 2;
        }

        auto decode_at(std::uint32_t raw, std::uintptr_t pc, bool thumb) -> decode::insn {
            auto d = decode::decoder::open(thumb ? decode::isa::thumb : decode::isa::arm);
            REQUIRE(d.has_value());
            const std::array<std::uint8_t, 4> b {static_cast<std::uint8_t>(raw),
                                                 static_cast<std::uint8_t>(raw >> 8),
                                                 static_cast<std::uint8_t>(raw >> 16),
                                                 static_cast<std::uint8_t>(raw >> 24)};
            auto i = d->decode(pc, std::span {b}.first(thumb ? t32_length(raw) : 4));
            REQUIRE(i.has_value());
            return *i;
        }

        /// The bytes literal_window_of(i) covers, each a byte of k_literal repeated.
        auto literals_for(const decode::insn &i) -> std::vector<std::uint8_t> {
            const auto                window = arm32::literal_window_of(std::span {&i, 1});
            std::vector<std::uint8_t> out(window.size);
            for (std::size_t n = 0; n < out.size(); ++n) {
                out.at(n) = static_cast<std::uint8_t>(k_literal >> (8 * (n % 4)));
            }
            return out;
        }

        struct planned {
            breakpoint_analysis a;
            breakpoint_plan     p;
            bool                thumb {};
        };

        void check_fall_through(const planned &s);

        /// Plans a breakpoint on `raw` at `at` in the given state into a slot at `slot_at`.
        auto plan(std::uint32_t raw, std::uintptr_t slot_at, bool thumb, std::uintptr_t at = k_src)
            -> planned {
            const decode::insn i        = decode_at(raw, at, thumb);
            const auto         literals = literals_for(i);
            const auto         a        = arm32::analyze_breakpoint(i, literals);
            REQUIRE(a.has_value());
            const auto p = arm32::plan_breakpoint(
                *a,
                shng::alloc::allocation {.exec = slot_at, .write = slot_at, .size = a->slot_size},
                literals);
            REQUIRE(p.has_value());
            CHECK(p->slot_size <= a->slot_size);
            const planned out {.a = *a, .p = *p, .thumb = thumb};
            check_fall_through(out);
            return out;
        }

        auto half(const planned &s, std::size_t off) -> std::uint32_t {
            REQUIRE(off + 2 <= s.p.slot_size);
            return static_cast<std::uint32_t>(s.p.slot.at(off)) |
                   (static_cast<std::uint32_t>(s.p.slot.at(off + 1)) << 8);
        }

        auto word(const planned &s, std::size_t off) -> std::uint32_t {
            return half(s, off) | (half(s, off + 2) << 16);
        }

        /// Where the slot runs.
        auto base(const planned &s) -> std::uintptr_t {
            return s.p.slot_entry & ~std::uintptr_t {1};
        }

        /// The slot instruction at `off`, decoded where it runs, in the slot's state.
        auto slot_insn(const planned &s, std::size_t off) -> decode::insn {
            const std::uint32_t h = half(s, off);
            if (s.thumb && t32_length(h) == 2) {
                return decode_at(h, base(s) + off, true);
            }
            return decode_at(word(s, off), base(s) + off, s.thumb);
        }

        /// The word a literal load at slot offset `off` reads.
        auto loaded(const planned &s, std::size_t off) -> std::uint32_t {
            const decode::insn i = slot_insn(s, off);
            REQUIRE(i.kind == decode::kind::pc_rel_load);
            REQUIRE(i.target >= base(s));
            return word(s, i.target - base(s));
        }

        /// The address `from` maps back to, or 0 if it has no map.
        auto back_of(const planned &s, std::uintptr_t from) -> std::uintptr_t {
            for (const auto &m : std::span {s.p.back_maps}.first(s.p.back_count)) {
                if (m.from == from) {
                    return m.to;
                }
            }
            return 0;
        }

        /// The way back at slot offset `off` to `to` (bit 0 clear): `B`/`B.W` when `branch`,
        /// else `LDR pc` from a literal holding `to` with the slot's state, all mapped to `to`.
        void check_jump(const planned &s, std::size_t off, std::uintptr_t to, bool branch) {
            const std::uintptr_t state = s.thumb ? 1U : 0U;
            if (branch) {
                const decode::insn b = slot_insn(s, off);
                CHECK(b.kind == decode::kind::rel_jump);
                CHECK(b.length == 4);
                CHECK(b.target == to);
                CHECK(back_of(s, base(s) + off) == to);
                return;
            }
            if (s.thumb && (base(s) + off) % 4 != 0) {
                CHECK(half(s, off) == arm32::k_nop_t16);
                CHECK(back_of(s, base(s) + off) == to);
                off += 2;
            }
            const decode::insn ldr = slot_insn(s, off);
            CHECK(ldr.kind == decode::kind::pc_rel_load);
            CHECK(ldr.reg == k_pc);
            CHECK(loaded(s, off) == (to | state));
            CHECK(back_of(s, base(s) + off) == to);
        }

        auto contains(const shng::alloc::near_range &r, std::uintptr_t at, std::size_t size)
            -> bool {
            return r.lo <= at && at + size <= r.hi;
        }

        /// Walks the slot from its entry as a thread whose every condition fails would, up to
        /// the first unconditional pc write, and checks that it never executes a literal: a
        /// word a load it passed reads.
        void check_fall_through(const planned &s) {
            std::vector<std::size_t> literals;
            for (std::size_t off = 0; off < s.p.slot_size;) {
                CAPTURE(off);
                for (const std::size_t l : literals) {
                    REQUIRE((off < l || off >= l + 4));
                }
                const decode::insn i = slot_insn(s, off);
                if (i.kind == decode::kind::pc_rel_load) {
                    literals.push_back(i.target - base(s));
                }
                if (i.ends_flow) {
                    return;
                }
                off += i.length;
            }
            FAIL("the slot runs off its end");
        }

        TEST_CASE("a32 trap is the step-7 UDF", "[breakpoint]") {
            const auto s = plan(k_a_add, k_near, false);
            CHECK(s.a.trap_size == 4);
            CHECK(s.p.trap_address == k_src);
            CHECK(s.p.trap_size == 4);
            CHECK(s.p.trap == std::array<std::uint8_t, 4> {0xF8, 0x34, 0xF5, 0xE7});
            CHECK(s.p.original == std::array<std::uint8_t, 4> {0x01, 0x00, 0x80, 0xE2});
            CHECK(s.p.resume == k_src + 4);
            CHECK(s.p.slot_entry == k_near);
            CHECK(arm32::is_udf_a32(arm32::k_trap_a32));
            // Claimed by Linux (ptrace and uprobes, with any condition), by FreeBSD, or emitted by
            // compilers and the kernel's BUG.
            for (const std::uint32_t claimed : {0x07F0'01F0U,
                                                0x07F0'01F9U,
                                                0x07F0'01FAU,
                                                0x07F0'01F8U,
                                                0x07F0'01F2U,
                                                0x07FF'DEFEU,
                                                0x07FF'DEFFU,
                                                0x07FF'FFF0U,
                                                0x07FF'FFFFU,
                                                0x07F0'00F0U}) {
                CHECK((arm32::k_trap_a32 & 0x0FFF'FFFFU) != claimed);
            }
            CHECK_FALSE(arm32::is_udf_a32(k_a_add));
            // An A32 instruction is word-aligned.
            auto odd = decode_at(k_a_nop, k_src, false);
            odd.address += 2;
            CHECK(arm32::analyze_breakpoint(odd, {}).error().code == shng::errc::invalid_argument);
        }

        TEST_CASE("t32 trap is the 16-bit UDF over the first halfword of a 32-bit instruction",
                  "[breakpoint]") {
            // 4-aligned and 2 mod 4.
            for (const std::uintptr_t at : {k_src, k_src + 2}) {
                const auto s = plan(k_t_add_w, k_near, true, at);
                CHECK(s.a.trap_size == 2);
                CHECK(s.p.trap_address == at);
                CHECK(s.p.trap_size == 2);
                CHECK(s.p.trap[0] == 0x53);
                CHECK(s.p.trap[1] == 0xDE);
                // The first halfword only; the second stays and is never reached.
                CHECK(s.p.original[0] == 0x00);
                CHECK(s.p.original[1] == 0xF1);
                CHECK(s.p.resume == at + 4);
                CHECK(s.p.slot_entry == (k_near | 1U));
                CHECK(word(s, 0) == k_t_add_w);
            }
            {
                const auto s = plan(k_t_adds, k_near, true);
                CHECK(s.p.trap_size == 2);
                CHECK(s.p.resume == k_src + 2);
                CHECK(half(s, 0) == k_t_adds);
            }
            CHECK(arm32::is_udf_t16(arm32::k_trap_t16));
            for (const std::uint16_t claimed :
                 std::to_array<std::uint16_t>({0xDE00, 0xDE01, 0xDE02, 0xDE18, 0xDEFE, 0xDEFF})) {
                CHECK(arm32::k_trap_t16 != claimed);
            }
            CHECK(arm32::is_udf_t32(0xF7F0U, 0xA000U));
            CHECK_FALSE(arm32::is_udf_t32(0xF7F0U, 0x8000U));
            CHECK_FALSE(arm32::is_udf_t16(static_cast<std::uint16_t>(k_t_adds)));
        }

        TEST_CASE("IT instruction is refused", "[breakpoint]") {
            const auto i = decode_at(k_t_it_eq, k_src, true);
            REQUIRE(i.it_mask != 0);
            CHECK(arm32::analyze_breakpoint(i, {}).error().code ==
                  shng::errc::unsupported_instruction);
            // So is the ADD of a Thumb PIC pair, whose value depends on where it runs.
            CHECK(arm32::analyze_breakpoint(decode_at(0x4478U, k_src, true), {}).error().code ==
                  shng::errc::unsupported_instruction);
        }

        TEST_CASE("slot ends in B/B.W, else LDR pc, in the target's state", "[breakpoint]") {
            SECTION("A32") {
                {
                    const auto s = plan(k_a_nop, k_near, false);
                    CHECK(word(s, 0) == k_a_nop);
                    check_jump(s, 4, k_src + 4, true);
                    CHECK(s.p.slot_size == 8);
                    CHECK(s.p.return_trap == 0);
                    CHECK(s.p.branch_trap == 0);
                    CHECK_FALSE(s.p.slot_pinned);
                    CHECK(back_of(s, k_near) == k_src);
                    CHECK(contains(s.a.preferred_range, k_near, s.a.slot_size));
                    CHECK_FALSE(contains(s.a.preferred_range, k_far, s.a.slot_size));
                    CHECK(contains(s.a.slot_range, k_far, s.a.slot_size));
                }
                {
                    const auto s = plan(k_a_nop, k_far, false);
                    CHECK(word(s, 0) == k_a_nop);
                    CHECK(word(s, 4) == (0xE000'0000U | k_a_ldr_pc));
                    check_jump(s, 4, k_src + 4, false);
                    CHECK(s.p.slot_size == 12);
                    CHECK(s.p.return_trap == 0);
                }
            }
            SECTION("T32, the slot at both alignments") {
                for (const std::uintptr_t off : {0U, 2U}) {
                    CAPTURE(off);
                    {
                        const auto s = plan(k_t_nop_w, k_near + off, true);
                        CHECK(s.p.slot_entry == ((k_near + off) | 1U));
                        CHECK(word(s, 0) == k_t_nop_w);
                        check_jump(s, 4, k_src + 4, true);
                        CHECK(s.p.slot_size == 8);
                        CHECK(back_of(s, k_near + off) == k_src);
                    }
                    {
                        const auto s = plan(k_t_nop_w, k_far + off, true);
                        CHECK(word(s, 0) == k_t_nop_w);
                        check_jump(s, 4, k_src + 4, false);
                        // LDR.W pc and its literal, after a NOP that word-aligns the literal.
                        CHECK(s.p.slot_size == (off == 0 ? 12U : 14U));
                        CHECK(s.p.return_trap == 0);
                    }
                }
            }
        }

        TEST_CASE("slot relocates a literal load and ADR", "[breakpoint]") {
            SECTION("A32") {
                const auto ldr = plan(k_a_ldr_r1, k_far, false);
                CHECK(slot_insn(ldr, 0).reg == 1);
                CHECK(loaded(ldr, 0) == k_literal);
                check_jump(ldr, 4, k_src + 4, false);
                CHECK(back_of(ldr, k_far) == k_src);

                const auto adr = plan(k_a_adr_r0, k_far, false);
                CHECK(slot_insn(adr, 0).reg == 0);
                CHECK(loaded(adr, 0) == k_src + 16);
                check_jump(adr, 4, k_src + 4, false);
            }
            SECTION("T32") {
                for (const std::uintptr_t at : {k_src, k_src + 2}) {
                    CAPTURE(at);
                    // A 16-bit literal load becomes LDR.W.
                    const auto ldr = plan(k_t_ldr_r1, k_far, true, at);
                    CHECK(half(ldr, 0) == k_t_ldr_w);
                    CHECK(slot_insn(ldr, 0).reg == 1);
                    CHECK(loaded(ldr, 0) == k_literal);
                    check_jump(ldr, 4, at + 2, false);

                    const auto adr = plan(k_t_adr_r0, k_far, true, at);
                    CHECK(slot_insn(adr, 0).reg == 0);
                    CHECK(loaded(adr, 0) == ((at + 4) & ~std::uintptr_t {3}) + 8);
                }
            }
        }

        TEST_CASE("slot emulates BL and BLX imm so lr holds the original return address",
                  "[breakpoint]") {
            SECTION("A32 BL, BL<c> and BLX imm") {
                const std::uintptr_t callee = k_src + 8 + 0x100;
                {
                    // ldr lr, =ret; b callee; b ret; .word ret
                    const auto s = plan(k_a_bl, k_near, false);
                    CHECK(slot_insn(s, 0).reg == k_lr);
                    CHECK(loaded(s, 0) == k_src + 4);
                    const decode::insn b = slot_insn(s, 4);
                    CHECK(b.kind == decode::kind::rel_jump);
                    CHECK(b.target == callee);
                    check_jump(s, 8, k_src + 4, true);
                    // Stopped before or after the lr load, a thread re-runs the call.
                    CHECK(back_of(s, k_near) == k_src);
                    CHECK(back_of(s, k_near + 4) == k_src);
                    CHECK_FALSE(s.p.slot_pinned);
                    CHECK(contains(s.a.preferred_range, k_near, s.a.slot_size));
                }
                {
                    // Out of reach: ldr pc, =callee instead of the B.
                    const auto s = plan(k_a_bl, k_far, false);
                    CHECK(loaded(s, 0) == k_src + 4);
                    CHECK(word(s, 4) == (0xE000'0000U | k_a_ldr_pc));
                    CHECK(word(s, 8) == callee);
                    CHECK(back_of(s, k_far + 4) == k_src);
                    check_jump(s, 12, k_src + 4, false);
                }
                {
                    // Conditional: both halves keep the condition, and the way back follows.
                    const auto s = plan(k_a_blne, k_near, false);
                    CHECK((word(s, 0) >> 28) == 1U);
                    CHECK(loaded(s, 0) == k_src + 4);
                    CHECK((word(s, 4) >> 28) == 1U);
                    CHECK(slot_insn(s, 4).target == callee);
                    check_jump(s, 8, k_src + 4, true);
                    // Out of reach: beq over ldr lr, =ret; ldr pc, =callee, never into the literal.
                    const auto         f    = plan(k_a_blne, k_far, false);
                    const decode::insn skip = slot_insn(f, 0);
                    CHECK(skip.kind == decode::kind::cond_jump);
                    CHECK(skip.cond == 0);
                    CHECK(skip.target == k_far + 16);
                    CHECK((word(f, 4) >> 28) == 0xEU);
                    CHECK(loaded(f, 4) == k_src + 4);
                    CHECK(word(f, 8) == (0xE000'0000U | k_a_ldr_pc));
                    CHECK(word(f, 12) == callee);
                    for (const std::uintptr_t at : {k_far, k_far + 4, k_far + 8}) {
                        CHECK(back_of(f, at) == k_src);
                    }
                    check_jump(f, 16, k_src + 4, false);
                }
                {
                    // To Thumb: the literal carries the callee's state.
                    const auto s = plan(k_a_blx_imm, k_near, false);
                    CHECK(loaded(s, 0) == k_src + 4);
                    CHECK(word(s, 4) == (0xE000'0000U | k_a_ldr_pc));
                    CHECK(word(s, 8) == (callee | 1U));
                    CHECK(back_of(s, k_near + 4) == k_src);
                }
            }
            SECTION("T32 BL and BLX imm") {
                for (const std::uintptr_t at : {k_src, k_src + 2}) {
                    CAPTURE(at);
                    const std::uintptr_t callee = at + 4 + 0x100;
                    {
                        // ldr.w lr, =ret | 1; b.w callee; b.w ret; .word ret | 1
                        const auto s = plan(k_t_bl, k_near, true, at);
                        CHECK(slot_insn(s, 0).reg == k_lr);
                        CHECK(loaded(s, 0) == ((at + 4) | 1U));
                        const decode::insn b = slot_insn(s, 4);
                        CHECK(b.kind == decode::kind::rel_jump);
                        CHECK(b.target == callee);
                        CHECK(back_of(s, k_near) == at);
                        CHECK(back_of(s, k_near + 4) == at);
                        check_jump(s, 8, at + 4, true);
                    }
                    {
                        const auto s = plan(k_t_bl, k_far + 2, true, at);
                        CHECK(loaded(s, 0) == ((at + 4) | 1U));
                        // nop; ldr.w pc, =callee | 1, both mapped to the call.
                        CHECK(half(s, 4) == arm32::k_nop_t16);
                        CHECK(back_of(s, k_far + 6) == at);
                        CHECK(slot_insn(s, 6).reg == k_pc);
                        CHECK(loaded(s, 6) == (callee | 1U));
                        CHECK(back_of(s, k_far + 8) == at);
                    }
                    {
                        // To A32: the literal is word-aligned and has bit 0 clear.
                        const auto           s  = plan(k_t_blx_imm, k_near, true, at);
                        const std::uintptr_t to = ((at + 4) & ~std::uintptr_t {3}) + 0x100;
                        CHECK(loaded(s, 0) == ((at + 4) | 1U));
                        CHECK(slot_insn(s, 4).reg == k_pc);
                        CHECK(loaded(s, 4) == to);
                    }
                }
            }
        }

        TEST_CASE("slot re-encodes branches to their original targets", "[breakpoint]") {
            SECTION("A32 B<c>, and b . back to the trap") {
                const std::uintptr_t to = k_src + 8 + 0x40;
                {
                    const auto         s = plan(k_a_bne, k_near, false);
                    const decode::insn b = slot_insn(s, 0);
                    CHECK(b.kind == decode::kind::cond_jump);
                    CHECK(b.cond == 1);
                    CHECK(b.target == to);
                    CHECK(back_of(s, k_near) == k_src);
                    check_jump(s, 4, k_src + 4, true);
                }
                {
                    // beq over ldr pc, =target, never into the literal.
                    const auto         s    = plan(k_a_bne, k_far, false);
                    const decode::insn skip = slot_insn(s, 0);
                    CHECK(skip.kind == decode::kind::cond_jump);
                    CHECK(skip.cond == 0);
                    CHECK(skip.target == k_far + 12);
                    CHECK(back_of(s, k_far) == k_src);
                    check_jump(s, 4, to, false);
                    check_jump(s, 12, k_src + 4, false);
                }
                {
                    // Taken again, it reaches the trap again.
                    const auto s = plan(k_a_b_self, k_near, false);
                    CHECK(slot_insn(s, 0).target == k_src);
                }
            }
            SECTION("T32 B<c>, CBZ, and b . back to the trap") {
                const std::uintptr_t to = k_src + 4 + 0x40;
                {
                    const auto         s = plan(k_t_bne_n, k_near, true);
                    const decode::insn b = slot_insn(s, 0);
                    CHECK(b.length == 4);
                    CHECK(b.kind == decode::kind::cond_jump);
                    CHECK(b.cond == 1);
                    CHECK(b.target == to);
                    check_jump(s, 4, k_src + 2, true);
                }
                for (const std::uintptr_t off : {0U, 2U}) {
                    CAPTURE(off);
                    // beq.n over the far form, which goes to the branch target.
                    const auto         s   = plan(k_t_bne_n, k_far + off, true);
                    const decode::insn inv = slot_insn(s, 0);
                    CHECK(inv.length == 2);
                    CHECK(inv.cond == 0);
                    CHECK(back_of(s, k_far + off) == k_src);
                    check_jump(s, 2, to, false);
                    const std::size_t after = 2 + arm32::abs_jump_size(k_far + off + 2, true);
                    CHECK(inv.target == k_far + off + after);
                    check_jump(s, after, k_src + 2, false);
                }
                {
                    // cbnz r3 over b.w to cbz's target.
                    const std::uintptr_t cbz_to = k_src + 4 + 16;
                    const auto           s      = plan(k_t_cbz, k_near, true);
                    const decode::insn   inv    = slot_insn(s, 0);
                    CHECK(half(s, 0) == 0xB90BU);
                    CHECK(inv.reg == 3);
                    CHECK(inv.target == k_near + 6);
                    CHECK(back_of(s, k_near) == k_src);
                    check_jump(s, 2, cbz_to, true);
                    check_jump(s, 6, k_src + 2, true);
                    const auto f = plan(k_t_cbz, k_far, true);
                    check_jump(f, 2, cbz_to, false);
                }
                {
                    const auto s = plan(k_t_b_self, k_near, true);
                    check_jump(s, 0, k_src, true);
                }
            }
        }

        TEST_CASE("slot of BLX register is pinned", "[breakpoint]") {
            // Its return address is the slot's.
            const auto a = plan(k_a_blx_r3, k_near, false);
            CHECK(a.p.slot_pinned);
            CHECK(word(a, 0) == k_a_blx_r3);
            const auto t = plan(k_t_blx_r3, k_near, true);
            CHECK(t.p.slot_pinned);
            CHECK(half(t, 0) == k_t_blx_r3);
            // A return is no call.
            CHECK_FALSE(plan(k_a_bx_lr, k_near, false).p.slot_pinned);
        }
    } // namespace a32
} // namespace
#endif
