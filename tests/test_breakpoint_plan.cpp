#include <safetyhook-ng/config.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)

#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <span>
#    include <vector>

#    include <catch2/catch_test_macros.hpp>

#    include <safetyhook-ng/detail/engine.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>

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

#    include <safetyhook-ng/detail/engine.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>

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
