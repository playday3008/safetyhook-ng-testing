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
