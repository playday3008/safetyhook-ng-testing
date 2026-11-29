#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <type_traits>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>

#include "arch/x86/stubs/mid_stubs.inc"

namespace {
    namespace stubs = shng::detail::x86::stubs;

    // Lanes are C arrays, as in cursey/safetyhook, so callbacks written against it (such as
    // `ctx.xmm0.f32[0] = x`) stay clean under cppcoreguidelines checks that flag
    // std::array::operator[].
    static_assert(std::is_same_v<decltype(shng::x86::xmm::u8), std::uint8_t[16]>);
    static_assert(std::is_same_v<decltype(shng::x86::xmm::u16), std::uint16_t[8]>);
    static_assert(std::is_same_v<decltype(shng::x86::xmm::u32), std::uint32_t[4]>);
    static_assert(std::is_same_v<decltype(shng::x86::xmm::u64), std::uint64_t[2]>);
    static_assert(std::is_same_v<decltype(shng::x86::xmm::f32), float[4]>);
    static_assert(std::is_same_v<decltype(shng::x86::xmm::f64), double[2]>);

#if defined(SHNG_ARCH_X64)
    using shng::x86::context64;
    static_assert(std::is_same_v<shng::context, context64>);
    static_assert(std::is_standard_layout_v<context64>);
    static_assert(sizeof(shng::x86::xmm) == 16);

    namespace win64 = stubs::win64_frame;
    static_assert(sizeof(context64) == win64::size);
    static_assert(offsetof(context64, xmm0) == win64::xmm0);
    static_assert(offsetof(context64, xmm15) == win64::xmm0 + (15 * 16));
    static_assert(offsetof(context64, rflags) == win64::rflags);
    static_assert(offsetof(context64, r15) == win64::r15);
    static_assert(offsetof(context64, r14) == win64::r14);
    static_assert(offsetof(context64, r13) == win64::r13);
    static_assert(offsetof(context64, r12) == win64::r12);
    static_assert(offsetof(context64, r11) == win64::r11);
    static_assert(offsetof(context64, r10) == win64::r10);
    static_assert(offsetof(context64, r9) == win64::r9);
    static_assert(offsetof(context64, r8) == win64::r8);
    static_assert(offsetof(context64, rdi) == win64::rdi);
    static_assert(offsetof(context64, rsi) == win64::rsi);
    static_assert(offsetof(context64, rdx) == win64::rdx);
    static_assert(offsetof(context64, rcx) == win64::rcx);
    static_assert(offsetof(context64, rbx) == win64::rbx);
    static_assert(offsetof(context64, rax) == win64::rax);
    static_assert(offsetof(context64, rbp) == win64::rbp);
    static_assert(offsetof(context64, rsp) == win64::rsp);
    static_assert(offsetof(context64, trampoline_rsp) == win64::trampoline_rsp);
    static_assert(offsetof(context64, rip) == win64::rip);

    namespace sysv64 = stubs::sysv64_frame;
    static_assert(sizeof(context64) == sysv64::size);
    static_assert(offsetof(context64, xmm0) == sysv64::xmm0);
    static_assert(offsetof(context64, xmm15) == sysv64::xmm0 + (15 * 16));
    static_assert(offsetof(context64, rflags) == sysv64::rflags);
    static_assert(offsetof(context64, r15) == sysv64::r15);
    static_assert(offsetof(context64, r14) == sysv64::r14);
    static_assert(offsetof(context64, r13) == sysv64::r13);
    static_assert(offsetof(context64, r12) == sysv64::r12);
    static_assert(offsetof(context64, r11) == sysv64::r11);
    static_assert(offsetof(context64, r10) == sysv64::r10);
    static_assert(offsetof(context64, r9) == sysv64::r9);
    static_assert(offsetof(context64, r8) == sysv64::r8);
    static_assert(offsetof(context64, rdi) == sysv64::rdi);
    static_assert(offsetof(context64, rsi) == sysv64::rsi);
    static_assert(offsetof(context64, rdx) == sysv64::rdx);
    static_assert(offsetof(context64, rcx) == sysv64::rcx);
    static_assert(offsetof(context64, rbx) == sysv64::rbx);
    static_assert(offsetof(context64, rax) == sysv64::rax);
    static_assert(offsetof(context64, rbp) == sysv64::rbp);
    static_assert(offsetof(context64, rsp) == sysv64::rsp);
    static_assert(offsetof(context64, trampoline_rsp) == sysv64::trampoline_rsp);
    static_assert(offsetof(context64, rip) == sysv64::rip);
#elif defined(SHNG_ARCH_X86)
    using shng::x86::context32;
    static_assert(std::is_same_v<shng::context, context32>);
    static_assert(std::is_standard_layout_v<context32>);
    static_assert(sizeof(shng::x86::xmm) == 16);

    namespace win32 = stubs::win32_frame;
    static_assert(sizeof(context32) == win32::size);
    static_assert(offsetof(context32, xmm0) == win32::xmm0);
    static_assert(offsetof(context32, xmm7) == win32::xmm0 + (7 * 16));
    static_assert(offsetof(context32, eflags) == win32::eflags);
    static_assert(offsetof(context32, edi) == win32::edi);
    static_assert(offsetof(context32, esi) == win32::esi);
    static_assert(offsetof(context32, edx) == win32::edx);
    static_assert(offsetof(context32, ecx) == win32::ecx);
    static_assert(offsetof(context32, ebx) == win32::ebx);
    static_assert(offsetof(context32, eax) == win32::eax);
    static_assert(offsetof(context32, ebp) == win32::ebp);
    static_assert(offsetof(context32, esp) == win32::esp);
    static_assert(offsetof(context32, trampoline_esp) == win32::trampoline_esp);
    static_assert(offsetof(context32, eip) == win32::eip);

    namespace sysv32 = stubs::sysv32_frame;
    static_assert(sizeof(context32) == sysv32::size);
    static_assert(offsetof(context32, xmm0) == sysv32::xmm0);
    static_assert(offsetof(context32, xmm7) == sysv32::xmm0 + (7 * 16));
    static_assert(offsetof(context32, eflags) == sysv32::eflags);
    static_assert(offsetof(context32, edi) == sysv32::edi);
    static_assert(offsetof(context32, esi) == sysv32::esi);
    static_assert(offsetof(context32, edx) == sysv32::edx);
    static_assert(offsetof(context32, ecx) == sysv32::ecx);
    static_assert(offsetof(context32, ebx) == sysv32::ebx);
    static_assert(offsetof(context32, eax) == sysv32::eax);
    static_assert(offsetof(context32, ebp) == sysv32::ebp);
    static_assert(offsetof(context32, esp) == sysv32::esp);
    static_assert(offsetof(context32, trampoline_esp) == sysv32::trampoline_esp);
    static_assert(offsetof(context32, eip) == sysv32::eip);
#endif

    auto slot_holds(const stubs::stub &s, std::size_t slot, std::size_t width, std::uint8_t marker)
        -> bool {
        const auto field = s.bytes.subspan(slot, width);
        return std::ranges::all_of(field, [marker](std::uint8_t b) { return b == marker; });
    }

    void check_stub(const stubs::stub &s, std::size_t width) {
        REQUIRE_FALSE(s.bytes.empty());
        for (const auto slot : {s.slot_callback, s.slot_user, s.slot_resume}) {
            REQUIRE(slot + width <= s.bytes.size());
        }
        CHECK(slot_holds(s, s.slot_callback, width, 0x11));
        CHECK(slot_holds(s, s.slot_user, width, 0x22));
        CHECK(slot_holds(s, s.slot_resume, width, 0x33));

        std::array slots {s.slot_callback, s.slot_user, s.slot_resume};
        std::ranges::sort(slots);
        CHECK(slots[0] + width <= slots[1]);
        CHECK(slots[1] + width <= slots[2]);

        // Every exit path resumes through ret; the last one ends the blob.
        CHECK(s.bytes.back() == 0xc3);
    }
} // namespace

TEST_CASE("mid stub blobs carry their slot markers", "[stubs]") {
    SECTION("win64") {
        check_stub(stubs::k_win64, 8);
    }
    SECTION("sysv64") {
        check_stub(stubs::k_sysv64, 8);
    }
    SECTION("win32") {
        check_stub(stubs::k_win32, 4);
    }
    SECTION("sysv32") {
        check_stub(stubs::k_sysv32, 4);
    }
}
