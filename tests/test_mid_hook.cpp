#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <expected>
#include <initializer_list>
#include <span>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

#ifdef SHNG_ARCH_RV64
#    include "arch/rv64/jumps.hpp"
#    include "arch/rv64/stubs/mid_stubs.inc"
#endif
#ifdef SHNG_ARCH_ARM32
#    include "engine/mid_engine.hpp"
#endif
#include "support/code_buffer.hpp"
#include "support/counting_heap.hpp"
#include "support/sample_code.hpp"

namespace {
    using namespace shng;

    using test_policies = with_threads<default_policies, threads::none>;

    /// `x + 1` for an int argument, with the 5-byte `add eax, imm32` (ARM64: `add w0, w0, #1`)
    /// at k_add_at so a hook there steals exactly that instruction.
#if defined(SHNG_ARCH_ARM64)
    // nop; add w0, w0, #1; ret
    constexpr auto        k_plus1  = test::a64<3>({0xD503'201F, 0x1100'0400, 0xD65F'03C0});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_RV64)
    // nop; addiw a0, a0, 1; ret
    constexpr auto        k_plus1  = test::words<3>({0x0000'0013, 0x0015'051B, 0x0000'8067});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_ARM32)
    // A32 nop; add r0, r0, #1; bx lr. The buffer address, bit 0 clear, runs it as A32.
    constexpr auto        k_plus1  = test::words<3>({0xE320'F000, 0xE280'0001, 0xE12F'FF1E});
    constexpr std::size_t k_add_at = 4;
#elif defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
    // mov eax, ecx; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xC8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t                 k_add_at = 2;
#elif defined(SHNG_ARCH_X64)
    // mov eax, edi; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xF8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t                 k_add_at = 2;
#else
    // mov eax, [esp + 4]; add eax, 1; ret
    constexpr std::array<std::uint8_t, 10> k_plus1 {
        0x8B, 0x44, 0x24, 0x04, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_add_at = 4;
#endif

    /// Returns its float argument (the second one on x64 and ARM64) through the native float
    /// return path, with a nop at k_float_hook_at while xmm0 (ARM64: q0) holds the value. RV64
    /// passes a double through f0 (ft0), which is not the return register, so the hook sees it
    /// there.
#if defined(SHNG_ARCH_RV64)
    // fmv.d ft0, fa1; nop; fmv.d fa0, ft0; ret
    constexpr auto k_float = test::words<4>({0x22B5'8053, 0x0000'0013, 0x2200'0553, 0x0000'8067});
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = double(double, double);
#elif defined(SHNG_ARCH_ARM64)
    // fmov s0, s1; nop; ret
    constexpr auto        k_float         = test::a64<3>({0x1E20'4020, 0xD503'201F, 0xD65F'03C0});
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
#elif defined(SHNG_ARCH_ARM32)
    // A32 vmov.f32 s0, s1; nop; bx lr
    constexpr auto        k_float         = test::words<3>({0xEEB0'0A60, 0xE320'F000, 0xE12F'FF1E});
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
#elif defined(SHNG_ARCH_X64)
    // movss xmm0, xmm1; nop5; ret
    constexpr std::array<std::uint8_t, 10> k_float {
        0xF3, 0x0F, 0x10, 0xC1, 0x0F, 0x1F, 0x44, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
#else
    // movss xmm0, [esp + 4]; nop5; movss [esp + 4], xmm0; fld dword [esp + 4]; ret
    constexpr std::array<std::uint8_t, 22> k_float {0xF3, 0x0F, 0x10, 0x44, 0x24, 0x04, 0x0F, 0x1F,
                                                    0x44, 0x00, 0x00, 0xF3, 0x0F, 0x11, 0x44, 0x24,
                                                    0x04, 0xD9, 0x44, 0x24, 0x04, 0xC3};
    constexpr std::size_t                  k_float_hook_at = 6;
    using float_fn                                         = float(float);
#endif

#if defined(SHNG_ARCH_ARM64)
    /// mov w0, #7; ret. Redirect target.
    constexpr auto k_ret7 = test::a64<2>({0x5280'00E0, 0xD65F'03C0});
    /// Bytes the patch at k_add_at replaces.
    constexpr std::size_t k_patch_size = 4;
#elif defined(SHNG_ARCH_RV64)
    /// li a0, 7; ret. Redirect target.
    constexpr auto k_ret7 = test::words<2>({0x0070'0513, 0x0000'8067});
    /// Bytes the patch at k_add_at replaces: `JAL x0` without a scratch register.
    constexpr std::size_t k_patch_size = 4;
#elif defined(SHNG_ARCH_ARM32)
    /// A32 mov r0, #7; bx lr. Redirect target.
    constexpr auto k_ret7 = test::words<2>({0xE3A0'0007, 0xE12F'FF1E});
    /// Bytes the patch at k_add_at replaces: `B`.
    constexpr std::size_t k_patch_size = 4;
#else
    /// mov eax, 1; ret. Hooked at its first instruction.
    constexpr std::array<std::uint8_t, 6> k_ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    /// mov eax, 7; ret. Redirect target.
    constexpr std::array<std::uint8_t, 6> k_ret7 {0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
    /// Bytes the patch at k_add_at replaces.
    constexpr std::size_t k_patch_size = 5;
#endif

    auto at(const test::code_buffer &code, std::size_t offset) -> void * {
        return reinterpret_cast<void *>(code.address() + offset);
    }

    auto call_float(const test::code_buffer &code, float value) -> float {
#if defined(SHNG_ARCH_RV64)
        return static_cast<float>(code.as<float_fn>()(-1.0, value));
#elif defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_ARM32)
        return code.as<float_fn>()(-1.0F, value);
#else
        return code.as<float_fn>()(value);
#endif
    }

    void set_ax(context &ctx, std::uintptr_t v) {
#if defined(SHNG_ARCH_ARM64)
        ctx.x0 = v;
#elif defined(SHNG_ARCH_RV64)
        ctx.a0 = v;
#elif defined(SHNG_ARCH_ARM32)
        ctx.r0 = static_cast<std::uint32_t>(v);
#elif defined(SHNG_ARCH_X64)
        ctx.rax = v;
#else
        ctx.eax = v;
#endif
    }

    /// The first integer argument as seen at the hook point, which has not moved the stack.
    auto first_arg(const context &ctx) -> std::uintptr_t {
#if defined(SHNG_ARCH_ARM64)
        return ctx.x0;
#elif defined(SHNG_ARCH_RV64)
        return ctx.a0;
#elif defined(SHNG_ARCH_ARM32)
        return ctx.r0;
#elif defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
        return ctx.rcx;
#elif defined(SHNG_ARCH_X64)
        return ctx.rdi;
#else
        std::uint32_t arg {};
        std::memcpy(&arg, reinterpret_cast<const void *>(ctx.esp + 4), sizeof(arg));
        return arg;
#endif
    }

#if !defined(SHNG_ARCH_ARM64) && !defined(SHNG_ARCH_RV64) && !defined(SHNG_ARCH_ARM32)
    auto stack_of(const context &ctx) -> std::uintptr_t {
#    if defined(SHNG_ARCH_X64)
        return ctx.rsp;
#    else
        return ctx.esp;
#    endif
    }

    auto trampoline_stack(context &ctx) -> std::uintptr_t & {
#    if defined(SHNG_ARCH_X64)
        return ctx.trampoline_rsp;
#    else
        return ctx.trampoline_esp;
#    endif
    }
#endif

    auto ip_of(context &ctx) -> auto & {
#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
        return ctx.pc;
#elif defined(SHNG_ARCH_X64)
        return ctx.rip;
#else
        return ctx.eip;
#endif
    }

    struct calls {
        static inline int            count {};
        static inline std::uintptr_t arg {};
        static inline float          xmm0 {};
        static inline std::uintptr_t redirect {};
    };

    void set_ax_41(context &ctx) {
        ++calls::count;
        set_ax(ctx, 41);
    }

    void record_arg(context &ctx) {
        ++calls::count;
        calls::arg = first_arg(ctx);
    }

    void write_xmm0(context &ctx) {
#if defined(SHNG_ARCH_ARM64)
        calls::xmm0   = ctx.q0.f32[0];
        ctx.q0.f32[0] = 2.5F;
#elif defined(SHNG_ARCH_RV64)
        calls::xmm0 = static_cast<float>(ctx.f0.f64);
        ctx.f0.f64  = 2.5;
#elif defined(SHNG_ARCH_ARM32)
        calls::xmm0   = ctx.d0.f32[0];
        ctx.d0.f32[0] = 2.5F;
#else
        calls::xmm0     = ctx.xmm0.f32[0];
        ctx.xmm0.f32[0] = 2.5F;
#endif
    }

    void redirect_rip(context &ctx) {
        ip_of(ctx) = calls::redirect;
    }

#if !defined(SHNG_ARCH_ARM64) && !defined(SHNG_ARCH_RV64) && !defined(SHNG_ARCH_ARM32)
    void redirect_through_slot(context &ctx) {
        *reinterpret_cast<std::uintptr_t *>(trampoline_stack(ctx)) = calls::redirect;
    }

    void return_to_caller(context &ctx) {
        set_ax(ctx, 99);
        trampoline_stack(ctx) = stack_of(ctx);
    }
#endif

    void count_user(context & /*ctx*/, void *user) {
        ++*static_cast<int *>(user);
    }

    void count_only(context & /*ctx*/) {
        ++calls::count;
    }

    struct recording_observer {
        static inline int        patches {};
        static inline int        unpatches {};
        static inline patch_kind patch {};
        static inline patch_kind unpatch {};

        static void on_patch(std::uintptr_t /*a*/,
                             std::span<const std::uint8_t> /*before*/,
                             std::span<const std::uint8_t> /*after*/,
                             patch_kind k) {
            ++patches;
            patch = k;
        }

        static void on_unpatch(std::uintptr_t /*a*/,
                               std::span<const std::uint8_t> /*bytes*/,
                               patch_kind k) {
            ++unpatches;
            unpatch = k;
        }
    };

    struct always_fail_alloc {
        static auto allocate(std::size_t, alloc::near_range range, const options &)
            -> std::expected<alloc::allocation, error> {
            return make_error(errc::no_memory_in_range, range.lo);
        }
        static void free(const alloc::allocation &) {}
    };

    /// Counts how often a live (not moved-from) instance is destroyed.
    struct tracked {
        int *calls;
        int *destroyed;
        bool live = true;

        tracked(int *c, int *d) : calls(c), destroyed(d) {}
        tracked(const tracked &) = delete;
        tracked(tracked &&other) noexcept
            : calls(other.calls),
              destroyed(other.destroyed),
              live(std::exchange(other.live, false)) {}
        auto operator=(const tracked &) -> tracked & = delete;
        auto operator=(tracked &&) -> tracked &      = delete;
        ~tracked() {
            if (live) {
                ++*destroyed;
            }
        }

        void operator()(context & /*ctx*/) const { ++*calls; }
    };
} // namespace

TEST_CASE("callback modifies rax/eax before resume", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    calls::count = 0;
    {
        auto h = mid_hook<>::create(at(code, k_add_at), &set_ax_41);
        REQUIRE(h.has_value());
        CHECK(h->enabled());
        CHECK(code.as<int(int)>()(5) == 42);
        CHECK(calls::count == 1);
    }
    CHECK(code.as<int(int)>()(5) == 6);
}

TEST_CASE("callback reads argument register", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    calls::count = 0;
    calls::arg   = 0;
    auto h       = mid_hook<test_policies>::create(at(code, k_add_at), &record_arg);
    REQUIRE(h.has_value());
    CHECK(code.as<int(int)>()(1234) == 1235);
    CHECK(calls::arg == 1234);
    CHECK(calls::count == 1);
}

TEST_CASE("f32[0] of the first vector register (xmm0, q0) is writable", "[mid]") {
    auto code = test::make_code(k_float);
    REQUIRE(code.address() != 0);
    calls::xmm0 = 0.0F;
    auto h      = mid_hook<test_policies>::create(at(code, k_float_hook_at), &write_xmm0);
    REQUIRE(h.has_value());
    CHECK(call_float(code, 1.25F) == 2.5F);
    CHECK(calls::xmm0 == 1.25F);
}

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
TEST_CASE("pc redirect", "[mid]") {
    auto code = test::make_code(k_plus1);
    auto alt  = test::make_code(k_ret7);
    REQUIRE(code.address() != 0);
    REQUIRE(alt.address() != 0);
    calls::redirect = alt.address();
    auto h          = mid_hook<test_policies>::create(at(code, k_add_at), &redirect_rip);
    REQUIRE(h.has_value());
    CHECK(code.as<int(int)>()(5) == 7);
}
#else
TEST_CASE("rip redirect via trampoline_rsp", "[mid]") {
    auto code = test::make_code(k_plus1);
    auto alt  = test::make_code(k_ret7);
    REQUIRE(code.address() != 0);
    REQUIRE(alt.address() != 0);
    calls::redirect = alt.address();

    SECTION("writing through trampoline_rsp") {
        auto h = mid_hook<test_policies>::create(at(code, k_add_at), &redirect_through_slot);
        REQUIRE(h.has_value());
        CHECK(code.as<int(int)>()(5) == 7);
    }
    SECTION("assigning rip") {
        auto h = mid_hook<test_policies>::create(at(code, k_add_at), &redirect_rip);
        REQUIRE(h.has_value());
        CHECK(code.as<int(int)>()(5) == 7);
    }
}

TEST_CASE("trampoline_rsp at entry rsp returns to the caller", "[mid]") {
    auto code = test::make_code(k_ret1);
    REQUIRE(code.address() != 0);
    auto h = mid_hook<test_policies>::create(at(code, 0), &return_to_caller);
    REQUIRE(h.has_value());
    CHECK(code.as<int()>()() == 99);
}
#endif

#if defined(SHNG_ARCH_X64) && !defined(SHNG_OS_WINDOWS)
TEST_CASE("sysv red zone survives", "[mid]") {
    // Copies 128 bytes from rdi into [rsp - 128, rsp), runs a 5-byte nop (hooked), then copies
    // [rsp - 128, rsp) out to rsi.
    constexpr std::array<std::uint8_t, 54> bytes {
        0x4C, 0x8D, 0x44, 0x24, 0x80, 0xB9, 0x10, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x44, 0xCF,
        0xF8, 0x49, 0x89, 0x44, 0xC8, 0xF8, 0xFF, 0xC9, 0x75, 0xF2, 0x0F, 0x1F, 0x44, 0x00,
        0x00, 0x4C, 0x8D, 0x44, 0x24, 0x80, 0xB9, 0x10, 0x00, 0x00, 0x00, 0x49, 0x8B, 0x44,
        0xC8, 0xF8, 0x48, 0x89, 0x44, 0xCE, 0xF8, 0xFF, 0xC9, 0x75, 0xF2, 0xC3};
    constexpr std::size_t hook_at = 24;

    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    calls::count = 0;
    auto h       = mid_hook<test_policies>::create(at(code, hook_at), &count_only);
    REQUIRE(h.has_value());

    std::array<std::uint8_t, 128> before {};
    for (std::size_t i = 0; i < before.size(); ++i) {
        before[i] = static_cast<std::uint8_t>((i * 37) + 11);
    }
    std::array<std::uint8_t, 128> after {};
    code.as<void(const std::uint8_t *, std::uint8_t *)>()(before.data(), after.data());
    CHECK(calls::count == 1);
    CHECK(before == after);
}
#endif

TEST_CASE("user pointer and capturing lambda", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);

    SECTION("user pointer") {
        int  count = 0;
        auto h     = mid_hook<test_policies>::create(at(code, k_add_at), &count_user, &count);
        REQUIRE(h.has_value());
        for (int i = 0; i < 3; ++i) {
            CHECK(code.as<int(int)>()(i) == i + 1);
        }
        CHECK(count == 3);
    }
    SECTION("capturing lambda") {
        int  count = 0;
        auto h =
            mid_hook<test_policies>::create(at(code, k_add_at), [&count](context &) { ++count; });
        REQUIRE(h.has_value());
        for (int i = 0; i < 3; ++i) {
            CHECK(code.as<int(int)>()(i) == i + 1);
        }
        CHECK(count == 3);
    }
    SECTION("callable is destroyed once and follows a move") {
        int calls_made = 0;
        int destroyed  = 0;
        {
            auto h = mid_hook<test_policies>::create(at(code, k_add_at),
                                                     tracked {&calls_made, &destroyed});
            REQUIRE(h.has_value());
            mid_hook<test_policies> moved = std::move(*h);
            CHECK_FALSE(*h);
            CHECK(moved);
            h->reset();
            CHECK(destroyed == 0);
            CHECK(code.as<int(int)>()(1) == 2);
            CHECK(calls_made == 1);
        }
        CHECK(destroyed == 1);
        CHECK(code.as<int(int)>()(1) == 2);
        CHECK(calls_made == 1);
    }
}

TEST_CASE("mid hook frees the callable box", "[.isolated_mid]") {
    using test::counting_heap;
    REQUIRE(set_heap(counting_heap::make()).has_value());
    auto outstanding = [] {
        return counting_heap::allocations.load() - counting_heap::deallocations.load();
    };

    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    const auto baseline = outstanding();

    std::size_t with_fn = 0;
    {
        auto h = mid_hook<test_policies>::create(at(code, k_add_at), &count_only);
        REQUIRE(h.has_value());
        with_fn = outstanding();
    }
    CHECK(outstanding() == baseline);

    int count = 0;
    {
        auto h =
            mid_hook<test_policies>::create(at(code, k_add_at), [&count](context &) { ++count; });
        REQUIRE(h.has_value());
        CHECK(outstanding() == with_fn + 1);
        for (int i = 0; i < 3; ++i) {
            CHECK(code.as<int(int)>()(i) == i + 1);
        }
    }
    CHECK(count == 3);
    CHECK(outstanding() == baseline);
}

TEST_CASE("observer kind is mid_hook", "[mid]") {
    using P   = with_observer<test_policies, recording_observer>;
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    recording_observer::patches   = 0;
    recording_observer::unpatches = 0;

    auto h = mid_hook<P>::create(at(code, k_add_at), &count_only);
    REQUIRE(h.has_value());
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::patch == patch_kind::mid_hook);
    h->reset();
    CHECK(recording_observer::unpatches == 1);
    CHECK(recording_observer::unpatch == patch_kind::mid_hook);
}

TEST_CASE("mid hook enable and disable", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    calls::count = 0;
    options o {};
    o.start_disabled = true;
    auto h           = mid_hook<test_policies>::create(at(code, k_add_at), &set_ax_41, o);
    REQUIRE(h.has_value());
    CHECK_FALSE(h->enabled());
    CHECK(h->target() == code.address() + k_add_at);
    CHECK(h->original_bytes().size() == k_patch_size);
    CHECK(h->form() == jump_form::rel32);
    CHECK(code.as<int(int)>()(5) == 6);
    REQUIRE(h->enable().has_value());
    CHECK(code.as<int(int)>()(5) == 42);
    REQUIRE(h->disable().has_value());
    CHECK(code.as<int(int)>()(5) == 6);
    CHECK(calls::count == 1);
}

TEST_CASE("mid hook rejects bad arguments and records attempts", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);

    const auto no_target = mid_hook<test_policies>::create(nullptr, &count_only);
    REQUIRE_FALSE(no_target.has_value());
    CHECK(no_target.error().code == errc::invalid_argument);

    const auto no_fn = mid_hook<test_policies>::create(at(code, k_add_at), mid_fn {nullptr});
    REQUIRE_FALSE(no_fn.has_value());
    CHECK(no_fn.error().code == errc::invalid_argument);

    const auto failed =
        mid_hook<with_alloc<test_policies, always_fail_alloc>>::create(at(code, k_add_at),
                                                                       &count_only);
    REQUIRE_FALSE(failed.has_value());
    const error &e = failed.error();
#if defined(SHNG_ARCH_X64)
    // The 14-byte absolute form runs into the ret, so it fails before allocating.
    CHECK(e.code == errc::not_enough_space);
    REQUIRE(e.attempt_count == 2);
    CHECK(e.attempts[0].form == jump_form::rel32);
    CHECK(e.attempts[0].code == errc::no_memory_in_range);
    CHECK(e.attempts[1].form == jump_form::abs_indirect);
    CHECK(e.attempts[1].code == errc::not_enough_space);
#elif defined(SHNG_ARCH_ARM32)
    // Both forms fit; each fails to allocate its stub.
    CHECK(e.code == errc::no_memory_in_range);
    REQUIRE(e.attempt_count == 2);
    CHECK(e.attempts[0].form == jump_form::rel32);
    CHECK(e.attempts[0].code == errc::no_memory_in_range);
    CHECK(e.attempts[1].form == jump_form::abs_indirect);
    CHECK(e.attempts[1].code == errc::no_memory_in_range);
#else
    CHECK(e.code == errc::no_memory_in_range);
    REQUIRE(e.attempt_count == 1);
    CHECK(e.attempts[0].form == jump_form::rel32);
    CHECK(e.attempts[0].code == errc::no_memory_in_range);
#endif
}

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
namespace {
    auto word_at(std::uintptr_t address) -> std::uint32_t {
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return w;
    }

    auto bytes_of(const test::code_buffer &code, std::size_t n) -> std::vector<std::uint8_t> {
        const auto *p = reinterpret_cast<const std::uint8_t *>(code.address());
        return {p, p + n};
    }

    /// Maps arena::max_size bytes `min_mib` to `max_mib` MiB above (`up`) or below `from`, nearest
    /// first.
    auto map_side(std::uintptr_t from, bool up, std::uintptr_t min_mib, std::uintptr_t max_mib)
        -> test::code_buffer {
        const auto     gran = os::info().allocation_granularity;
        constexpr auto mib  = std::uintptr_t {1} << 20;
        const auto     rwx  = os::access::read | os::access::write | os::access::execute;
        for (std::uintptr_t d = min_mib * mib; d <= max_mib * mib; d += mib) {
            if (up ? from > ~std::uintptr_t {0} - d - arena::max_size : from < d) {
                break;
            }
            const std::uintptr_t at = (up ? from + d : from - d) / gran * gran;
            if (const auto got = os::allocate_at(at, arena::max_size, rwx)) {
                return test::code_buffer {*got, arena::max_size};
            }
        }
        return {};
    }

    /// k_plus1 with an arena `min_mib` to `max_mib` MiB below and another above its hooked
    /// instruction: each in patch reach of it, the two more than the stub's resume reach apart.
    struct split_layout {
        test::code_buffer code;
        test::code_buffer below;
        test::code_buffer above;
    };

    auto make_split_layout(std::uintptr_t min_mib, std::uintptr_t max_mib) -> split_layout {
        // Only an address in the mapping area, to search from.
        const auto anchor = test::make_code(k_plus1);
        if (anchor.address() == 0) {
            return {};
        }
        const auto     gran = os::info().allocation_granularity;
        const auto     page = os::info().page_size;
        constexpr auto mib  = std::uintptr_t {1} << 20;
        const auto     rwx  = os::access::read | os::access::write | os::access::execute;
        const auto     a    = anchor.address();
        for (std::uintptr_t d = 256 * mib; d <= 4096 * mib; d += 64 * mib) {
            for (const bool up : {false, true}) {
                if (up ? a > ~std::uintptr_t {0} - d : a < d) {
                    continue;
                }
                const std::uintptr_t at  = (up ? a + d : a - d) / gran * gran;
                const auto           got = os::allocate_at(at, page, rwx);
                if (!got) {
                    continue;
                }
                test::code_buffer code {*got, page};
                std::memcpy(reinterpret_cast<void *>(*got), k_plus1.data(), k_plus1.size());
                os::flush_icache(*got, k_plus1.size());
                auto below = map_side(*got + k_add_at, false, min_mib, max_mib);
                auto above = map_side(*got + k_add_at, true, min_mib, max_mib);
                if (below.address() != 0 && above.address() != 0) {
                    return {std::move(code), std::move(below), std::move(above)};
                }
            }
        }
        return {};
    }

    /// The first allocation (the stub) prefers `first`; every later one prefers `second`.
    struct split_alloc {
        static inline arena *first {};
        static inline arena *second {};
        static inline int    calls {};

        static auto allocate(std::size_t size, alloc::near_range range, const options &o)
            -> std::expected<alloc::allocation, error> {
            const bool stub = calls++ == 0;
            for (arena *a : {stub ? first : second, stub ? second : first}) {
                options with    = o;
                with.user_arena = a;
                if (auto r = alloc::user::allocate(size, range, with)) {
                    return r;
                }
            }
            return make_error(errc::no_memory_in_range, range.lo);
        }
        static void free(const alloc::allocation &a) { alloc::user::free(a); }
    };
} // namespace
#endif

#if defined(SHNG_ARCH_ARM64)
namespace {
    constexpr std::uint32_t k_bti_j  = 0xD503'249FU;
    constexpr std::uint32_t k_bti_jc = 0xD503'24DFU;
    constexpr std::uint32_t k_nop    = 0xD503'201FU;
    constexpr std::uint32_t k_b_mask = 0xFC00'0000U;
    constexpr std::uint32_t k_b      = 0x1400'0000U;
    /// Beyond imm26 (+/-128 MiB, B).
    constexpr std::uintptr_t k_far_distance = std::uintptr_t {512} << 20;

    /// Where the `B` at `at` goes.
    auto b_target(std::uintptr_t at) -> std::uintptr_t {
        const std::uint32_t w   = word_at(at);
        auto                imm = static_cast<std::int64_t>(w & 0x03FF'FFFFU);
        if ((imm & 0x0200'0000) != 0) {
            imm -= 0x0400'0000;
        }
        return at + static_cast<std::uintptr_t>(imm * 4);
    }

    /// Register state the round-trip harness loads before the hooked instruction (`in`) or
    /// stores after it (`out`).
    struct reg_image {
        std::array<std::uint64_t, 31> x;
        std::uint64_t                 sp;
        std::uint64_t                 nzcv;
        std::uint64_t                 fpsr;
        std::uint64_t                 fpcr;
        /// x18 on entry to the harness, which never writes it.
        std::uint64_t               x18_entry;
        std::array<arm64::qreg, 32> q;
    };
    constexpr std::size_t k_img_sp   = 248;
    constexpr std::size_t k_img_nzcv = 256;
    constexpr std::size_t k_img_fpsr = 264;
    constexpr std::size_t k_img_fpcr = 272;
    constexpr std::size_t k_img_x18e = 280;
    constexpr std::size_t k_img_q    = 288;
    static_assert(offsetof(reg_image, sp) == k_img_sp);
    static_assert(offsetof(reg_image, nzcv) == k_img_nzcv);
    static_assert(offsetof(reg_image, fpsr) == k_img_fpsr);
    static_assert(offsetof(reg_image, fpcr) == k_img_fpcr);
    static_assert(offsetof(reg_image, x18_entry) == k_img_x18e);
    static_assert(offsetof(reg_image, q) == k_img_q);

    /// Encoders for the few A64 instructions the harness needs. Register 31 is sp here.
    namespace enc {
        constexpr std::uint32_t sp = 31;

        constexpr auto pair(std::uint32_t op,
                            std::uint32_t t1,
                            std::uint32_t t2,
                            std::uint32_t n,
                            std::int32_t  imm,
                            std::int32_t  scale) -> std::uint32_t {
            return op | ((static_cast<std::uint32_t>(imm / scale) & 0x7FU) << 15) | (t2 << 10) |
                   (n << 5) | t1;
        }
        constexpr auto stp_x(std::uint32_t a, std::uint32_t b, std::uint32_t n, std::int32_t imm)
            -> std::uint32_t {
            return pair(0xA900'0000U, a, b, n, imm, 8);
        }
        constexpr auto ldp_x(std::uint32_t a, std::uint32_t b, std::uint32_t n, std::int32_t imm)
            -> std::uint32_t {
            return pair(0xA940'0000U, a, b, n, imm, 8);
        }
        /// `stp xa, xb, [sp, #-16]!`
        constexpr auto push_x(std::uint32_t a, std::uint32_t b) -> std::uint32_t {
            return pair(0xA980'0000U, a, b, sp, -16, 8);
        }
        /// `ldp xa, xb, [sp], #16`
        constexpr auto pop_x(std::uint32_t a, std::uint32_t b) -> std::uint32_t {
            return pair(0xA8C0'0000U, a, b, sp, 16, 8);
        }
        constexpr auto stp_q(std::uint32_t a, std::uint32_t b, std::uint32_t n, std::int32_t imm)
            -> std::uint32_t {
            return pair(0xAD00'0000U, a, b, n, imm, 16);
        }
        constexpr auto ldp_q(std::uint32_t a, std::uint32_t b, std::uint32_t n, std::int32_t imm)
            -> std::uint32_t {
            return pair(0xAD40'0000U, a, b, n, imm, 16);
        }
        /// `stp qa, qb, [sp, #-32]!`
        constexpr auto push_q(std::uint32_t a, std::uint32_t b) -> std::uint32_t {
            return pair(0xAD80'0000U, a, b, sp, -32, 16);
        }
        /// `ldp qa, qb, [sp], #32`
        constexpr auto pop_q(std::uint32_t a, std::uint32_t b) -> std::uint32_t {
            return pair(0xACC0'0000U, a, b, sp, 32, 16);
        }
        constexpr auto str_x(std::uint32_t t, std::uint32_t n, std::uint32_t imm) -> std::uint32_t {
            return 0xF900'0000U | ((imm / 8) << 10) | (n << 5) | t;
        }
        constexpr auto ldr_x(std::uint32_t t, std::uint32_t n, std::uint32_t imm) -> std::uint32_t {
            return 0xF940'0000U | ((imm / 8) << 10) | (n << 5) | t;
        }
        constexpr auto mrs_nzcv(std::uint32_t t) -> std::uint32_t {
            return 0xD53B'4200U | t;
        }
        constexpr auto msr_nzcv(std::uint32_t t) -> std::uint32_t {
            return 0xD51B'4200U | t;
        }
        constexpr auto mrs_fpcr(std::uint32_t t) -> std::uint32_t {
            return 0xD53B'4400U | t;
        }
        constexpr auto msr_fpcr(std::uint32_t t) -> std::uint32_t {
            return 0xD51B'4400U | t;
        }
        constexpr auto mrs_fpsr(std::uint32_t t) -> std::uint32_t {
            return 0xD53B'4420U | t;
        }
        constexpr auto msr_fpsr(std::uint32_t t) -> std::uint32_t {
            return 0xD51B'4420U | t;
        }
        /// `mov xd, sp`
        constexpr auto mov_from_sp(std::uint32_t d) -> std::uint32_t {
            return 0x9100'03E0U | d;
        }
        constexpr std::uint32_t ret = 0xD65F'03C0U;

        static_assert(stp_x(3, 5, 7, 40) == 0xA902'94E3U);
        static_assert(push_x(29, 30) == 0xA9BF'7BFDU);
        static_assert(pop_x(29, 30) == 0xA8C1'7BFDU);
        static_assert(stp_q(3, 5, 7, 48) == 0xAD01'94E3U);
        static_assert(push_q(8, 9) == 0xADBF'27E8U);
        static_assert(pop_q(8, 9) == 0xACC1'27E8U);
        static_assert(str_x(18, 0, 144) == 0xF900'4812U);
    } // namespace enc

    /// `void harness(const reg_image *in, reg_image *out)`: saves the callee-saved state, loads
    /// every register except sp and x18 from `in`, runs a nop at `hook_at`, stores every
    /// register to `out` and returns. x18 is left alone, as Windows needs it intact.
    struct harness {
        std::vector<std::uint8_t> bytes;
        std::size_t               hook_at {};
    };

    auto make_harness() -> harness {
        std::vector<std::uint32_t> w;
        // Prologue: x19-x30, d8-d15 (pushed as q8-q15), FPSR and FPCR, then `out` and x18.
        w.push_back(enc::push_x(29, 30));
        for (std::uint32_t r = 19; r < 29; r += 2) {
            w.push_back(enc::push_x(r, r + 1));
        }
        for (std::uint32_t r = 8; r < 16; r += 2) {
            w.push_back(enc::push_q(r, r + 1));
        }
        w.push_back(enc::mrs_fpsr(2));
        w.push_back(enc::mrs_fpcr(3));
        w.push_back(enc::push_x(2, 3));
        w.push_back(enc::push_x(1, 18));

        w.push_back(enc::ldr_x(2, 0, k_img_nzcv));
        w.push_back(enc::msr_nzcv(2));
        w.push_back(enc::ldr_x(2, 0, k_img_fpsr));
        w.push_back(enc::msr_fpsr(2));
        w.push_back(enc::ldr_x(2, 0, k_img_fpcr));
        w.push_back(enc::msr_fpcr(2));
        for (std::uint32_t r = 0; r < 32; r += 2) {
            w.push_back(enc::ldp_q(r, r + 1, 0, static_cast<std::int32_t>(k_img_q + (r * 16))));
        }
        // x2/x3 .. x16/x17, then x19/x20 .. x29/x30; x0 and x1 last, as x0 is the base.
        for (std::uint32_t r = 2; r < 18; r += 2) {
            w.push_back(enc::ldp_x(r, r + 1, 0, static_cast<std::int32_t>(r * 8)));
        }
        for (std::uint32_t r = 19; r < 31; r += 2) {
            w.push_back(enc::ldp_x(r, r + 1, 0, static_cast<std::int32_t>(r * 8)));
        }
        w.push_back(enc::ldr_x(1, 0, 8));
        w.push_back(enc::ldr_x(0, 0, 0));

        const std::size_t hook_at = w.size() * 4;
        w.push_back(k_nop);

        // Nothing below changes the flags or runs a floating-point instruction before they are
        // stored.
        w.push_back(enc::push_x(0, 1));
        w.push_back(enc::ldr_x(0, enc::sp, 16));
        for (std::uint32_t r = 2; r < 18; r += 2) {
            w.push_back(enc::stp_x(r, r + 1, 0, static_cast<std::int32_t>(r * 8)));
        }
        w.push_back(enc::str_x(18, 0, 18 * 8));
        for (std::uint32_t r = 19; r < 31; r += 2) {
            w.push_back(enc::stp_x(r, r + 1, 0, static_cast<std::int32_t>(r * 8)));
        }
        w.push_back(enc::pop_x(2, 3));
        w.push_back(enc::stp_x(2, 3, 0, 0));
        // sp is back at its value at the hooked nop.
        w.push_back(enc::mov_from_sp(2));
        w.push_back(enc::str_x(2, 0, k_img_sp));
        w.push_back(enc::pop_x(3, 2));
        w.push_back(enc::str_x(2, 0, k_img_x18e));
        w.push_back(enc::mrs_nzcv(2));
        w.push_back(enc::str_x(2, 0, k_img_nzcv));
        w.push_back(enc::mrs_fpsr(2));
        w.push_back(enc::str_x(2, 0, k_img_fpsr));
        w.push_back(enc::mrs_fpcr(2));
        w.push_back(enc::str_x(2, 0, k_img_fpcr));
        for (std::uint32_t r = 0; r < 32; r += 2) {
            w.push_back(enc::stp_q(r, r + 1, 0, static_cast<std::int32_t>(k_img_q + (r * 16))));
        }

        // Epilogue, in reverse.
        w.push_back(enc::pop_x(2, 3));
        w.push_back(enc::msr_fpsr(2));
        w.push_back(enc::msr_fpcr(3));
        for (std::uint32_t r = 14; r >= 8; r -= 2) {
            w.push_back(enc::pop_q(r, r + 1));
        }
        for (std::uint32_t r = 27; r >= 19; r -= 2) {
            w.push_back(enc::pop_x(r, r + 1));
        }
        w.push_back(enc::pop_x(29, 30));
        w.push_back(enc::ret);

        harness h {.bytes = {}, .hook_at = hook_at};
        for (const std::uint32_t word : w) {
            for (std::size_t b = 0; b < 4; ++b) {
                h.bytes.push_back(static_cast<std::uint8_t>(word >> (8 * b)));
            }
        }
        return h;
    }

    auto xreg(context &ctx, std::size_t n) -> std::uint64_t * {
        // x0..x30 are consecutive 8-byte fields; test_arm64_stubs.cpp checks the layout.
        return reinterpret_cast<std::uint64_t *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                                 offsetof(context, x0) + (n * 8));
    }

    auto qreg_at(context &ctx, std::size_t n) -> arm64::qreg * {
        return reinterpret_cast<arm64::qreg *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                               offsetof(context, q0) + (n * 16));
    }

    /// x18 holds the TEB pointer on Windows, so only other systems give it a new value.
#    ifdef SHNG_OS_WINDOWS
    constexpr bool k_write_x18 = false;
#    else
    constexpr bool k_write_x18 = true;
#    endif

    /// Checks the context against `in`, then overwrites every register with `want` (x18 only
    /// where k_write_x18) and ctx.sp with garbage, which the stub must ignore.
    struct round_trip {
        static inline reg_image in {};
        static inline reg_image want {};
        static inline int       mismatches {};
        /// Field of the first mismatch: x0-x30 as 0-30, q0-q31 as 31-62, then nzcv, fpsr,
        /// fpcr and the fp/lr aliases as 63-66; -1 if none.
        static inline int           first_mismatch {-1};
        static inline std::uint64_t seen_x18 {};
        static inline std::uint64_t seen_sp {};
        static inline std::uint64_t seen_pc {};
        /// Assigned to ctx.pc when nonzero.
        static inline std::uintptr_t redirect {};

        static void mismatch(int field) {
            if (mismatches++ == 0) {
                first_mismatch = field;
            }
        }

        static void callback(context &ctx) {
            for (std::size_t n = 0; n < 31; ++n) {
                if (n != 18 && *xreg(ctx, n) != in.x.at(n)) {
                    mismatch(static_cast<int>(n));
                }
            }
            for (std::size_t n = 0; n < 32; ++n) {
                if (std::memcmp(qreg_at(ctx, n), &in.q.at(n), sizeof(arm64::qreg)) != 0) {
                    mismatch(31 + static_cast<int>(n));
                }
            }
            if (ctx.nzcv != in.nzcv) {
                mismatch(63);
            }
            if (ctx.fpsr != in.fpsr) {
                mismatch(64);
            }
            if (ctx.fpcr != in.fpcr) {
                mismatch(65);
            }
            if (ctx.fp != ctx.x29 || ctx.lr != ctx.x30) {
                mismatch(66);
            }
            seen_x18 = ctx.x18;
            seen_sp  = ctx.sp;
            seen_pc  = ctx.pc;

            for (std::size_t n = 0; n < 31; ++n) {
                if (n != 18 || k_write_x18) {
                    *xreg(ctx, n) = want.x.at(n);
                }
            }
            ctx.sp = 0xDEAD'BEEF'0BAD'F00DULL;
            for (std::size_t n = 0; n < 32; ++n) {
                *qreg_at(ctx, n) = want.q.at(n);
            }
            ctx.nzcv = want.nzcv;
            ctx.fpsr = want.fpsr;
            ctx.fpcr = want.fpcr;
            if (redirect != 0) {
                ctx.pc = redirect;
            }
        }

        static void reset(std::uintptr_t to) {
            for (std::size_t n = 0; n < 31; ++n) {
                in.x.at(n)   = 0xA5A5'0000'0000'0000ULL | (n << 8) | n;
                want.x.at(n) = ~in.x.at(n);
            }
            for (std::size_t n = 0; n < 32; ++n) {
                in.q.at(n).u64[0]   = 0x0101'0101'0101'0101ULL * (n + 1);
                in.q.at(n).u64[1]   = 0x1000'0000'0000'0000ULL | n;
                want.q.at(n).u64[0] = ~in.q.at(n).u64[0];
                want.q.at(n).u64[1] = ~in.q.at(n).u64[1];
            }
            // N and C in, Z and V out.
            in.nzcv   = 0xA000'0000U;
            want.nzcv = 0x5000'0000U;
            // QC and IXC in, DZC and IOC out.
            in.fpsr   = 0x0800'0010U;
            want.fpsr = 0x0000'0003U;
            // DN in; FZ and round towards plus infinity out.
            in.fpcr        = 0x0200'0000U;
            want.fpcr      = 0x0140'0000U;
            mismatches     = 0;
            first_mismatch = -1;
            seen_x18       = 0;
            seen_sp        = 0;
            seen_pc        = 0;
            redirect       = to;
        }
    };

} // namespace

TEST_CASE("ARM64 mid hook patches a B to a stub that starts with BTI j", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    const auto target = code.address() + k_add_at;
    auto       h      = mid_hook<test_policies>::create(at(code, k_add_at), &set_ax_41);
    REQUIRE(h.has_value());
    CHECK(h->form() == jump_form::rel32);
    CHECK(h->original_bytes().size() == 4);
    REQUIRE((word_at(target) & k_b_mask) == k_b);
    CHECK(word_at(b_target(target)) == k_bti_j);
    h->reset();
    CHECK(bytes_of(code, k_plus1.size()) ==
          std::vector<std::uint8_t>(k_plus1.begin(), k_plus1.end()));
}

TEST_CASE("ARM64 mid hook rejects abs_indirect, even with allow_scratch_clobber", "[mid]") {
    using P   = with_patch<test_policies, patch::abs_only>;
    auto code = test::make_code(test::k_ret43);
    REQUIRE(code.address() != 0);
    for (const bool allow : {false, true}) {
        CAPTURE(allow);
        const auto h =
            mid_hook<P>::create(at(code, 0), &count_only, options {.allow_scratch_clobber = allow});
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::ip_relative_out_of_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::abs_indirect);
    }
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("ARM64 mid hook stub out of B reach fails and leaves the target unchanged", "[mid]") {
    using P   = with_alloc<test_policies, alloc::user>;
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    auto far = test::make_code_away(code.address(), k_far_distance, {}, arena::max_size);
    if (far.address() == 0) {
        SKIP("no page could be mapped 512 MiB or more from the target");
    }
    arena      region {far.address(), far.address(), far.size()};
    const auto h =
        mid_hook<P>::create(at(code, k_add_at),
                            &set_ax_41,
                            options {.user_arena = &region, .allow_scratch_clobber = true});
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::no_memory_in_range);
    REQUIRE(h.error().attempt_count == 1);
    CHECK(h.error().attempts[0].form == jump_form::rel32);
    CHECK(bytes_of(code, k_plus1.size()) ==
          std::vector<std::uint8_t>(k_plus1.begin(), k_plus1.end()));
    CHECK(code.as<int(int)>()(5) == 6);
}

TEST_CASE("ARM64 mid hook trampoline stays in B reach of the stub", "[mid]") {
    using P              = with_alloc<test_policies, split_alloc>;
    const split_layout l = make_split_layout(72, 120);
    if (l.code.address() == 0) {
        SKIP("no target with free memory 72 to 120 MiB on both sides could be mapped");
    }
    const auto &code  = l.code;
    const auto &below = l.below;
    const auto &above = l.above;
    arena       lo {below.address(), below.address(), below.size()};
    arena       hi {above.address(), above.address(), above.size()};
    split_alloc::first  = &lo;
    split_alloc::second = &hi;
    split_alloc::calls  = 0;
    calls::count        = 0;

    auto h = mid_hook<P>::create(at(code, k_add_at), &set_ax_41);
    REQUIRE(h.has_value());
    CHECK(split_alloc::calls == 2);
    CHECK(code.as<int(int)>()(5) == 42);
    CHECK(calls::count == 1);
    h->reset();
    CHECK(code.as<int(int)>()(5) == 6);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM64 every register round-trips through the context", "[mid]") {
    const harness hs   = make_harness();
    auto          code = test::make_code(hs.bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t hook = code.address() + hs.hook_at;
    using fn                  = void(const reg_image *, reg_image *);

    reg_image out {};
    SECTION("pc unchanged: x16 and x17 come from the context too") {
        round_trip::reset(0);
        auto h = mid_hook<test_policies>::create(at(code, hs.hook_at), &round_trip::callback);
        REQUIRE(h.has_value());
        code.as<fn>()(&round_trip::in, &out);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        // ctx.pc starts at the relocated nop, after the trampoline's BTI jc.
        REQUIRE(round_trip::seen_pc != 0);
        CHECK(word_at(round_trip::seen_pc) == k_bti_jc);
        CHECK(word_at(round_trip::seen_pc + 4) == k_nop);
        CHECK(out.x.at(16) == round_trip::want.x.at(16));
    }
    SECTION("pc changed: every register but x16, which holds the new pc") {
        // Skipping the hooked nop resumes the harness right after it.
        round_trip::reset(hook + 4);
        auto h = mid_hook<test_policies>::create(at(code, hs.hook_at), &round_trip::callback);
        REQUIRE(h.has_value());
        code.as<fn>()(&round_trip::in, &out);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        CHECK(out.x.at(16) == hook + 4);
    }
    for (std::size_t n = 0; n < 31; ++n) {
        CAPTURE(n);
        if (n == 18 && !k_write_x18) {
            CHECK(out.x.at(n) == out.x18_entry);
        } else if (n != 16) {
            CHECK(out.x.at(n) == round_trip::want.x.at(n));
        }
    }
    CHECK(round_trip::seen_x18 == out.x18_entry);
    CHECK(round_trip::seen_sp == out.sp);
    CHECK(out.nzcv == round_trip::want.nzcv);
    CHECK(out.fpsr == round_trip::want.fpsr);
    CHECK(out.fpcr == round_trip::want.fpcr);
    for (std::size_t n = 0; n < 32; ++n) {
        CAPTURE(n);
        CHECK(out.q.at(n).u64[0] == round_trip::want.q.at(n).u64[0]);
        CHECK(out.q.at(n).u64[1] == round_trip::want.q.at(n).u64[1]);
    }
}
#endif

#if defined(SHNG_ARCH_RV64)
namespace {
    namespace rv = shng::detail::rv64;

    constexpr std::uint32_t k_rv_nop = rv::k_nop;
    /// x5. Not referenced by the harness's or k_plus1's hooked instructions.
    constexpr std::uint8_t k_t0 = 5;
    constexpr std::size_t  k_t1 = 6;
    /// Beyond JAL reach (+/-1 MiB), well inside AUIPC reach (+/-2 GiB).
    constexpr std::uintptr_t k_jal_far_distance = std::uintptr_t {64} << 20;

    /// Register state the round-trip harness loads before the hooked instruction (`in`) or
    /// stores after it (`out`). `x[0]` is unused; `x[2]`, `x[3]` and `x[4]` are only stored:
    /// sp, gp and tp at the hooked instruction, which the harness never writes.
    struct reg_image {
        std::array<std::uint64_t, 32> x;
        std::array<std::uint64_t, 32> f;
        std::uint64_t                 fcsr;
    };
    constexpr std::size_t k_img_f    = 256;
    constexpr std::size_t k_img_fcsr = 512;
    static_assert(offsetof(reg_image, f) == k_img_f);
    static_assert(offsetof(reg_image, fcsr) == k_img_fcsr);

    /// Every GPR the harness loads: all but x0, sp, gp and tp.
    constexpr auto loaded(std::size_t n) -> bool {
        return n == 1 || n >= 5;
    }

    /// Encoders for the few RV64 instructions the harness needs.
    namespace enc {
        constexpr std::uint32_t sp = 2;
        constexpr std::uint32_t gp = 3;
        constexpr std::uint32_t tp = 4;
        constexpr std::uint32_t t0 = 5;
        constexpr std::uint32_t a0 = 10;
        constexpr std::uint32_t a1 = 11;

        constexpr auto
            s_type(std::uint32_t opcode, std::uint32_t rs2, std::uint32_t rs1, std::size_t imm)
                -> std::uint32_t {
            const auto i = static_cast<std::uint32_t>(imm) & 0xFFFU;
            return ((i >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (3U << 12) | ((i & 0x1FU) << 7) |
                   opcode;
        }
        constexpr auto sd(std::uint32_t rs2, std::uint32_t rs1, std::size_t imm) -> std::uint32_t {
            return s_type(0x23U, rs2, rs1, imm);
        }
        constexpr auto fsd(std::uint32_t rs2, std::uint32_t rs1, std::size_t imm) -> std::uint32_t {
            return s_type(0x27U, rs2, rs1, imm);
        }
        constexpr auto ld(std::uint32_t rd, std::uint32_t rs1, std::size_t imm) -> std::uint32_t {
            return rv::ld(rd, rs1, static_cast<std::int32_t>(imm));
        }
        constexpr auto fld(std::uint32_t rd, std::uint32_t rs1, std::size_t imm) -> std::uint32_t {
            return rv::i_type(0x07U, 3, rd, rs1, static_cast<std::int32_t>(imm));
        }
        constexpr auto addi(std::uint32_t rd, std::uint32_t rs1, std::int32_t imm)
            -> std::uint32_t {
            return rv::addi(rd, rs1, imm);
        }
        /// `csrrs rd, fcsr, x0`
        constexpr auto frcsr(std::uint32_t rd) -> std::uint32_t {
            return rv::i_type(0x73U, 2, rd, 0, 3);
        }
        /// `csrrw x0, fcsr, rs`
        constexpr auto fscsr(std::uint32_t rs) -> std::uint32_t {
            return rv::i_type(0x73U, 1, 0, rs, 3);
        }
        constexpr std::uint32_t ret = rv::jalr(0, 1, 0);

        static_assert(sd(1, sp, 8) == 0x0011'3423U);
        static_assert(sd(27, a0, 248) == 0x0FB5'3C23U);
        static_assert(fsd(8, sp, 104) == 0x0681'3427U);
        static_assert(fld(31, a0, 504) == 0x1F85'3F87U);
        static_assert(addi(sp, sp, -224) == 0xF201'0113U);
        static_assert(frcsr(t0) == 0x0030'22F3U);
        static_assert(fscsr(t0) == 0x0032'9073U);
        static_assert(ret == 0x0000'8067U);
    } // namespace enc

    /// `void harness(const reg_image *in, reg_image *out)`: saves the callee-saved state and gp,
    /// loads fcsr, f0-f31 and every GPR but sp, gp and tp from `in`, runs a nop at `hook_at`
    /// followed by `addi sp, sp, -16`, stores every register to `out` and returns.
    struct harness {
        std::vector<std::uint8_t> bytes;
        std::size_t               hook_at {};
    };

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto make_harness() -> harness {
        using namespace enc;
        // s0, s1 and s2-s11, as x and as f registers.
        constexpr std::array<std::uint32_t, 12> saved {8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27};
        constexpr std::size_t frame      = 224;
        constexpr std::size_t frame_x    = 8;
        constexpr std::size_t frame_f    = 104;
        constexpr std::size_t frame_fcsr = 200;
        constexpr std::size_t frame_out  = 208;
        constexpr std::size_t frame_gp   = 216;

        std::vector<std::uint32_t> w;
        w.push_back(addi(sp, sp, -static_cast<std::int32_t>(frame)));
        w.push_back(sd(1, sp, 0));
        for (std::size_t i = 0; i < saved.size(); ++i) {
            w.push_back(sd(saved.at(i), sp, frame_x + (i * 8)));
            w.push_back(fsd(saved.at(i), sp, frame_f + (i * 8)));
        }
        w.push_back(frcsr(t0));
        w.push_back(sd(t0, sp, frame_fcsr));
        w.push_back(sd(a1, sp, frame_out));
        w.push_back(sd(gp, sp, frame_gp));

        w.push_back(ld(t0, a0, k_img_fcsr));
        w.push_back(fscsr(t0));
        for (std::uint32_t r = 0; r < 32; ++r) {
            w.push_back(fld(r, a0, k_img_f + (r * 8)));
        }
        // a0 last, as it is the base.
        for (std::uint32_t r = 1; r < 32; ++r) {
            if (loaded(r) && r != a0) {
                w.push_back(ld(r, a0, r * 8));
            }
        }
        w.push_back(ld(a0, a0, a0 * 8));

        const std::size_t hook_at = w.size() * 4;
        w.push_back(k_rv_nop);

        // Nothing below runs a floating-point instruction that changes fcsr before it is stored.
        w.push_back(addi(sp, sp, -16));
        w.push_back(sd(a0, sp, 0));
        w.push_back(ld(a0, sp, 16 + frame_out));
        for (std::uint32_t r = 1; r < 32; ++r) {
            if (loaded(r) && r != a0) {
                w.push_back(sd(r, a0, r * 8));
            }
        }
        w.push_back(ld(t0, sp, 0));
        w.push_back(sd(t0, a0, a0 * 8));
        w.push_back(addi(sp, sp, 16));
        // sp is back at its value at the hooked nop.
        w.push_back(sd(sp, a0, sp * 8));
        w.push_back(sd(gp, a0, gp * 8));
        w.push_back(sd(tp, a0, tp * 8));
        w.push_back(frcsr(t0));
        w.push_back(sd(t0, a0, k_img_fcsr));
        for (std::uint32_t r = 0; r < 32; ++r) {
            w.push_back(fsd(r, a0, k_img_f + (r * 8)));
        }

        // Epilogue. gp comes back first: the callback may have changed it.
        w.push_back(ld(gp, sp, frame_gp));
        w.push_back(ld(t0, sp, frame_fcsr));
        w.push_back(fscsr(t0));
        for (std::size_t i = 0; i < saved.size(); ++i) {
            w.push_back(ld(saved.at(i), sp, frame_x + (i * 8)));
            w.push_back(fld(saved.at(i), sp, frame_f + (i * 8)));
        }
        w.push_back(ld(1, sp, 0));
        w.push_back(addi(sp, sp, static_cast<std::int32_t>(frame)));
        w.push_back(ret);

        harness h {.bytes = {}, .hook_at = hook_at};
        for (const std::uint32_t word : w) {
            for (std::size_t b = 0; b < 4; ++b) {
                h.bytes.push_back(static_cast<std::uint8_t>(word >> (8 * b)));
            }
        }
        return h;
    }

    auto xreg(context &ctx, std::size_t n) -> std::uint64_t * {
        // x0..x31 are consecutive 8-byte fields; test_rv64_stubs.cpp checks the layout.
        return reinterpret_cast<std::uint64_t *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                                 offsetof(context, x0) + (n * 8));
    }

    auto freg_at(context &ctx, std::size_t n) -> rv64::freg * {
        return reinterpret_cast<rv64::freg *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                              offsetof(context, f0) + (n * 8));
    }

    /// Written to ctx.gp by the round-trip callback; the harness stores it, then restores its own.
    constexpr std::uint64_t k_gp_marker = 0x6767'0000'6767'0000ULL;

    /// gp of the calling thread, which the harness and the stub pass through.
    auto current_gp() -> std::uint64_t {
        std::uint64_t v = 0;
        asm volatile("mv %0, gp" : "=r"(v));
        return v;
    }

    /// Checks the context against `in`, then overwrites every loaded register, f0-f31 and fcsr
    /// with `want`, gp with k_gp_marker, and x0 and sp with garbage, which the stub must ignore.
    struct round_trip {
        static inline reg_image in {};
        static inline reg_image want {};
        static inline int       mismatches {};
        /// Field of the first mismatch: x0-x31 as 0-31, f0-f31 as 32-63, fcsr as 64; -1 if none.
        static inline int           first_mismatch {-1};
        static inline std::uint64_t seen_x0 {};
        static inline std::uint64_t seen_sp {};
        static inline std::uint64_t seen_gp {};
        static inline std::uint64_t seen_tp {};
        static inline std::uint64_t seen_pc {};
        /// Assigned to ctx.pc when nonzero.
        static inline std::uintptr_t redirect {};
        /// The scratch register the patch clobbers before the stub runs, not compared; 0 for
        /// none.
        static inline std::size_t skip {};

        static void mismatch(int field) {
            if (mismatches++ == 0) {
                first_mismatch = field;
            }
        }

        static void callback(context &ctx) {
            for (std::size_t n = 0; n < 32; ++n) {
                if (loaded(n) && n != skip && *xreg(ctx, n) != in.x.at(n)) {
                    mismatch(static_cast<int>(n));
                }
            }
            for (std::size_t n = 0; n < 32; ++n) {
                if (freg_at(ctx, n)->u64 != in.f.at(n)) {
                    mismatch(32 + static_cast<int>(n));
                }
            }
            if (ctx.fcsr != in.fcsr) {
                mismatch(64);
            }
            seen_x0 = ctx.zero;
            seen_sp = ctx.sp;
            seen_gp = ctx.gp;
            seen_tp = ctx.tp;
            seen_pc = ctx.pc;

            for (std::size_t n = 0; n < 32; ++n) {
                if (loaded(n)) {
                    *xreg(ctx, n) = want.x.at(n);
                }
                freg_at(ctx, n)->u64 = want.f.at(n);
            }
            ctx.x0 = 0x0BAD'0BAD'0BAD'0BADULL;
            ctx.sp = 0xDEAD'BEEF'0BAD'F00DULL;
            // The harness restores its own gp before it returns.
            ctx.gp   = k_gp_marker;
            ctx.fcsr = want.fcsr;
            if (redirect != 0) {
                ctx.pc = redirect;
            }
        }

        static void reset(std::uintptr_t to, std::size_t skipped) {
            for (std::size_t n = 0; n < 32; ++n) {
                in.x.at(n)   = 0xA5A5'0000'0000'0000ULL | (n << 8) | n;
                want.x.at(n) = ~in.x.at(n);
                in.f.at(n)   = 0x0101'0101'0101'0101ULL * (n + 1);
                want.f.at(n) = ~in.f.at(n);
            }
            // Round towards zero with NX and OF in; round up with DZ and NV out.
            in.fcsr        = (1U << 5) | 0x05U;
            want.fcsr      = (3U << 5) | 0x18U;
            mismatches     = 0;
            first_mismatch = -1;
            seen_x0        = 1;
            seen_sp        = 0;
            seen_gp        = 0;
            seen_tp        = 0;
            seen_pc        = 0;
            redirect       = to;
            skip           = skipped;
        }
    };

    /// True if the word at `at` is `JAL x0`, and then where it goes in `to`.
    auto jal_x0_target(std::uintptr_t at, std::uintptr_t &to) -> bool {
        const std::uint32_t w = word_at(at);
        if ((w & 0xFFFU) != 0x06FU) {
            return false;
        }
        const std::uint32_t imm = (((w >> 31) & 1U) << 20) | (((w >> 21) & 0x3FFU) << 1) |
                                  (((w >> 20) & 1U) << 11) | (((w >> 12) & 0xFFU) << 12);
        auto                d   = static_cast<std::int64_t>(imm);
        if ((imm & (1U << 20)) != 0) {
            d -= std::int64_t {1} << 21;
        }
        to = at + static_cast<std::uintptr_t>(d);
        return true;
    }

    using reg_harness_fn = void(const reg_image *, reg_image *);
} // namespace

TEST_CASE("RV64 mid hook patches JAL x0 to the stub", "[mid]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    const auto target = code.address() + k_add_at;
    auto       h      = mid_hook<test_policies>::create(at(code, k_add_at), &set_ax_41);
    REQUIRE(h.has_value());
    CHECK(h->form() == jump_form::rel32);
    CHECK(h->original_bytes().size() == 4);
    std::uintptr_t stub = 0;
    REQUIRE(jal_x0_target(target, stub));
    // The stub starts with `addi sp, sp, -CTX_SIZE`.
    CHECK(word_at(stub) == word_at(reinterpret_cast<std::uintptr_t>(
                               shng::detail::rv64::stubs::k_lp64d.bytes.data())));
    h->reset();
    CHECK(bytes_of(code, k_plus1.size()) ==
          std::vector<std::uint8_t>(k_plus1.begin(), k_plus1.end()));
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("RV64 every register round-trips through the context", "[mid]") {
    const harness hs   = make_harness();
    auto          code = test::make_code(hs.bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t hook = code.address() + hs.hook_at;

    reg_image   out {};
    std::size_t clobbered = 0;
    SECTION("pc unchanged: t1 comes from the context too") {
        round_trip::reset(0, 0);
        auto h = mid_hook<test_policies>::create(at(code, hs.hook_at), &round_trip::callback);
        REQUIRE(h.has_value());
        code.as<reg_harness_fn>()(&round_trip::in, &out);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        // ctx.pc starts at the relocated nop.
        REQUIRE(round_trip::seen_pc != 0);
        CHECK(round_trip::seen_pc != hook);
        CHECK(word_at(round_trip::seen_pc) == k_rv_nop);
    }
    SECTION("pc changed: every register but t1, which holds the new pc") {
        // Skipping the hooked nop resumes the harness right after it.
        round_trip::reset(hook + 4, 0);
        auto h = mid_hook<test_policies>::create(at(code, hs.hook_at), &round_trip::callback);
        REQUIRE(h.has_value());
        code.as<reg_harness_fn>()(&round_trip::in, &out);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        CHECK(out.x.at(k_t1) == hook + 4);
        clobbered = k_t1;
    }
    for (std::size_t n = 0; n < 32; ++n) {
        CAPTURE(n);
        if (loaded(n) && n != clobbered) {
            CHECK(out.x.at(n) == round_trip::want.x.at(n));
        }
        CHECK(out.f.at(n) == round_trip::want.f.at(n));
    }
    CHECK(round_trip::seen_x0 == 0);
    CHECK(round_trip::seen_sp == out.x.at(2));
    CHECK(round_trip::seen_gp == current_gp());
    CHECK(out.x.at(3) == k_gp_marker);
    CHECK(round_trip::seen_tp == out.x.at(4));
    CHECK(out.fcsr == round_trip::want.fcsr);
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("RV64 mid hook beyond JAL reach needs scratch_register", "[mid]") {
    using P            = with_alloc<test_policies, alloc::user>;
    const harness hs   = make_harness();
    auto          code = test::make_code(hs.bytes);
    REQUIRE(code.address() != 0);
    auto far = test::make_code_away(code.address(), k_jal_far_distance, {}, arena::max_size);
    if (far.address() == 0) {
        SKIP("no page could be mapped 64 to 128 MiB from the target");
    }
    arena region {far.address(), far.address(), far.size()};

    SECTION("without it the stub is out of reach and the target is left unchanged") {
        const auto h = mid_hook<P>::create(at(code, hs.hook_at),
                                           &round_trip::callback,
                                           options {.user_arena = &region});
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::no_memory_in_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::rel32);
        CHECK(bytes_of(code, hs.bytes.size()) == hs.bytes);
    }
    SECTION("with it only that register changes") {
        round_trip::reset(0, k_t0);
        auto h = mid_hook<P>::create(at(code, hs.hook_at),
                                     &round_trip::callback,
                                     options {.user_arena = &region, .scratch_register = k_t0});
        REQUIRE(h.has_value());
        CHECK(h->original_bytes().size() == 8);
        // AUIPC t0
        CHECK((word_at(code.address() + hs.hook_at) & 0xFFFU) == 0x297U);
        reg_image out {};
        code.as<reg_harness_fn>()(&round_trip::in, &out);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        for (std::size_t n = 0; n < 32; ++n) {
            CAPTURE(n);
            if (loaded(n) && n != k_t0) {
                CHECK(out.x.at(n) == round_trip::want.x.at(n));
            }
            CHECK(out.f.at(n) == round_trip::want.f.at(n));
        }
        CHECK(round_trip::seen_sp == out.x.at(2));
        CHECK(out.fcsr == round_trip::want.fcsr);
        h->reset();
        CHECK(bytes_of(code, hs.bytes.size()) == hs.bytes);
    }
}

TEST_CASE("RV64 mid hook trampoline stays in JAL reach of the stub", "[mid]") {
    using P              = with_alloc<test_policies, split_alloc>;
    const split_layout l = make_split_layout(4, 60);
    if (l.code.address() == 0) {
        SKIP("no target with free memory 4 to 60 MiB on both sides could be mapped");
    }
    const auto &code  = l.code;
    const auto &below = l.below;
    const auto &above = l.above;
    arena       lo {below.address(), below.address(), below.size()};
    arena       hi {above.address(), above.address(), above.size()};
    split_alloc::first  = &lo;
    split_alloc::second = &hi;
    split_alloc::calls  = 0;
    calls::count        = 0;

    auto h =
        mid_hook<P>::create(at(code, k_add_at), &set_ax_41, options {.scratch_register = k_t0});
    REQUIRE(h.has_value());
    CHECK(split_alloc::calls == 2);
    CHECK(code.as<int(int)>()(5) == 42);
    CHECK(calls::count == 1);
    h->reset();
    CHECK(code.as<int(int)>()(5) == 6);
}
#endif

#if defined(SHNG_ARCH_ARM32)
namespace {
#    if defined(__clang__)
#        define SHNG_TEST_NOINLINE [[gnu::noinline]]
#    else
#        define SHNG_TEST_NOINLINE [[gnu::noipa]]
#    endif

    // Redirect destinations compiled in each state, whatever the compiler defaults to.
    [[gnu::target("arm")]] SHNG_TEST_NOINLINE auto a32_ret7() -> int {
        return 7;
    }

    [[gnu::target("thumb")]] SHNG_TEST_NOINLINE auto t32_ret7() -> int {
        return 7;
    }

    /// The T bit of cpsr.
    constexpr std::uint32_t k_t_bit = 0x20;
    /// N, Z, C, V, Q and GE: the cpsr bits other than T that the context carries.
    constexpr std::uint32_t k_apsr_flags = 0xF80F'0000U;
    /// A32 `push {r0-r3}`, the first instruction of the stub's A32 entry.
    constexpr std::uint32_t k_stub_push = 0xE92D'000FU;
    /// T16 `bx pc`, the first instruction of the stub's Thumb entry.
    constexpr std::uint16_t k_stub_bx_pc = 0x4778U;
    constexpr std::uint32_t k_nop_a32    = 0xE320'F000U;
    /// T32 `nop.w`, in the layout u32_at reads it.
    constexpr std::uint32_t k_nop_w = 0x8000'F3AFU;

    auto u16_at(std::uintptr_t address) -> std::uint16_t {
        std::uint16_t h {};
        std::memcpy(&h, reinterpret_cast<const void *>(address), sizeof(h));
        return h;
    }

    auto u32_at(std::uintptr_t address) -> std::uint32_t {
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return w;
    }

    auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        const auto *p = reinterpret_cast<const std::uint8_t *>(address);
        return {p, p + size};
    }

    /// Little-endian bytes of A32 words, or with `thumb` of T32 halfwords (a 32-bit T32
    /// instruction is given as its two halfwords, first one first).
    auto le(std::initializer_list<std::uint32_t> units, bool thumb) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t u : units) {
            const std::size_t n = thumb ? 2 : 4;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(u >> (8 * b)));
            }
        }
        return out;
    }

    /// Machine code in one state, with the offset a mid hook goes at.
    struct state_code {
        test::code_buffer         buf;
        std::vector<std::uint8_t> bytes;
        bool                      thumb {};
        std::size_t               hook_at {};

        /// The code address of the hooked instruction, bit 0 clear.
        [[nodiscard]] auto hook() const -> std::uintptr_t { return buf.address() + hook_at; }

        /// The hooked instruction as a mid-hook target, with bit 0 set for Thumb.
        [[nodiscard]] auto target() const -> void * {
            return reinterpret_cast<void *>(hook() | (thumb ? 1U : 0U));
        }

        template<class Fn>
        [[nodiscard]] auto as() const -> Fn * {
            return reinterpret_cast<Fn *>(buf.address() | (thumb ? 1U : 0U));
        }
    };

    auto make_state_code(std::vector<std::uint8_t> bytes, bool thumb, std::size_t hook_at)
        -> state_code {
        state_code c {.buf     = test::make_code(bytes),
                      .bytes   = std::move(bytes),
                      .thumb   = thumb,
                      .hook_at = hook_at};
        REQUIRE(c.buf.address() != 0);
        return c;
    }

    /// `x + 1`, hooked at the add, with room after it for every patch form (T32: at a 2-mod-4
    /// address, so abs_indirect is the 10-byte form).
    auto plus1_code(bool thumb) -> state_code {
        if (thumb) {
            // nop; add.w r0, r0, #1; nop.w; nop.w; bx lr
            return make_state_code(
                le({0xBF00, 0xF100, 0x0001, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0x4770}, true),
                true,
                2);
        }
        // nop; add r0, r0, #1; nop; bx lr
        return make_state_code(le({0xE320'F000, 0xE280'0001, 0xE320'F000, 0xE12F'FF1E}, false),
                               false,
                               4);
    }

    /// `double(double, double)` returning its second argument, hooked at a nop while d0 holds
    /// it.
    auto double_code(bool thumb) -> state_code {
        if (thumb) {
            // vmov.f64 d0, d1; nop.w; nop.w; bx lr
            return make_state_code(le({0xEEB0, 0x0B41, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0x4770},
                                      true),
                                   true,
                                   4);
        }
        // vmov.f64 d0, d1; nop; bx lr
        return make_state_code(le({0xEEB0'0B41, 0xE320'F000, 0xE12F'FF1E}, false), false, 4);
    }

    /// `mov r0, #7; bx lr`, a redirect destination in the given state.
    auto ret7_code(bool thumb) -> state_code {
        if (thumb) {
            // movs r0, #7; bx lr
            return make_state_code(le({0x2007, 0x4770}, true), true, 0);
        }
        return make_state_code(le({0xE3A0'0007, 0xE12F'FF1E}, false), false, 0);
    }

    /// Where the `B` (A32) or `B.W` (T32) at `at` goes.
    auto branch_target(std::uintptr_t at, bool thumb) -> std::uintptr_t {
        if (!thumb) {
            const std::uint32_t w   = u32_at(at);
            auto                imm = static_cast<std::int64_t>(w & 0x00FF'FFFFU);
            if ((imm & 0x0080'0000) != 0) {
                imm -= 0x0100'0000;
            }
            return at + 8 + static_cast<std::uintptr_t>(imm * 4);
        }
        const std::uint32_t h1  = u16_at(at);
        const std::uint32_t h2  = u16_at(at + 2);
        const std::uint32_t s   = (h1 >> 10) & 1U;
        const std::uint32_t i1  = ~(((h2 >> 13) & 1U) ^ s) & 1U;
        const std::uint32_t i2  = ~(((h2 >> 11) & 1U) ^ s) & 1U;
        const std::uint32_t raw = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FFU) << 12) |
                                  ((h2 & 0x7FFU) << 1);
        auto                imm = static_cast<std::int64_t>(raw);
        if (s != 0) {
            imm -= std::int64_t {1} << 25;
        }
        return at + 4 + static_cast<std::uintptr_t>(imm);
    }

    /// Restores the CPU's D register count for stubs built after the scope ends.
    struct forced_d16 {
        forced_d16() { detail::arm32::force_vfp_d16(true); }
        forced_d16(const forced_d16 &)                     = delete;
        auto operator=(const forced_d16 &) -> forced_d16 & = delete;
        forced_d16(forced_d16 &&)                          = delete;
        auto operator=(forced_d16 &&) -> forced_d16 &      = delete;
        ~forced_d16() { detail::arm32::force_vfp_d16(false); }
    };

    /// Register state the round-trip harness loads before the hooked instruction (`in`) or
    /// stores after it (`out`). `r[13]` is only stored: sp at the hooked instruction. `r[15]`
    /// is unused. `d32` tells the harness to load and store d16-d31 too.
    struct reg_image {
        std::array<std::uint32_t, 16> r;
        std::uint32_t                 apsr;
        std::uint32_t                 fpscr;
        std::uint32_t                 d32;
        std::uint32_t                 pad;
        std::array<std::uint64_t, 32> d;
    };
    static_assert(offsetof(reg_image, apsr) == 64);
    static_assert(offsetof(reg_image, fpscr) == 68);
    static_assert(offsetof(reg_image, d32) == 72);
    static_assert(offsetof(reg_image, d) == 80);

    /// `void harness(const reg_image *in, reg_image *out)`: saves the callee-saved state, loads
    /// d0-d31 (d16-d31 only with `in->d32`), fpscr, the APSR flags, lr and r0-r12 from `in`,
    /// runs a nop (T32: `nop.w`) at hook_at, stores every register and sp to `out` (d16-d31
    /// only with `out->d32`) and returns. Assembled with llvm-mc --triple=armv7a-linux-gnueabihf
    /// (thumbv7a for T32) -mattr=+vfp3. Nothing between the loads and the stores changes the flags
    /// or fpscr.
    auto harness_code(bool thumb) -> state_code {
        if (thumb) {
            return make_state_code(le({0xE92D, 0x4FF2, // push.w {r1, r4-r11, lr}
                                       0xED2D, 0x8B10, // vpush {d8-d15}
                                       0xEEF1, 0x2A10, // vmrs r2, fpscr
                                       0xB40C,         // push {r2, r3}
                                       0xF100, 0x0250, // add.w r2, r0, #80
                                       0xECB2, 0x0B20, // vldmia r2!, {d0-d15}
                                       0x6C83,         // ldr r3, [r0, #72]
                                       0x2B00,         // cmp r3, #0
                                       0xBF18,         // it ne
                                       0xECD2, 0x0B20, // vldmiane r2, {d16-d31}
                                       0x6C42,         // ldr r2, [r0, #68]
                                       0xEEE1, 0x2A10, // vmsr fpscr, r2
                                       0x6C02,         // ldr r2, [r0, #64]
                                       0xF382, 0x8C00, // msr APSR_nzcvqg, r2
                                       0xF8D0, 0xE038, // ldr.w lr, [r0, #56]
                                       0xE890, 0x1FFF, // ldm.w r0, {r0-r12}
                                       0xF3AF, 0x8000, // nop.w (hooked, at 0x34)
                                       0xF84D, 0x0D08, // str r0, [sp, #-8]!
                                       0x9814,         // ldr r0, [sp, #80] (out)
                                       0xF8C0, 0xE038, // str.w lr, [r0, #56]
                                       0xF100, 0x0004, // add.w r0, r0, #4
                                       0xE880, 0x1FFE, // stm.w r0, {r1-r12}
                                       0xF1A0, 0x0004, // sub.w r0, r0, #4
                                       0xF85D, 0x1B08, // ldr r1, [sp], #8
                                       0x6001,         // str r1, [r0]
                                       0xF8C0, 0xD034, // str.w sp, [r0, #52]
                                       0xF3EF, 0x8100, // mrs r1, apsr
                                       0x6401,         // str r1, [r0, #64]
                                       0xEEF1, 0x1A10, // vmrs r1, fpscr
                                       0x6441,         // str r1, [r0, #68]
                                       0xF100, 0x0250, // add.w r2, r0, #80
                                       0xECA2, 0x0B20, // vstmia r2!, {d0-d15}
                                       0x6C83,         // ldr r3, [r0, #72]
                                       0x2B00,         // cmp r3, #0
                                       0xBF18,         // it ne
                                       0xECC2, 0x0B20, // vstmiane r2, {d16-d31}
                                       0xBC0C,         // pop {r2, r3}
                                       0xEEE1, 0x2A10, // vmsr fpscr, r2
                                       0xECBD, 0x8B10, // vpop {d8-d15}
                                       0xE8BD, 0x8FF2},
                                      true), // pop.w {r1, r4-r11, pc}
                                   true,
                                   0x34);
        }
        return make_state_code(le({0xE92D'4FF2,  // push {r1, r4-r11, lr}
                                   0xED2D'8B10,  // vpush {d8-d15}
                                   0xEEF1'2A10,  // vmrs r2, fpscr
                                   0xE92D'000C,  // push {r2, r3}
                                   0xE280'2050,  // add r2, r0, #80
                                   0xECB2'0B20,  // vldmia r2!, {d0-d15}
                                   0xE590'3048,  // ldr r3, [r0, #72]
                                   0xE353'0000,  // cmp r3, #0
                                   0x1CD2'0B20,  // vldmiane r2, {d16-d31}
                                   0xE590'2044,  // ldr r2, [r0, #68]
                                   0xEEE1'2A10,  // vmsr fpscr, r2
                                   0xE590'2040,  // ldr r2, [r0, #64]
                                   0xE12C'F002,  // msr APSR_nzcvqg, r2
                                   0xE590'E038,  // ldr lr, [r0, #56]
                                   0xE890'1FFF,  // ldm r0, {r0-r12}
                                   0xE320'F000,  // nop (hooked, at 0x3c)
                                   0xE52D'0008,  // str r0, [sp, #-8]!
                                   0xE59D'0050,  // ldr r0, [sp, #80] (out)
                                   0xE580'E038,  // str lr, [r0, #56]
                                   0xE280'0004,  // add r0, r0, #4
                                   0xE880'1FFE,  // stm r0, {r1-r12}
                                   0xE240'0004,  // sub r0, r0, #4
                                   0xE49D'1008,  // ldr r1, [sp], #8
                                   0xE580'1000,  // str r1, [r0]
                                   0xE580'D034,  // str sp, [r0, #52]
                                   0xE10F'1000,  // mrs r1, apsr
                                   0xE580'1040,  // str r1, [r0, #64]
                                   0xEEF1'1A10,  // vmrs r1, fpscr
                                   0xE580'1044,  // str r1, [r0, #68]
                                   0xE280'2050,  // add r2, r0, #80
                                   0xECA2'0B20,  // vstmia r2!, {d0-d15}
                                   0xE590'3048,  // ldr r3, [r0, #72]
                                   0xE353'0000,  // cmp r3, #0
                                   0x1CC2'0B20,  // vstmiane r2, {d16-d31}
                                   0xE8BD'000C,  // pop {r2, r3}
                                   0xEEE1'2A10,  // vmsr fpscr, r2
                                   0xECBD'8B10,  // vpop {d8-d15}
                                   0xE8BD'8FF2}, // pop {r1, r4-r11, pc}
                                  false),
                               false,
                               0x3C);
    }

    auto reg_at(context &ctx, std::size_t n) -> std::uint32_t * {
        // r0..r15 are consecutive 4-byte fields; test_arm32_stubs.cpp checks the layout.
        return reinterpret_cast<std::uint32_t *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                                 offsetof(context, r0) + (n * 4));
    }

    auto dreg_at(context &ctx, std::size_t n) -> arm32::dreg * {
        return reinterpret_cast<arm32::dreg *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                               offsetof(context, d0) + (n * 8));
    }

    /// r0-r12 and lr: the core registers the harness loads.
    constexpr auto loaded(std::size_t n) -> bool {
        return n <= 12 || n == 14;
    }

    /// Checks the context against `in`, then overwrites every loaded register, d0-d31, the
    /// flags and fpscr with `want`, and sp with garbage, which the stub must ignore.
    struct round_trip {
        static inline reg_image in {};
        static inline reg_image want {};
        static inline int       mismatches {};
        /// Field of the first mismatch: r0-r15 as 0-15, d0-d31 as 16-47, then the flags, the
        /// other cpsr bits, the T bit, fpscr and the aliases as 48-52; -1 if none.
        static inline int first_mismatch {-1};
        /// The state the target is in.
        static inline bool thumb {};
        /// Whether the stub saves d16-d31; when it does not they must read as zero.
        static inline bool          stub_d32 {};
        static inline std::uint32_t seen_sp {};
        static inline std::uint32_t seen_pc {};
        /// Assigned to ctx.pc when nonzero.
        static inline std::uint32_t redirect {};

        static void mismatch(int field) {
            if (mismatches++ == 0) {
                first_mismatch = field;
            }
        }

        // d16-d31 are call-clobbered, and with NEON (FreeBSD's armv7 default) an optimized
        // build copies through q8-q15, so the forced-D16 test could not tell the stub's work from
        // the callback's own. Compiled for 16 D registers, the callback leaves them alone.
#    ifdef __clang__
        [[gnu::target("no-neon,no-d32")]]
#    else
        [[gnu::target("fpu=vfpv3-d16")]]
#    endif
        static void callback(context &ctx) {
            for (std::size_t n = 0; n < 16; ++n) {
                if (loaded(n) && *reg_at(ctx, n) != in.r.at(n)) {
                    mismatch(static_cast<int>(n));
                }
            }
            for (std::size_t n = 0; n < 32; ++n) {
                const std::uint64_t expected = n < 16 || stub_d32 ? in.d.at(n) : 0;
                if (dreg_at(ctx, n)->u64 != expected) {
                    mismatch(16 + static_cast<int>(n));
                }
            }
            if ((ctx.cpsr & k_apsr_flags) != (in.apsr & k_apsr_flags)) {
                mismatch(48);
            }
            if ((ctx.cpsr & ~(k_apsr_flags | k_t_bit)) != 0) {
                mismatch(49);
            }
            if (((ctx.cpsr & k_t_bit) != 0) != thumb) {
                mismatch(50);
            }
            if (ctx.fpscr != in.fpscr) {
                mismatch(51);
            }
            if (ctx.ip != ctx.r12 || ctx.sp != ctx.r13 || ctx.lr != ctx.r14 || ctx.pc != ctx.r15) {
                mismatch(52);
            }
            seen_sp = ctx.sp;
            seen_pc = ctx.pc;

            for (std::size_t n = 0; n < 16; ++n) {
                if (loaded(n)) {
                    *reg_at(ctx, n) = want.r.at(n);
                }
            }
            ctx.sp = 0xDEAD'BEEFU;
            for (std::size_t n = 0; n < 32; ++n) {
                dreg_at(ctx, n)->u64 = want.d.at(n);
            }
            ctx.cpsr  = (want.apsr & k_apsr_flags) | (ctx.cpsr & k_t_bit);
            ctx.fpscr = want.fpscr;
            if (redirect != 0) {
                ctx.pc = redirect;
            }
        }

        static void reset(std::uint32_t to, bool target_thumb, bool d32) {
            for (std::size_t n = 0; n < 16; ++n) {
                in.r.at(n)   = 0xA5A5'0000U | static_cast<std::uint32_t>((n << 8) | n);
                want.r.at(n) = ~in.r.at(n);
            }
            for (std::size_t n = 0; n < 32; ++n) {
                in.d.at(n)   = 0x0101'0101'0101'0101ULL * (n + 1);
                want.d.at(n) = ~in.d.at(n);
            }
            // N, C, Q and GE 0101 in; Z, V and GE 1010 out.
            in.apsr   = 0xA805'0000U;
            want.apsr = 0x500A'0000U;
            // N and C, DN and IXC in; Z and V, FZ, round towards plus infinity, DZC and IOC
            // out.
            in.fpscr       = 0xA200'0010U;
            want.fpscr     = 0x5140'0003U;
            in.d32         = detail::arm32::vfp_d32() ? 1U : 0U;
            mismatches     = 0;
            first_mismatch = -1;
            thumb          = target_thumb;
            stub_d32       = d32;
            seen_sp        = 0;
            seen_pc        = 0;
            redirect       = to;
        }
    };

    /// Runs the harness on round_trip::in, storing d16-d31 too when it loads them.
    auto run_harness(const state_code &c) -> reg_image {
        using fn = void(const reg_image *, reg_image *);
        reg_image out {};
        out.d32 = round_trip::in.d32;
        c.as<fn>()(&round_trip::in, &out);
        return out;
    }
} // namespace

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM32 mid hook patch lands on the stub entry of the target's state", "[mid]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c = plus1_code(thumb);
        calls::count = 0;
        {
            auto h = mid_hook<test_policies>::create(c.target(), &set_ax_41);
            REQUIRE(h.has_value());
            CHECK(h->form() == jump_form::rel32);
            CHECK(h->original_bytes().size() == 4);
            const std::uintptr_t entry = branch_target(c.hook(), thumb);
            if (thumb) {
                // B.W, opcode bits only.
                CHECK((u16_at(c.hook()) & 0xF800U) == 0xF000U);
                CHECK((u16_at(c.hook() + 2) & 0xD000U) == 0x9000U);
                CHECK(entry % 4 == 0);
                CHECK(u16_at(entry) == k_stub_bx_pc);
            } else {
                CHECK((u32_at(c.hook()) & 0xFF00'0000U) == 0xEA00'0000U);
                CHECK(u32_at(entry) == k_stub_push);
            }
            CHECK(c.as<int(int)>()(5) == 42);
        }
        {
            using P = with_patch<test_policies, patch::abs_only>;
            auto h  = mid_hook<P>::create(c.target(), &set_ax_41);
            REQUIRE(h.has_value());
            CHECK(h->form() == jump_form::abs_indirect);
            std::uintptr_t literal = 0;
            if (thumb) {
                // nop; ldr.w pc, [pc]; .word entry | 1, at a 2-mod-4 target. Its 10 bytes take
                // three 4-byte instructions; the last 2 are a nop.
                REQUIRE(h->original_bytes().size() == 12);
                CHECK(u16_at(c.hook()) == 0xBF00U);
                CHECK(u32_at(c.hook() + 2) == 0xF000'F8DFU);
                literal = u32_at(c.hook() + 6);
                CHECK((literal & 1U) == 1U);
                CHECK(u16_at(literal & ~std::uintptr_t {1}) == k_stub_bx_pc);
            } else {
                // ldr pc, [pc, #-4]; .word entry
                REQUIRE(h->original_bytes().size() == 8);
                CHECK(u32_at(c.hook()) == 0xE51F'F004U);
                literal = u32_at(c.hook() + 4);
                CHECK(u32_at(literal) == k_stub_push);
            }
            CHECK(c.as<int(int)>()(5) == 42);
        }
        CHECK(calls::count == 2);
        CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
        CHECK(c.as<int(int)>()(5) == 6);
    }
}

TEST_CASE("ARM32 mid hook modifies r0 and reads an argument register", "[mid]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto    c    = plus1_code(thumb);
        std::uint32_t arg  = 0;
        std::uint32_t pc   = 0;
        std::uint32_t cpsr = 0;
        auto          h    = mid_hook<test_policies>::create(c.target(), [&](context &ctx) {
            arg    = ctx.r0;
            pc     = ctx.pc;
            cpsr   = ctx.cpsr;
            ctx.r0 = 41;
        });
        REQUIRE(h.has_value());
        CHECK(c.as<int(int)>()(1234) == 42);
        CHECK(arg == 1234);
        // The relocated add, in the target's state, with bit 0 clear.
        CHECK((pc & 1U) == 0);
        CHECK(pc != c.hook());
        CHECK(((cpsr & k_t_bit) != 0) == thumb);
        h->reset();
        CHECK(c.as<int(int)>()(1234) == 1235);
    }
}

TEST_CASE("ARM32 mid hook writes d0 as a double", "[mid]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c    = double_code(thumb);
        double     seen = 0.0;
        auto       h    = mid_hook<test_policies>::create(c.target(), [&seen](context &ctx) {
            seen       = ctx.d0.f64;
            ctx.d0.f64 = 2.5;
        });
        REQUIRE(h.has_value());
        CHECK(c.as<double(double, double)>()(-1.0, 1.25) == 2.5);
        CHECK(seen == 1.25);
    }
}

TEST_CASE("ARM32 mid hook redirects through pc, into either state", "[mid]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c = plus1_code(thumb);
        {
            // Same state.
            const auto alt  = ret7_code(thumb);
            calls::redirect = alt.buf.address();
            auto h          = mid_hook<test_policies>::create(c.target(), &redirect_rip);
            REQUIRE(h.has_value());
            CHECK(c.as<int(int)>()(5) == 7);
        }
        {
            // The other state, by flipping the T bit.
            // Not through a template: GCC gives each target attribute its own function type,
            // which mangles like the plain one.
            const std::uintptr_t to = thumb ? reinterpret_cast<std::uintptr_t>(&a32_ret7)
                                            : reinterpret_cast<std::uintptr_t>(&t32_ret7);
            REQUIRE((to & 1U) == (thumb ? 0U : 1U));
            auto h = mid_hook<test_policies>::create(c.target(), [to](context &ctx) {
                ctx.pc = static_cast<std::uint32_t>(to & ~std::uintptr_t {1});
                ctx.cpsr ^= k_t_bit;
            });
            REQUIRE(h.has_value());
            CHECK(c.as<int(int)>()(5) == 7);
        }
        CHECK(c.as<int(int)>()(5) == 6);
    }
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM32 every register round-trips through the context", "[mid]") {
    const bool d32 = detail::arm32::vfp_d32();
    // Which D register count the CPU (or qemu's model of it) has.
    INFO("HWCAP_VFPD32: " << d32);
    for (const auto &[thumb, redirected] :
         {std::pair {false, false}, {false, true}, {true, false}, {true, true}}) {
        CAPTURE(thumb, redirected);
        const auto c    = harness_code(thumb);
        const auto hook = static_cast<std::uint32_t>(c.hook());
        // Redirected: skipping the hooked nop resumes the harness right after it, in the same
        // state.
        round_trip::reset(redirected ? hook + 4 : 0, thumb, d32);
        // Alive until the end, so the trampoline seen_pc points into stays mapped.
        auto h = mid_hook<test_policies>::create(c.target(), &round_trip::callback);
        REQUIRE(h.has_value());
        const reg_image out = run_harness(c);
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        // ctx.pc starts at the relocated nop, bit 0 clear.
        REQUIRE(round_trip::seen_pc != 0);
        CHECK((round_trip::seen_pc & 1U) == 0);
        CHECK(round_trip::seen_pc != hook);
        CHECK(u32_at(round_trip::seen_pc) == (thumb ? k_nop_w : k_nop_a32));
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            if (loaded(n)) {
                CHECK(out.r.at(n) == round_trip::want.r.at(n));
            }
        }
        CHECK(round_trip::seen_sp == out.r.at(13));
        CHECK((out.apsr & k_apsr_flags) == (round_trip::want.apsr & k_apsr_flags));
        CHECK(out.fpscr == round_trip::want.fpscr);
        for (std::size_t n = 0; n < (d32 ? 32U : 16U); ++n) {
            CAPTURE(n);
            CHECK(out.d.at(n) == round_trip::want.d.at(n));
        }
    }
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM32 mid hook with the D32 flag forced clear leaves d16-d31 alone", "[mid]") {
    const bool d32 = detail::arm32::vfp_d32();
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c = harness_code(thumb);
        round_trip::reset(0, thumb, false);
        reg_image out {};
        {
            const forced_d16 force;
            auto             h = mid_hook<test_policies>::create(c.target(), &round_trip::callback);
            REQUIRE(h.has_value());
            out = run_harness(c);
        }
        // The callback saw d16-d31 as zero, and its writes to them had no effect.
        CAPTURE(round_trip::first_mismatch);
        CHECK(round_trip::mismatches == 0);
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            CHECK(out.d.at(n) == round_trip::want.d.at(n));
        }
        if (d32) {
            for (std::size_t n = 16; n < 32; ++n) {
                CAPTURE(n);
                CHECK(out.d.at(n) == round_trip::in.d.at(n));
            }
        }
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            if (loaded(n)) {
                CHECK(out.r.at(n) == round_trip::want.r.at(n));
            }
        }
    }
}

TEST_CASE("ARM32 mid hook runs a capturing lambda in either state", "[mid]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c     = plus1_code(thumb);
        int        count = 0;
        auto h = mid_hook<test_policies>::create(c.target(), [&count](context &) { ++count; });
        REQUIRE(h.has_value());
        for (int i = 0; i < 3; ++i) {
            CHECK(c.as<int(int)>()(i) == i + 1);
        }
        CHECK(count == 3);
    }
}

TEST_CASE("ARM32 mid hook observer kind in either state", "[mid]") {
    using P = with_observer<test_policies, recording_observer>;
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c                  = plus1_code(thumb);
        recording_observer::patches   = 0;
        recording_observer::unpatches = 0;
        auto h                        = mid_hook<P>::create(c.target(), &count_only);
        REQUIRE(h.has_value());
        CHECK(recording_observer::patches == 1);
        CHECK(recording_observer::patch == patch_kind::mid_hook);
        h->reset();
        CHECK(recording_observer::unpatches == 1);
        CHECK(recording_observer::unpatch == patch_kind::mid_hook);
    }
}
#endif
