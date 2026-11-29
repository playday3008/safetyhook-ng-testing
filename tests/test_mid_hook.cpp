#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <span>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

#include "support/code_buffer.hpp"
#include "support/counting_heap.hpp"

namespace {
    using namespace shng;

    using test_policies = with_threads<default_policies, threads::none>;

    /// `x + 1` for an int argument, with the 5-byte `add eax, imm32` at k_add_at so a hook there
    /// steals exactly that instruction.
#if defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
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

    /// Returns its float argument (the second one on x64) through the native float return path,
    /// with a 5-byte nop at k_float_hook_at while xmm0 holds the value.
#if defined(SHNG_ARCH_X64)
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

    /// mov eax, 1; ret. Hooked at its first instruction.
    constexpr std::array<std::uint8_t, 6> k_ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    /// mov eax, 7; ret. Redirect target.
    constexpr std::array<std::uint8_t, 6> k_ret7 {0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};

    auto at(const test::code_buffer &code, std::size_t offset) -> void * {
        return reinterpret_cast<void *>(code.address() + offset);
    }

    auto call_float(const test::code_buffer &code, float value) -> float {
#if defined(SHNG_ARCH_X64)
        return code.as<float_fn>()(-1.0F, value);
#else
        return code.as<float_fn>()(value);
#endif
    }

    void set_ax(context &ctx, std::uintptr_t v) {
#if defined(SHNG_ARCH_X64)
        ctx.rax = v;
#else
        ctx.eax = v;
#endif
    }

    /// The first integer argument as seen at the hook point, which has not moved the stack.
    auto first_arg(const context &ctx) -> std::uintptr_t {
#if defined(SHNG_ARCH_X64) && defined(SHNG_OS_WINDOWS)
        return ctx.rcx;
#elif defined(SHNG_ARCH_X64)
        return ctx.rdi;
#else
        std::uint32_t arg {};
        std::memcpy(&arg, reinterpret_cast<const void *>(ctx.esp + 4), sizeof(arg));
        return arg;
#endif
    }

    auto stack_of(const context &ctx) -> std::uintptr_t {
#if defined(SHNG_ARCH_X64)
        return ctx.rsp;
#else
        return ctx.esp;
#endif
    }

    auto trampoline_stack(context &ctx) -> std::uintptr_t & {
#if defined(SHNG_ARCH_X64)
        return ctx.trampoline_rsp;
#else
        return ctx.trampoline_esp;
#endif
    }

    auto ip_of(context &ctx) -> std::uintptr_t & {
#if defined(SHNG_ARCH_X64)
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
        calls::xmm0     = ctx.xmm0.f32[0];
        ctx.xmm0.f32[0] = 2.5F;
    }

    void redirect_through_slot(context &ctx) {
        *reinterpret_cast<std::uintptr_t *>(trampoline_stack(ctx)) = calls::redirect;
    }

    void redirect_rip(context &ctx) {
        ip_of(ctx) = calls::redirect;
    }

    void return_to_caller(context &ctx) {
        set_ax(ctx, 99);
        trampoline_stack(ctx) = stack_of(ctx);
    }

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

TEST_CASE("xmm0.f32[0] is writable", "[mid]") {
    auto code = test::make_code(k_float);
    REQUIRE(code.address() != 0);
    calls::xmm0 = 0.0F;
    auto h      = mid_hook<test_policies>::create(at(code, k_float_hook_at), &write_xmm0);
    REQUIRE(h.has_value());
    CHECK(call_float(code, 1.25F) == 2.5F);
    CHECK(calls::xmm0 == 1.25F);
}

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
    CHECK(h->original_bytes().size() == 5);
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
#else
    CHECK(e.code == errc::no_memory_in_range);
    REQUIRE(e.attempt_count == 1);
    CHECK(e.attempts[0].form == jump_form::rel32);
    CHECK(e.attempts[0].code == errc::no_memory_in_range);
#endif
}
