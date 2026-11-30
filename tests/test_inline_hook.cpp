#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#ifdef SHNG_OS_LINUX
#    include <sys/mman.h>
#endif

#include "support/code_buffer.hpp"
#include "support/counting_threads.hpp"
#include "support/sample_code.hpp"

// RV64 cannot create these hooks until the inline hook engine (Task 4) lands.
#ifndef SHNG_ARCH_RV64

#if defined(_MSC_VER)
#    define SHNG_TEST_NOINLINE __declspec(noinline)
#elif defined(__clang__)
#    define SHNG_TEST_NOINLINE [[gnu::noinline]]
#else
#    define SHNG_TEST_NOINLINE [[gnu::noipa]]
#endif

#if defined(SHNG_ARCH_X86)
#    if defined(_MSC_VER)
#        define SHNG_TEST_STDCALL __stdcall
#    else
#        define SHNG_TEST_STDCALL __attribute__((stdcall))
#    endif
#endif

namespace {
    using namespace shng;

    using test_policies = with_threads<default_policies, threads::none>;

    template<class P>
    using patched = with_patch<test_policies, P>;

    auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(size);
        std::memcpy(out.data(), reinterpret_cast<const void *>(address), size);
        return out;
    }

    auto to_vector(std::span<const std::uint8_t> s) -> std::vector<std::uint8_t> {
        return {s.begin(), s.end()};
    }

    using test::k_ret43;

    /// One hook object per hook type, so a plain function can reach original().
    template<class Hook>
    struct slot {
        static inline Hook hook;

        static auto plus_100() -> int { return hook.original()() + 100; }
    };

    volatile int g_sink;

    SHNG_TEST_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    int (*volatile g_add)(int, int) = &add;

    using add_hook = inline_hook<int(int, int), test_policies>;
    add_hook g_add_hook;

    auto add_destination(int a, int b) -> int {
        return g_add_hook.original()(a, b) * 10;
    }

    struct always_fail_alloc {
        static auto allocate(std::size_t, alloc::near_range range, const options &)
            -> std::expected<alloc::allocation, error> {
            return make_error(errc::no_memory_in_range, range.lo);
        }
        static void free(const alloc::allocation &) {}
    };

    struct five_rel32 {
        static constexpr std::array forms {jump_form::rel32,
                                           jump_form::rel32,
                                           jump_form::rel32,
                                           jump_form::rel32,
                                           jump_form::rel32};
    };

    /// Thread policy whose every freeze fails, counting the attempts.
    struct failing_threads {
        static inline int calls = 0;

        template<memory::memory_policy M>
        static auto run_frozen(std::span<const threads::ip_map> /*maps*/,
                               detail::function_ref<std::expected<void, error>()> /*fn*/,
                               const options & /*opts*/) -> std::expected<void, error> {
            ++calls;
            return make_error(errc::thread_freeze_failed);
        }
    };

    struct counting_destination {
        static inline int reached = 0;

        static auto fn() -> int {
            ++reached;
            return 7;
        }
    };

    struct recording_observer {
        static inline int                       patches {};
        static inline int                       unpatches {};
        static inline patch_kind                kind {};
        static inline std::uintptr_t            address {};
        static inline std::vector<std::uint8_t> original;
        static inline std::vector<std::uint8_t> replacement;
        static inline std::vector<std::uint8_t> restored;

        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> before,
                             std::span<const std::uint8_t> after,
                             patch_kind                    k) {
            ++patches;
            kind        = k;
            address     = a;
            original    = to_vector(before);
            replacement = to_vector(after);
        }

        static void
            on_unpatch(std::uintptr_t a, std::span<const std::uint8_t> bytes, patch_kind k) {
            ++unpatches;
            kind     = k;
            address  = a;
            restored = to_vector(bytes);
        }
    };

#if defined(SHNG_ARCH_X86)
    SHNG_TEST_NOINLINE auto SHNG_TEST_STDCALL triple(int x) -> int {
        g_sink = x;
        return x * 3;
    }

    int(SHNG_TEST_STDCALL *volatile g_triple)(int) = &triple;

    using triple_hook = inline_hook<int SHNG_TEST_STDCALL(int), test_policies>;
    triple_hook g_triple_hook;

    auto SHNG_TEST_STDCALL triple_destination(int x) -> int {
        return g_triple_hook.original()(x) + 1;
    }
#endif
} // namespace

TEST_CASE("hooks a compiled function", "[inline]") {
    REQUIRE(g_add(1, 2) == 3);
    auto h = add_hook::create(&add, &add_destination);
    REQUIRE(h.has_value());
    g_add_hook = std::move(*h);
    CHECK(g_add_hook.enabled());
    CHECK(g_add_hook.target() == reinterpret_cast<std::uintptr_t>(&add));
    CHECK(g_add_hook.destination() == &add_destination);
    CHECK(g_add(1, 2) == 30);
    g_add_hook.reset();
    CHECK_FALSE(g_add_hook);
    CHECK(g_add(1, 2) == 3);
}

TEST_CASE("rel32 form installs", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.form() == jump_form::rel32);
    CHECK(code.as<int()>()() == 143);
    CHECK(slot<hook_t>::hook.original()() == 43);
    slot<hook_t>::hook.reset();
    CHECK(code.as<int()>()() == 43);
}

#if defined(SHNG_ARCH_X64)
TEST_CASE("abs form installs", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.form() == jump_form::abs_indirect);
    CHECK(slot<hook_t>::hook.original_bytes().size() == 14);
    CHECK(code.as<int()>()() == 143);
    slot<hook_t>::hook.reset();
    CHECK(code.as<int()>()() == 43);
}
#endif

TEST_CASE("every attempt is recorded", "[inline]") {
    using hook_t = inline_hook<int(), with_alloc<test_policies, always_fail_alloc>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    const error &e = h.error();
    CHECK(e.code == errc::no_memory_in_range);
#if defined(SHNG_ARCH_X64)
    REQUIRE(e.attempt_count == 2);
    CHECK(e.attempts[0].form == jump_form::rel32);
    CHECK(e.attempts[1].form == jump_form::abs_indirect);
    CHECK(e.attempts[1].code == errc::no_memory_in_range);
#else
    REQUIRE(e.attempt_count == 1);
    CHECK(e.attempts[0].form == jump_form::rel32);
#endif
    CHECK(e.attempts[0].code == errc::no_memory_in_range);
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

TEST_CASE("attempt count saturates at four", "[inline]") {
    using hook_t =
        inline_hook<int(), with_patch<with_alloc<test_policies, always_fail_alloc>, five_rel32>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().attempt_count == 4);
    CHECK(h.error().code == errc::no_memory_in_range);
}

TEST_CASE("enable failure is reported once and not as a form attempt", "[inline]") {
    using hook_t =
        inline_hook<int(), with_patch<with_threads<test_policies, failing_threads>, five_rel32>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    failing_threads::calls = 0;
    const auto h           = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(h.error().attempt_count == 0);
    CHECK(failing_threads::calls == 1);
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("hot patch over CC padding", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::hot_patch_first>>;
    constexpr std::array<std::uint8_t, 12>
         bytes {0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3};
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + 5;
    auto h = hook_t::create(reinterpret_cast<void *>(target), &counting_destination::fn);
    REQUIRE(h.has_value());
    CHECK(h->form() == jump_form::hot_patch);
    CHECK(h->original_bytes().size() == 7);
    CHECK(to_vector(h->original_bytes()) ==
          std::vector<std::uint8_t> {0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x8B, 0xFF});
    // Only the redirect is exercised: the relocated `mov edi, edi` would clobber the upper half
    // of rdi, which is callee-saved on Win64, so original() is not called.
    CHECK(reinterpret_cast<int (*)()>(target)() == 7);
    CHECK(counting_destination::reached == 1);
    h->reset();
    CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
}

TEST_CASE("hot patch disable sends a thread on the rel32 jump back to the target", "[inline]") {
    using hook_t =
        inline_hook<int(), with_threads<patched<patch::hot_patch_first>, test::counting_threads>>;
    constexpr std::array<std::uint8_t, 12>
         bytes {0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3};
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + 5;
    auto h = hook_t::create(reinterpret_cast<void *>(target), &counting_destination::fn);
    REQUIRE(h.has_value());
    REQUIRE(h->form() == jump_form::hot_patch);
    REQUIRE(h->disable().has_value());
    // Once the padding is back, a thread that took the short jump and stopped on the E9 must
    // restart at the target.
    CHECK(test::counting_threads::has_map(code.address(), target));
    h->reset();
}

TEST_CASE("hot patch needs padding before the target", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::hot_patch_first>>;
    // Padding is mixed, so hot_patch fails and rel32 is used instead.
    std::array<std::uint8_t, 5 + k_ret43.size()> bytes {0xCC, 0x90, 0xCC, 0xCC, 0xCC};
    std::memcpy(bytes.data() + 5, k_ret43.data(), k_ret43.size());
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(reinterpret_cast<void *>(code.address() + 5), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    CHECK(h->form() == jump_form::rel32);
}

TEST_CASE("function shorter than patch fails", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    constexpr std::array<std::uint8_t, 15> bytes {0xC3,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC,
                                                  0xCC};
    auto                                   code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::not_enough_space);
    CHECK(h.error().attempt_count == 1);
    CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
}

TEST_CASE("hook over an internal branch into the stolen range runs", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    // xor eax, eax; je +0; inc eax; ret. The je lands on offset 4, inside the overwritten bytes,
    // so the trampoline only works if it is retargeted to the relocated inc.
    constexpr std::array<std::uint8_t, 7> bytes {0x31, 0xC0, 0x74, 0x00, 0xFF, 0xC0, 0xC3};
    auto                                  code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.original_bytes().size() == 6);
    CHECK(code.as<int()>()() == 101);
    slot<hook_t>::hook.reset();
    CHECK(code.as<int()>()() == 1);
}
#endif

#if defined(SHNG_ARCH_X64)
namespace {
    auto forty_three() -> int {
        return 43;
    }

    /// Two adjacent `jmp [rip+0]` thunks, each followed by its 8-byte slot holding `fn`.
    auto make_thunks(int (*fn)()) -> test::code_buffer {
        std::array<std::uint8_t, 28> bytes {};
        const auto                   slot_value = reinterpret_cast<std::uintptr_t>(fn);
        for (std::size_t base : {std::size_t {0}, std::size_t {14}}) {
            bytes[base]     = 0xFF;
            bytes[base + 1] = 0x25;
            std::memcpy(bytes.data() + base + 6, &slot_value, sizeof(slot_value));
        }
        return test::make_code(bytes);
    }
} // namespace

TEST_CASE("abs form stops at jmp through rip-relative memory", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    auto code    = make_thunks(&forty_three);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), 28);
    const auto h      = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::not_enough_space);
    CHECK(bytes_at(code.address(), 28) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("rel32 form steals only the jmp through rip-relative memory", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = make_thunks(&forty_three);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.original_bytes().size() == 6);
    CHECK(code.as<int()>()() == 143);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the second thunk.
    CHECK(reinterpret_cast<int (*)()>(code.address() + 14)() == 43);
    slot<hook_t>::hook.reset();
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("rip-relative target relocates", "[inline]") {
    using hook_t                   = inline_hook<int(), test_policies>;
    constexpr std::uint32_t k_word = 0x1234'5678;
    // mov eax, [rip+10]; ret; padding; the word at offset 16.
    std::array<std::uint8_t, 20> bytes {0x8B, 0x05, 0x0A, 0x00, 0x00, 0x00, 0xC3};
    for (std::size_t i = 7; i < 16; ++i) {
        bytes[i] = 0xCC;
    }
    std::memcpy(bytes.data() + 16, &k_word, sizeof(k_word));
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    REQUIRE(code.as<int()>()() == static_cast<int>(k_word));
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.original()() == static_cast<int>(k_word));
    CHECK(code.as<int()>()() == static_cast<int>(k_word) + 100);
    slot<hook_t>::hook.reset();
}
#endif

#ifdef SHNG_ARCH_ARM64
namespace {
    using test::a64;

    constexpr std::uint32_t k_bti_jc    = 0xD503'24DFU;
    constexpr std::uint32_t k_ldr_x16_8 = 0x5800'0050U;
    constexpr std::uint32_t k_br_x16    = 0xD61F'0200U;
    constexpr std::uint32_t k_b_mask    = 0xFC00'0000U;
    constexpr std::uint32_t k_b         = 0x1400'0000U;
    /// Beyond imm19 (+/-1 MiB, LDR literal, CBZ) but inside imm26 (+/-128 MiB, B).
    constexpr std::uintptr_t k_mid_distance = std::uintptr_t {4} << 20;
    /// Beyond imm26.
    constexpr std::uintptr_t k_far_distance = std::uintptr_t {512} << 20;

    using user_policies = with_alloc<test_policies, alloc::user>;

    struct hot_only {
        static constexpr std::array forms {jump_form::hot_patch};
    };

    template<class P>
    using user_patched = with_patch<user_policies, P>;

    /// One hook object per hook type, for an `int(int)` original.
    template<class Hook>
    struct arg_slot {
        static inline Hook hook;

        static auto plus_100(int x) -> int { return hook.original()(x) + 100; }
    };

    auto word_at(std::uintptr_t address) -> std::uint32_t {
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return w;
    }

    auto quad_at(std::uintptr_t address) -> std::uint64_t {
        std::uint64_t q {};
        std::memcpy(&q, reinterpret_cast<const void *>(address), sizeof(q));
        return q;
    }

    /// Where the `B` at `at` goes.
    auto b_target(std::uintptr_t at) -> std::uintptr_t {
        const std::uint32_t w   = word_at(at);
        auto                imm = static_cast<std::int64_t>(w & 0x03FF'FFFFU);
        if ((imm & 0x0200'0000) != 0) {
            imm -= 0x0400'0000;
        }
        return at + static_cast<std::uintptr_t>(imm * 4);
    }

    /// An arena of arena::max_size bytes at least `distance` from `near`, for alloc::user.
    struct placed_arena {
        placed_arena(std::uintptr_t near, std::uintptr_t distance)
            : mem(test::make_code_away(near, distance, {}, arena::max_size)) {}

        [[nodiscard]] auto ok() const -> bool { return mem.address() != 0; }

        test::code_buffer mem;
        arena             region {mem.address(), mem.address(), mem.size()};
    };

    /// cbz w0, #16; mov w0, #7; nop; ret; mov w0, #9; ret: 9 for 0, else 7. The CBZ target is
    /// just past the 16 bytes abs_indirect steals.
    constexpr auto k_cbz =
        a64<6>({0x3400'0080, 0x5280'00E0, 0xD503'201F, 0xD65F'03C0, 0x5280'0120, 0xD65F'03C0});

    /// adrp x1, <this page>; add x1, x1, #0x40; ldr w0, [x1]; ldr w2, <0x48>; add w0, w0, w2;
    /// ret; then 1000 at 0x40 and 234 at 0x48: 1234 when the buffer is page aligned.
    auto make_adrp_literal() -> test::code_buffer {
        std::array<std::uint8_t, 0x4C> bytes {};
        const auto                     code =
            a64<6>({0x9000'0001, 0x9101'0021, 0xB940'0020, 0x1800'01E2, 0x0B02'0000, 0xD65F'03C0});
        std::ranges::copy(code, bytes.begin());
        const std::uint32_t a = 1000;
        const std::uint32_t b = 234;
        std::memcpy(bytes.data() + 0x40, &a, sizeof(a));
        std::memcpy(bytes.data() + 0x48, &b, sizeof(b));
        return test::make_code(bytes);
    }
} // namespace

TEST_CASE("ARM64 rel32 patch is a B and original() starts with BTI jc", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK(hook.original_bytes().size() == 4);
    CHECK((word_at(code.address()) & k_b_mask) == k_b);
    const auto entry = reinterpret_cast<std::uintptr_t>(hook.original());
    CHECK(word_at(entry) == k_bti_jc);
    // The copied `mov w0, #42`, then the B back to the `mov w1, #1` after it.
    CHECK(word_at(entry + 4) == 0x5280'0540U);
    CHECK(b_target(entry + 8) == code.address() + 4);
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

namespace {
    constexpr std::uint32_t k_bti_c = 0xD503'245FU;

    /// bti c; mov w0, #42; mov w1, #1; add w0, w0, w1; ret
    constexpr auto k_bti43 =
        a64<5>({0xD503'245F, 0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD65F'03C0});
    /// paciasp; mov w0, #42; mov w1, #1; add w0, w0, w1; autiasp; ret
    constexpr auto k_paciasp43 =
        a64<6>({0xD503'233F, 0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD503'23BF, 0xD65F'03C0});
    /// pacibsp; mov w0, #42; mov w1, #1; add w0, w0, w1; autibsp; ret
    constexpr auto k_pacibsp43 =
        a64<6>({0xD503'237F, 0x5280'0540, 0x5280'0021, 0x0B01'0000, 0xD503'23FF, 0xD65F'03C0});

    /// Remaps `code` read-execute with PROT_BTI, so an indirect branch into it that lands on no
    /// pad faults. False where there is no BTI: Windows, or a kernel or CPU without it.
    auto guard_bti([[maybe_unused]] const test::code_buffer &code) -> bool {
#    ifdef SHNG_OS_LINUX
        constexpr int k_prot_bti = 0x10;
        return ::mprotect(reinterpret_cast<void *>(code.address()),
                          code.size(),
                          PROT_READ | PROT_EXEC | k_prot_bti) == 0;
#    else
        return false;
#    endif
    }

    /// Hooks a function that starts with a landing pad and calls it through a function pointer
    /// (BLR) and through original() (BLR into the trampoline).
    template<class Policies>
    void check_pad_hook(std::span<const std::uint8_t> bytes, std::size_t pad_words) {
        using hook_t = inline_hook<int(), Policies>;
        auto code    = test::make_code(bytes);
        REQUIRE(code.address() != 0);
        CAPTURE(guard_bti(code));
        auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        auto &hook         = slot<hook_t>::hook;
        // The pad stays, or a BTI c replaces the PACIxSP, which moves into the trampoline.
        CHECK(word_at(code.address()) == k_bti_c);
        CHECK((word_at(code.address() + 4) & k_b_mask) == k_b);
        CHECK(hook.original_bytes().size() == 4 * pad_words);
        int (*volatile fn)() = code.as<int()>();
        CHECK(fn() == 143);
        CHECK(hook.original()() == 43);
        hook.reset();
        CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
        CHECK(fn() == 43);
    }
} // namespace

TEST_CASE("ARM64 hook keeps the landing pad of a BTI-guarded function", "[inline]") {
    using rel32_policies = patched<patch::rel32_only>;
    SECTION("BTI c, default memory policy") {
        check_pad_hook<rel32_policies>(k_bti43, 1);
    }
    SECTION("PACIASP, default memory policy") {
        check_pad_hook<rel32_policies>(k_paciasp43, 2);
    }
    SECTION("PACIBSP, default memory policy") {
        check_pad_hook<rel32_policies>(k_pacibsp43, 2);
    }
#    ifdef SHNG_OS_LINUX
    // Writes through /proc/self/mem leave the page protection, PROT_BTI included, untouched,
    // also under qemu-user.
    using mem_policies = with_memory<rel32_policies, memory::linux_proc_self_mem>;
    SECTION("BTI c, proc_self_mem") {
        check_pad_hook<mem_policies>(k_bti43, 1);
    }
    SECTION("PACIASP, proc_self_mem") {
        check_pad_hook<mem_policies>(k_paciasp43, 2);
    }
    SECTION("PACIBSP, proc_self_mem") {
        check_pad_hook<mem_policies>(k_pacibsp43, 2);
    }
#    endif
}

TEST_CASE("ARM64 destination beyond B reach goes through a thunk", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    // mov w0, #7; ret
    const auto far =
        test::make_code_away(code.address(), k_far_distance, a64<2>({0x5280'00E0, 0xD65F'03C0}));
    if (far.address() == 0) {
        SKIP("no page could be mapped 512 MiB or more from the target");
    }
    auto h = hook_t::create(code.as<int()>(), far.as<int()>());
    REQUIRE(h.has_value());
    CHECK(code.as<int()>()() == 7);
    CHECK(h->original()() == 43);

    const std::uintptr_t thunk = b_target(code.address());
    const auto           entry = reinterpret_cast<std::uintptr_t>(h->original());
    CHECK(entry == thunk + 16);
    CHECK(word_at(thunk) == k_ldr_x16_8);
    CHECK(word_at(thunk + 4) == k_br_x16);
    CHECK(quad_at(thunk + 8) == far.address());
    CHECK(word_at(entry) == k_bti_jc);
    h->reset();
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("ARM64 trampoline out of B reach fails and leaves the target unchanged", "[inline]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    placed_arena far {code.address(), k_far_distance};
    if (!far.ok()) {
        SKIP("no page could be mapped 512 MiB or more from the target");
    }
    const options o {.user_arena = &far.region};

    SECTION("rel32") {
        using hook_t = inline_hook<int(), user_patched<patch::rel32_only>>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::no_memory_in_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::rel32);
    }
    SECTION("the default forms never fall back to the absolute form") {
        using hook_t = inline_hook<int(), user_policies>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::no_memory_in_range);
        CHECK(h.error().attempt_count == 1);
    }
    SECTION("abs_indirect without allow_scratch_clobber") {
        using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::ip_relative_out_of_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::abs_indirect);
    }
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("ARM64 abs form installs with allow_scratch_clobber", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(),
                            &slot<hook_t>::plus_100,
                            options {.allow_scratch_clobber = true});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK(hook.form() == jump_form::abs_indirect);
    CHECK(hook.original_bytes().size() == 16);
    CHECK(word_at(code.address()) == k_ldr_x16_8);
    CHECK(word_at(code.address() + 4) == k_br_x16);
    CHECK(quad_at(code.address() + 8) == reinterpret_cast<std::uintptr_t>(&slot<hook_t>::plus_100));
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

TEST_CASE("ARM64 abs form disable restarts a thread stopped inside the patch", "[inline]") {
    using hook_t =
        inline_hook<int(), with_threads<patched<patch::abs_only>, test::counting_threads>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(),
                            &slot<hook_t>::plus_100,
                            options {.allow_scratch_clobber = true});
    REQUIRE(h.has_value());
    REQUIRE(h->disable().has_value());
    // A thread between the patch's LDR x16 and BR x16 has run no original instruction.
    CHECK(test::counting_threads::has_map(code.address() + 4, code.address()));
    h->reset();
}

TEST_CASE("ARM64 abs form with a far trampoline returns through x16", "[inline]") {
    using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    placed_arena far {code.address(), k_far_distance};
    if (!far.ok()) {
        SKIP("no page could be mapped 512 MiB or more from the target");
    }
    auto h = hook_t::create(code.as<int()>(),
                            &slot<hook_t>::plus_100,
                            options {.user_arena = &far.region, .allow_scratch_clobber = true});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto      &hook    = slot<hook_t>::hook;
    const auto entry   = reinterpret_cast<std::uintptr_t>(hook.original());
    CHECK(entry >= far.mem.address());
    CHECK(entry < far.mem.address() + far.mem.size());
    // BTI jc, the four stolen plain instructions, then the x16 jump back past them.
    CHECK(word_at(entry) == k_bti_jc);
    CHECK(word_at(entry + 20) == k_ldr_x16_8);
    CHECK(word_at(entry + 24) == k_br_x16);
    CHECK(quad_at(entry + 28) == code.address() + 16);
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(code.as<int()>()() == 43);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM64 conditional branch in the stolen bytes", "[inline]") {
    auto code = test::make_code(k_cbz);
    REQUIRE(code.address() != 0);
    const auto fn = code.as<int(int)>();
    REQUIRE(fn(0) == 9);
    REQUIRE(fn(1) == 7);

    const auto check = [&](auto &hook) -> void {
        CHECK(fn(0) == 109);
        CHECK(fn(1) == 107);
        CHECK(hook.original()(0) == 9);
        CHECK(hook.original()(1) == 7);
        hook.reset();
        CHECK(bytes_at(code.address(), k_cbz.size()) == to_vector(k_cbz));
    };

    SECTION("near trampoline") {
        using hook_t = inline_hook<int(int), patched<patch::rel32_only>>;
        auto h       = hook_t::create(fn, &arg_slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        arg_slot<hook_t>::hook = std::move(*h);
        check(arg_slot<hook_t>::hook);
    }
    SECTION("trampoline beyond CBZ reach: inverted CBNZ over a B") {
        using hook_t = inline_hook<int(int), user_patched<patch::rel32_only>>;
        placed_arena mid {code.address(), k_mid_distance};
        if (!mid.ok()) {
            SKIP("no page could be mapped 4 MiB or more from the target");
        }
        auto h =
            hook_t::create(fn, &arg_slot<hook_t>::plus_100, options {.user_arena = &mid.region});
        REQUIRE(h.has_value());
        const auto entry = reinterpret_cast<std::uintptr_t>(h->original());
        // cbnz w0, #8; b <code + 16>
        CHECK(word_at(entry + 4) == 0x3500'0040U);
        CHECK(b_target(entry + 8) == code.address() + 16);
        arg_slot<hook_t>::hook = std::move(*h);
        check(arg_slot<hook_t>::hook);
    }
    SECTION("trampoline beyond B reach: inverted CBNZ over the x16 branch") {
        using hook_t = inline_hook<int(int), user_patched<patch::abs_only>>;
        placed_arena far {code.address(), k_far_distance};
        if (!far.ok()) {
            SKIP("no page could be mapped 512 MiB or more from the target");
        }
        auto h = hook_t::create(fn,
                                &arg_slot<hook_t>::plus_100,
                                options {.user_arena = &far.region, .allow_scratch_clobber = true});
        REQUIRE(h.has_value());
        const auto entry = reinterpret_cast<std::uintptr_t>(h->original());
        // cbnz w0, #20; ldr x16, #8; br x16; .quad <code + 16>
        CHECK(word_at(entry + 4) == 0x3500'00A0U);
        CHECK(word_at(entry + 8) == k_ldr_x16_8);
        CHECK(quad_at(entry + 16) == code.address() + 16);
        arg_slot<hook_t>::hook = std::move(*h);
        check(arg_slot<hook_t>::hook);
    }
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM64 ADRP + ADD and LDR literal in the stolen bytes", "[inline]") {
    auto code = make_adrp_literal();
    REQUIRE(code.address() != 0);
    const auto clean = bytes_at(code.address(), 24);
    REQUIRE(code.as<int()>()() == 1234);

    const auto check = [&](auto &hook) -> void {
        CHECK(code.as<int()>()() == 1334);
        CHECK(hook.original()() == 1234);
        hook.reset();
        CHECK(bytes_at(code.address(), 24) == clean);
        CHECK(code.as<int()>()() == 1234);
    };

    SECTION("rel32 steals the ADRP, near trampoline") {
        using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
        auto h       = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        check(slot<hook_t>::hook);
    }
    SECTION("abs steals ADRP, ADD, LDR and LDR literal, trampoline beyond LDR literal reach") {
        using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
        placed_arena mid {code.address(), k_mid_distance};
        if (!mid.ok()) {
            SKIP("no page could be mapped 4 MiB or more from the target");
        }
        auto h = hook_t::create(code.as<int()>(),
                                &slot<hook_t>::plus_100,
                                options {.user_arena = &mid.region, .allow_scratch_clobber = true});
        REQUIRE(h.has_value());
        const auto entry = reinterpret_cast<std::uintptr_t>(h->original());
        // ADRP x1 -> ldr x1, #8; b #12; .quad <page>.
        CHECK(word_at(entry + 4) == 0x5800'0041U);
        CHECK(quad_at(entry + 12) == code.address());
        slot<hook_t>::hook = std::move(*h);
        check(slot<hook_t>::hook);
    }
    SECTION("abs, trampoline beyond B reach") {
        using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
        placed_arena far {code.address(), k_far_distance};
        if (!far.ok()) {
            SKIP("no page could be mapped 512 MiB or more from the target");
        }
        auto h = hook_t::create(code.as<int()>(),
                                &slot<hook_t>::plus_100,
                                options {.user_arena = &far.region, .allow_scratch_clobber = true});
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        check(slot<hook_t>::hook);
    }
}

TEST_CASE("ARM64 LDR literal as the stolen instruction", "[inline]") {
    using hook_t = inline_hook<int(), user_patched<patch::rel32_only>>;
    // ldr w0, #8; ret; .word 0x1234567
    const auto bytes = a64<3>({0x1800'0040, 0xD65F'03C0, 0x0123'4567});
    auto       code  = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    REQUIRE(code.as<int()>()() == 0x123'4567);
    placed_arena mid {code.address(), k_mid_distance};
    if (!mid.ok()) {
        SKIP("no page could be mapped 4 MiB or more from the target");
    }
    auto h = hook_t::create(code.as<int()>(),
                            &slot<hook_t>::plus_100,
                            options {.user_arena = &mid.region});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.original()() == 0x123'4567);
    CHECK(code.as<int()>()() == 0x123'4567 + 100);
    slot<hook_t>::hook.reset();
    CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
}

TEST_CASE("ARM64 hook over an internal branch into the stolen range runs", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    // mov w0, #0; cbz w0, #8; mov w0, #5; add w0, w0, #1; ret. The CBZ lands on the ADD, inside
    // the 16 stolen bytes, so it must be retargeted to the relocated copy.
    const auto bytes = a64<5>({0x5280'0000, 0x3400'0040, 0x5280'00A0, 0x1100'0400, 0xD65F'03C0});
    auto       code  = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    REQUIRE(code.as<int()>()() == 1);
    auto h = hook_t::create(code.as<int()>(),
                            &slot<hook_t>::plus_100,
                            options {.allow_scratch_clobber = true});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(code.as<int()>()() == 101);
    CHECK(slot<hook_t>::hook.original()() == 1);
    slot<hook_t>::hook.reset();
    CHECK(code.as<int()>()() == 1);
}

TEST_CASE("ARM64 function shorter than the abs patch fails", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    // ret; brk #0; brk #0; brk #0
    const auto bytes = a64<4>({0xD65F'03C0, 0xD420'0000, 0xD420'0000, 0xD420'0000});
    auto       code  = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const auto h = hook_t::create(code.as<int()>(),
                                  &slot<hook_t>::plus_100,
                                  options {.allow_scratch_clobber = true});
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::not_enough_space);
    CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
}

TEST_CASE("ARM64 has no hot patch and needs aligned targets", "[inline]") {
    STATIC_REQUIRE(patch::hot_patch_first::forms.size() == 1);
    STATIC_REQUIRE(patch::hot_patch_first::forms[0] == jump_form::rel32);
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    {
        using hook_t = inline_hook<int(), patched<hot_only>>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::invalid_argument);
    }
    {
        using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
        const auto h =
            hook_t::create(reinterpret_cast<void *>(code.address() + 2), &slot<hook_t>::plus_100);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::invalid_argument);
    }
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}
#endif

TEST_CASE("start_disabled does not patch", "[inline]") {
    using hook_t = inline_hook<int(), test_policies>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h =
        hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, options {.start_disabled = true});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK_FALSE(hook.enabled());
    CHECK(to_vector(hook.original_bytes()) ==
          bytes_at(code.address(), hook.original_bytes().size()));
    CHECK(code.as<int()>()() == 43);

    REQUIRE(hook.enable().has_value());
    CHECK(hook.enabled());
    CHECK(to_vector(hook.original_bytes()) !=
          bytes_at(code.address(), hook.original_bytes().size()));
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.enable().error().code == errc::already_enabled);

    REQUIRE(hook.disable().has_value());
    CHECK_FALSE(hook.enabled());
    CHECK(code.as<int()>()() == 43);
    CHECK(hook.disable().error().code == errc::not_enabled);
    hook.reset();
}

TEST_CASE("destructor restores before freeing", "[inline]") {
    using hook_t = inline_hook<int(), test_policies>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    {
        auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        CHECK(code.as<int()>()() == 143);
        // Leaving this scope destroys the moved-from hook, which must not touch the target.
    }
    CHECK(code.as<int()>()() == 143);
    {
        const hook_t local = std::move(slot<hook_t>::hook);
        CHECK_FALSE(slot<hook_t>::hook);
        CHECK(local.enabled());
    }
    CHECK(code.as<int()>()() == 43);
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

TEST_CASE("observer sees patch and unpatch", "[inline]") {
    using hook_t =
        inline_hook<int(), with_observer<patched<patch::rel32_only>, recording_observer>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    recording_observer::patches   = 0;
    recording_observer::unpatches = 0;
    auto h                        = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::unpatches == 0);
    CHECK(recording_observer::kind == patch_kind::inline_hook);
    CHECK(recording_observer::address == code.address());
    const auto original = to_vector(h->original_bytes());
    CHECK(recording_observer::original == original);
    CHECK(recording_observer::replacement == bytes_at(code.address(), h->original_bytes().size()));
    h->reset();
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::unpatches == 1);
    CHECK(recording_observer::restored == original);
}

TEST_CASE("disable maps cover the trampoline jump back", "[inline]") {
    using hook_t =
        inline_hook<int(), with_threads<patched<patch::rel32_only>, test::counting_threads>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    const auto entry = reinterpret_cast<std::uintptr_t>(h->original());
    // rel32 steals `mov eax, 42` (ARM64: `mov w0, #42`) alone, copied unchanged, so the jump
    // back follows its copy. On ARM64 the copy comes after the `BTI jc` at the entry.
#ifdef SHNG_ARCH_ARM64
    constexpr std::size_t k_stolen = 4;
    constexpr std::size_t k_bti    = 4;
#else
    constexpr std::size_t k_stolen = 5;
    constexpr std::size_t k_bti    = 0;
#endif
    const std::size_t stolen = h->original_bytes().size();
    REQUIRE(stolen == k_stolen);
    const std::uintptr_t copy = entry + k_bti;
    CHECK(test::counting_threads::has_map(code.address(), copy));
    REQUIRE(h->disable().has_value());
    CHECK(test::counting_threads::has_map(entry, code.address()));
    CHECK(test::counting_threads::has_map(copy, code.address()));
    CHECK(test::counting_threads::has_map(copy + stolen, code.address() + stolen));
    h->reset();
}

TEST_CASE("default policy pack satisfies policy_pack", "[inline]") {
    STATIC_REQUIRE(policy_pack<default_policies>);
    STATIC_REQUIRE(policy_pack<test_policies>);
    STATIC_REQUIRE_FALSE(policy_pack<int>);
    STATIC_REQUIRE(std::is_same_v<inline_hook<int(int)>::fn_type, int (*)(int)>);
}

#if defined(SHNG_ARCH_X86)
TEST_CASE("stdcall hook", "[inline]") {
    STATIC_REQUIRE(std::is_same_v<triple_hook::fn_type, int(SHNG_TEST_STDCALL *)(int)>);
    REQUIRE(g_triple(4) == 12);
    auto h = triple_hook::create(&triple, &triple_destination);
    REQUIRE(h.has_value());
    g_triple_hook = std::move(*h);
    CHECK(g_triple(4) == 13);
    g_triple_hook.reset();
    CHECK(g_triple(4) == 12);
}
#endif

#endif // SHNG_ARCH_RV64
