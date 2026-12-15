#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <initializer_list>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/threads.hpp>

#ifdef SHNG_OS_LINUX
#    include <sys/mman.h>
#endif

#include "support/code_buffer.hpp"
#include "support/counting_threads.hpp"
#include "support/describe.hpp"
#ifdef SHNG_OS_LINUX
#    include "support/proc_mem.hpp"
#endif
#include "support/sample_code.hpp"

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

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM32)
TEST_CASE("abs form installs", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    CHECK(slot<hook_t>::hook.form() == jump_form::abs_indirect);
#    ifdef SHNG_ARCH_ARM32
    CHECK(slot<hook_t>::hook.original_bytes().size() == 8);
#    else
    CHECK(slot<hook_t>::hook.original_bytes().size() == 14);
#    endif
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
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM32)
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
namespace {
    struct counting_destination {
        static inline int reached = 0;

        static auto fn() -> int {
            ++reached;
            return 7;
        }
    };
} // namespace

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

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
namespace {
    using test::a64;
    using test::words;

    using user_policies = with_alloc<test_policies, alloc::user>;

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

    /// An arena of arena::max_size bytes at least `distance` from `near`, for alloc::user.
    struct placed_arena {
        placed_arena(std::uintptr_t near, std::uintptr_t distance)
            : mem(test::make_code_away(near, distance, {}, arena::max_size)) {}

        [[nodiscard]] auto ok() const -> bool { return mem.address() != 0; }

        test::code_buffer mem;
        arena             region {mem.address(), mem.address(), mem.size()};
    };
} // namespace
#endif

#ifdef SHNG_ARCH_ARM64
namespace {
    constexpr std::uint32_t k_bti_jc    = 0xD503'24DFU;
    constexpr std::uint32_t k_ldr_x16_8 = 0x5800'0050U;
    constexpr std::uint32_t k_br_x16    = 0xD61F'0200U;
    constexpr std::uint32_t k_b_mask    = 0xFC00'0000U;
    constexpr std::uint32_t k_b         = 0x1400'0000U;
    /// Beyond imm19 (+/-1 MiB, LDR literal, CBZ) but inside imm26 (+/-128 MiB, B).
    constexpr std::uintptr_t k_mid_distance = std::uintptr_t {4} << 20;
    /// Beyond imm26.
    constexpr std::uintptr_t k_far_distance = std::uintptr_t {512} << 20;

    struct hot_only {
        static constexpr std::array forms {jump_form::hot_patch};
    };

    /// Where the `B` at `at` goes.
    auto b_target(std::uintptr_t at) -> std::uintptr_t {
        const std::uint32_t w   = word_at(at);
        auto                imm = static_cast<std::int64_t>(w & 0x03FF'FFFFU);
        if ((imm & 0x0200'0000) != 0) {
            imm -= 0x0400'0000;
        }
        return at + static_cast<std::uintptr_t>(imm * 4);
    }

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
        const bool guarded = guard_bti(code);
        CAPTURE(guarded);
#    ifdef SHNG_OS_LINUX
        // Writes through /proc/self/mem to the read-execute page fail where the kernel refuses
        // forced writes, and the hook is not created.
        if (std::is_same_v<typename Policies::memory, memory::linux_proc_self_mem> && guarded &&
            !test::kernel_forces_proc_mem_writes()) {
            auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
            REQUIRE_FALSE(h.has_value());
            CHECK(h.error().code == errc::not_supported);
            CHECK(h.error().os_code == EIO);
            CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
            int (*volatile fn)() = code.as<int()>();
            CHECK(fn() == 43);
            return;
        }
#    endif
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
    // Writes through /proc/self/mem leave the page protection, PROT_BTI included, untouched.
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

#ifdef SHNG_ARCH_RV64
namespace {
    constexpr std::uint8_t k_t1 = 6;
    constexpr std::uint8_t k_t2 = 7;
    constexpr std::uint8_t k_t3 = 28;

    constexpr std::uint32_t k_auipc_t1_0 = 0x0000'0317U; // auipc t1, 0
    constexpr std::uint16_t k_c_nop      = 0x0001U;
    /// Beyond JAL (+/-1 MiB) but inside AUIPC (+/-2 GiB) reach.
    constexpr std::uintptr_t k_mid_distance = std::uintptr_t {16} << 20;
    /// Beyond AUIPC reach.
    constexpr std::uintptr_t k_far_distance = std::uintptr_t {4} << 30;

    /// Little-endian instruction bytes; a word whose low bits are not 11 is a compressed
    /// halfword.
    auto rv(std::initializer_list<std::uint32_t> words) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t w : words) {
            const std::size_t n = (w & 3U) == 3U ? 4 : 2;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(w >> (8 * b)));
            }
        }
        return out;
    }

    auto half_at(std::uintptr_t address) -> std::uint16_t {
        std::uint16_t h {};
        std::memcpy(&h, reinterpret_cast<const void *>(address), sizeof(h));
        return h;
    }

    auto rd_of(std::uint32_t w) -> std::uint8_t {
        return static_cast<std::uint8_t>((w >> 7) & 0x1FU);
    }

    auto sext(std::uint32_t v, unsigned bits) -> std::int64_t {
        const std::uint32_t sign = 1U << (bits - 1);
        return static_cast<std::int64_t>(v ^ sign) - static_cast<std::int64_t>(sign);
    }

    /// Where `AUIPC r, hi; JALR x0, lo(r)` at `at` goes.
    auto pair_target(std::uintptr_t at) -> std::uintptr_t {
        const std::uint32_t hi = word_at(at);
        const std::uint32_t lo = word_at(at + 4);
        REQUIRE((hi & 0x7FU) == 0x17U);
        REQUIRE((lo & 0x7FFFU) == 0x67U);
        REQUIRE(((lo >> 15) & 0x1FU) == rd_of(hi));
        return at + static_cast<std::uintptr_t>(sext(hi & 0xFFFF'F000U, 32) + sext(lo >> 20, 12));
    }

    /// Where the literal of the absolute jump `AUIPC r, 0; LD r, off(r); JALR x0, 0(r)` at `at`
    /// lies.
    auto abs_literal(std::uintptr_t at) -> std::uintptr_t {
        REQUIRE(word_at(at) == k_auipc_t1_0);
        return at + static_cast<std::uintptr_t>(sext(word_at(at + 4) >> 20, 12));
    }

    /// beqz a0, 16; li a0, 7; ret; nop; li a0, 9; ret: 9 for 0, else 7. rel32 steals the branch
    /// and the first li; the branch target lies past them.
    constexpr auto k_beqz =
        words<6>({0x0005'0863, 0x0070'0513, 0x0000'8067, 0x0000'0013, 0x0090'0513, 0x0000'8067});

    /// nop; auipc a1, 0; lw a0, `off`(a1); ret; then 1234 at 32. rel32 steals the nop and the
    /// AUIPC; the LW, its %pcrel_lo partner, stays in place.
    auto make_auipc_lw(std::int32_t off) -> test::code_buffer {
        std::array<std::uint8_t, 36> bytes {};
        const std::uint32_t          lw   = (static_cast<std::uint32_t>(off) << 20) | 0x0005'A503U;
        const auto                   code = words<4>({0x0000'0013, 0x0000'0597, lw, 0x0000'8067});
        std::ranges::copy(code, bytes.begin());
        const std::uint32_t value = 1234;
        std::memcpy(bytes.data() + 32, &value, sizeof(value));
        return test::make_code(bytes);
    }

    /// At +2, after a c.nop: c.li a0, 1; addi a0, a0, 100 x2; c.addi a0, 1; addi a0, a0, 100
    /// x3; c.jr ra: 502, from a 2-aligned entry. rel32 covers 10 bytes, abs_indirect 24.
    auto make_mixed() -> test::code_buffer {
        return test::make_code(rv({0x0001,
                                   0x4505,
                                   0x0645'0513,
                                   0x0645'0513,
                                   0x0505,
                                   0x0645'0513,
                                   0x0645'0513,
                                   0x0645'0513,
                                   0x8082}));
    }
} // namespace

TEST_CASE("RV64 rel32 patch is AUIPC t1 + JALR to the destination", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK(hook.original_bytes().size() == 8);
    CHECK(rd_of(word_at(code.address())) == k_t1);
    const std::uintptr_t to    = pair_target(code.address());
    const auto           entry = reinterpret_cast<std::uintptr_t>(hook.original());
    // Straight to the destination, or to the thunk at the start of the trampoline.
    if (to != reinterpret_cast<std::uintptr_t>(&slot<hook_t>::plus_100)) {
        CHECK(word_at(to) == k_auipc_t1_0);
        CHECK(entry > to);
    }
    // The two stolen instructions, unchanged, start original().
    CHECK(word_at(entry) == word_at(reinterpret_cast<std::uintptr_t>(k_ret43.data())));
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

TEST_CASE("RV64 disable restarts a thread stopped inside the patch", "[inline]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    SECTION("rel32") {
        using hook_t =
            inline_hook<int(), with_threads<patched<patch::rel32_only>, test::counting_threads>>;
        auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        REQUIRE(h->disable().has_value());
        // A thread on the JALR has run only the AUIPC into the dead t1.
        CHECK(test::counting_threads::has_map(code.address() + 4, code.address()));
    }
    SECTION("abs_indirect") {
        using hook_t =
            inline_hook<int(), with_threads<patched<patch::abs_only>, test::counting_threads>>;
        auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        REQUIRE(h->disable().has_value());
        CHECK(test::counting_threads::has_map(code.address() + 4, code.address()));
        CHECK(test::counting_threads::has_map(code.address() + 8, code.address()));
    }
}

TEST_CASE("RV64 abs form installs without an opt-in", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK(hook.form() == jump_form::abs_indirect);
    // A page-aligned target: AUIPC, LD, JALR, NOP, then the literal at +16.
    CHECK(hook.original_bytes().size() == 24);
    CHECK(abs_literal(code.address()) == code.address() + 16);
    CHECK(quad_at(code.address() + 16) ==
          reinterpret_cast<std::uintptr_t>(&slot<hook_t>::plus_100));
    CHECK(code.as<int()>()() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}

TEST_CASE("RV64 destination beyond AUIPC reach goes through a thunk", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    // li a0, 7; ret
    const auto far =
        test::make_code_away(code.address(), k_far_distance, words<2>({0x0070'0513, 0x0000'8067}));
    if (far.address() == 0) {
        SKIP("no page could be mapped 4 GiB or more from the target");
    }
    auto h = hook_t::create(code.as<int()>(), far.as<int()>());
    REQUIRE(h.has_value());
    CHECK(code.as<int()>()() == 7);
    CHECK(h->original()() == 43);

    const std::uintptr_t thunk = pair_target(code.address());
    CHECK(quad_at(abs_literal(thunk)) == far.address());
    const auto entry = reinterpret_cast<std::uintptr_t>(h->original());
    CHECK(entry > thunk);
    CHECK(entry <= thunk + 26);
    h->reset();
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("RV64 trampoline beyond AUIPC reach", "[inline]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    placed_arena far {code.address(), k_far_distance};
    if (!far.ok()) {
        SKIP("no page could be mapped 4 GiB or more from the target");
    }
    const options o {.user_arena = &far.region};

    SECTION("rel32 fails and leaves the target unchanged") {
        using hook_t = inline_hook<int(), user_policies>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::no_memory_in_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::rel32);
        CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
        CHECK(code.as<int()>()() == 43);
    }
    SECTION("abs_indirect returns through t1") {
        using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
        auto h       = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        auto      &hook    = slot<hook_t>::hook;
        const auto entry   = reinterpret_cast<std::uintptr_t>(hook.original());
        CHECK(entry >= far.mem.address());
        CHECK(entry < far.mem.address() + far.mem.size());
        // The six stolen instructions, then the absolute jump back past them.
        CHECK(quad_at(abs_literal(entry + 24)) == code.address() + 24);
        CHECK(code.as<int()>()() == 143);
        CHECK(hook.original()() == 43);
        hook.reset();
        CHECK(code.as<int()>()() == 43);
    }
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("RV64 conditional branch in the stolen bytes", "[inline]") {
    auto code = test::make_code(k_beqz);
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
        CHECK(bytes_at(code.address(), k_beqz.size()) == to_vector(k_beqz));
    };

    SECTION("default trampoline") {
        using hook_t = inline_hook<int(int), patched<patch::rel32_only>>;
        auto h       = hook_t::create(fn, &arg_slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        arg_slot<hook_t>::hook = std::move(*h);
        check(arg_slot<hook_t>::hook);
    }
    SECTION("trampoline beyond JAL reach: the taken path goes through R") {
        placed_arena mid {code.address(), k_mid_distance};
        if (!mid.ok()) {
            SKIP("no page could be mapped 16 MiB or more from the target");
        }
        using hook_t = inline_hook<int(int), user_policies>;
        auto h       = hook_t::create(fn, &arg_slot<hook_t>::plus_100, {.user_arena = &mid.region});
        REQUIRE(h.has_value());
        arg_slot<hook_t>::hook = std::move(*h);
        check(arg_slot<hook_t>::hook);
    }
}

TEST_CASE("RV64 AUIPC whose partner lies after the stolen bytes", "[inline]") {
    SECTION("the partner reads past the stolen bytes: rd is rebuilt exactly") {
        auto code = make_auipc_lw(28);
        REQUIRE(code.address() != 0);
        REQUIRE(code.as<int()>()() == 1234);
        const auto run = [&](auto &hook) -> void {
            CHECK(code.as<int()>()() == 1334);
            CHECK(hook.original()() == 1234);
            hook.reset();
            CHECK(code.as<int()>()() == 1234);
        };
        SECTION("default trampoline") {
            using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
            auto h       = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
            REQUIRE(h.has_value());
            slot<hook_t>::hook = std::move(*h);
            run(slot<hook_t>::hook);
        }
        SECTION("trampoline beyond JAL reach") {
            placed_arena mid {code.address(), k_mid_distance};
            if (!mid.ok()) {
                SKIP("no page could be mapped 16 MiB or more from the target");
            }
            using hook_t = inline_hook<int(), user_policies>;
            auto h       = hook_t::create(code.as<int()>(),
                                          &slot<hook_t>::plus_100,
                                          {.user_arena = &mid.region});
            REQUIRE(h.has_value());
            slot<hook_t>::hook = std::move(*h);
            run(slot<hook_t>::hook);
        }
    }
    SECTION("the partner reads the stolen bytes: refused, target unchanged") {
        // lw a0, -4(a1) loads the nop, 19, which the patch would replace.
        auto code = make_auipc_lw(-4);
        REQUIRE(code.address() != 0);
        REQUIRE(code.as<int()>()() == 19);
        const auto before = bytes_at(code.address(), 16);
        using hook_t      = inline_hook<int(), test_policies>;
        const auto h      = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::unsupported_instruction);
        CHECK(bytes_at(code.address(), 16) == before);
        CHECK(code.as<int()>()() == 19);
    }
}

TEST_CASE("RV64 compressed instructions in the stolen bytes", "[inline]") {
    auto code = make_mixed();
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + 2;
    const auto           fn     = reinterpret_cast<int (*)()>(target);
    REQUIRE(fn() == 502);
    const auto before = bytes_at(target, 26);

    SECTION("rel32 pads the 2-byte remainder with C.NOP") {
        using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
        auto h       = hook_t::create(fn, &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        auto &hook         = slot<hook_t>::hook;
        CHECK(hook.original_bytes().size() == 10);
        CHECK(half_at(target + 8) == k_c_nop);
        CHECK(fn() == 602);
        CHECK(hook.original()() == 502);
        hook.reset();
    }
    SECTION("abs_indirect at a 2-aligned target") {
        using hook_t = inline_hook<int(), patched<patch::abs_only>>;
        auto h       = hook_t::create(fn, &slot<hook_t>::plus_100);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        auto &hook         = slot<hook_t>::hook;
        // 22 bytes of patch, its literal 8-aligned, then a C.NOP over the rest of the last
        // stolen instruction.
        CHECK(hook.original_bytes().size() == 24);
        CHECK(abs_literal(target) % 8 == 0);
        CHECK(half_at(target + 22) == k_c_nop);
        CHECK(fn() == 602);
        CHECK(hook.original()() == 502);
        hook.reset();
    }
    CHECK(bytes_at(target, 26) == before);
    CHECK(fn() == 502);
}

TEST_CASE("RV64 jump back skips a t1 the stolen code set", "[inline]") {
    // li t1, 5; nop; add a0, t1, t1; ret: the add after the stolen bytes reads t1.
    const auto bytes = words<4>({0x0050'0313, 0x0000'0013, 0x0063'0533, 0x0000'8067});
    auto       code  = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    REQUIRE(code.as<int()>()() == 10);
    placed_arena mid {code.address(), k_mid_distance};
    if (!mid.ok()) {
        SKIP("no page could be mapped 16 MiB or more from the target");
    }
    using hook_t = inline_hook<int(), user_policies>;
    auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, {.user_arena = &mid.region});
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto      &hook    = slot<hook_t>::hook;
    const auto entry   = reinterpret_cast<std::uintptr_t>(hook.original());
    // Beyond JAL reach, the jump back after the two copies goes through t3.
    CHECK(rd_of(word_at(entry + 8)) == k_t3);
    CHECK(pair_target(entry + 8) == code.address() + 8);
    CHECK(code.as<int()>()() == 110);
    CHECK(hook.original()() == 10);
    hook.reset();
    CHECK(code.as<int()>()() == 10);
}

TEST_CASE("RV64 stolen bytes that reference every jump-back register fail", "[inline]") {
    // add t3, t4, t5; add t1, t6, t1; li a0, 42; ret
    const auto bytes = words<4>({0x01EE'8E33, 0x006F'8333, 0x02A0'0513, 0x0000'8067});
    auto       code  = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    using hook_t = inline_hook<int(), test_policies>;
    const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::unsupported_instruction);
    CHECK(bytes_at(code.address(), bytes.size()) == to_vector(bytes));
}

TEST_CASE("RV64 scratch_register replaces t1", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    SECTION("a valid register") {
        auto h = hook_t::create(code.as<int()>(),
                                &slot<hook_t>::plus_100,
                                options {.scratch_register = k_t2});
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        CHECK(rd_of(word_at(code.address())) == k_t2);
        CHECK(code.as<int()>()() == 143);
        CHECK(slot<hook_t>::hook.original()() == 43);
        slot<hook_t>::hook.reset();
    }
    SECTION("sp, gp, tp and numbers above 31 are refused") {
        for (const std::uint8_t bad : {2, 3, 4, 32}) {
            CAPTURE(bad);
            const auto h = hook_t::create(code.as<int()>(),
                                          &slot<hook_t>::plus_100,
                                          options {.scratch_register = bad});
            REQUIRE_FALSE(h.has_value());
            CHECK(h.error().code == errc::invalid_argument);
        }
    }
    CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
}
#endif

#ifdef SHNG_ARCH_ARM32
namespace {
    using user_policies = with_alloc<test_policies, alloc::user>;

    template<class P>
    using user_patched = with_patch<user_policies, P>;

    /// Beyond B (A32, +/-32 MiB) and B.W (T32, +/-16 MiB) reach.
    constexpr std::uintptr_t k_far_distance = std::uintptr_t {64} << 20;

    template<class Fn>
    auto addr(Fn *f) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(f);
    }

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

    /// One hook object per hook type, for an `int(int)` original.
    template<class Hook>
    struct arg_slot {
        static inline Hook hook;

        static auto plus_100(int x) -> int { return hook.original()(x) + 100; }
    };

    /// An arena of arena::max_size bytes at least `distance` from `near`, for alloc::user.
    struct placed_arena {
        placed_arena(std::uintptr_t near, std::uintptr_t distance)
            : mem(test::make_code_away(near, distance, {}, arena::max_size)) {}

        [[nodiscard]] auto ok() const -> bool { return mem.address() != 0; }

        test::code_buffer mem;
        arena             region {mem.address(), mem.address(), mem.size()};
    };

    /// Little-endian bytes of A32 or literal words, or with `thumb` of T32 instructions: a unit
    /// up to 0xFFFF is one halfword there, so a T32 literal word is given as two.
    auto le(std::initializer_list<std::uint32_t> units, bool thumb) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t u : units) {
            const std::size_t n = thumb && u <= 0xFFFFU ? 2 : 4;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(u >> (8 * b)));
            }
        }
        return out;
    }

    /// A function in a code buffer, entered in the state its bytes are in.
    struct state_code {
        test::code_buffer         buf;
        std::vector<std::uint8_t> bytes;
        bool                      thumb {};

        [[nodiscard]] auto entry() const -> std::uintptr_t {
            return buf.address() | (thumb ? 1U : 0U);
        }

        template<class Fn>
        [[nodiscard]] auto as() const -> Fn * {
            return reinterpret_cast<Fn *>(entry());
        }
    };

    auto make_state_code(std::vector<std::uint8_t> bytes, bool thumb) -> state_code {
        state_code c {.buf = test::make_code(bytes), .bytes = std::move(bytes), .thumb = thumb};
        REQUIRE(c.buf.address() != 0);
        return c;
    }

    /// ldr r1, =1000; adr r2, <234>; ldr r2, [r2]; add r0, r1, r2; bx lr: 1234.
    auto literal_adr_code(bool thumb) -> state_code {
        if (thumb) {
            // ldr r1, [pc, #16]; adr r2, #20; ldr r2, [r2]; adds r0, r1, r2; bx lr; nop x5;
            // .word 1000; .word 234, as halfwords
            return make_state_code(le({0x4904,
                                       0xA205,
                                       0x6812,
                                       0x1888,
                                       0x4770,
                                       0xBF00,
                                       0xBF00,
                                       0xBF00,
                                       0xBF00,
                                       0xBF00,
                                       1000,
                                       0,
                                       234,
                                       0},
                                      true),
                                   true);
        }
        // ldr r1, [pc, #12]; adr r2, #12; ldr r2, [r2]; add r0, r1, r2; bx lr; .word 1000;
        // .word 234
        return make_state_code(
            le({0xE59F'100C, 0xE28F'200C, 0xE592'2000, 0xE081'0002, 0xE12F'FF1E, 1000, 234}, false),
            false);
    }

    /// The PIC address computation `ldr r3, [pc, #n]; add r3, pc` (A32: `add r3, pc, r3`), then
    /// `ldr r0, [r3]; bx lr`: the literal is the offset from the ADD's pc to a word of 4321.
    auto pic_code(bool thumb) -> state_code {
        if (thumb) {
            // ldr r3, [pc, #8]; add r3, pc; ldr r0, [r3]; bx lr; nop x2; .word 10 (16 - (2 + 4));
            // .word 4321, as halfwords
            return make_state_code(
                le({0x4B02, 0x447B, 0x6818, 0x4770, 0xBF00, 0xBF00, 10, 0, 4321, 0}, true),
                true);
        }
        // ldr r3, [pc, #8]; add r3, pc, r3; ldr r0, [r3]; bx lr; .word 8 (20 - (4 + 8));
        // .word 4321
        return make_state_code(le({0xE59F'3008, 0xE08F'3003, 0xE593'0000, 0xE12F'FF1E, 8, 4321},
                                  false),
                               false);
    }

    /// cmp r0, #0; bne <7>; mov r0, #9; bx lr; mov r0, #7; bx lr: 9 for 0, else 7.
    auto cond_code(bool thumb) -> state_code {
        if (thumb) {
            // cmp r0, #0; bne #2; movs r0, #9; bx lr; movs r0, #7; bx lr
            return make_state_code(le({0x2800, 0xD101, 0x2009, 0x4770, 0x2007, 0x4770}, true),
                                   true);
        }
        // cmp r0, #0; bne #4; mov r0, #9; bx lr; mov r0, #7; bx lr
        return make_state_code(
            le({0xE350'0000, 0x1A00'0001, 0xE3A0'0009, 0xE12F'FF1E, 0xE3A0'0007, 0xE12F'FF1E},
               false),
            false);
    }

    // Compiled targets and destinations in each state. They touch no global: position-
    // independent code would reach one with `add rN, pc`, which relocates only right after its
    // literal load, and the compiler may schedule other instructions between the two.
#    define SHNG_TEST_A32 [[gnu::target("arm")]]
#    define SHNG_TEST_T32 [[gnu::target("thumb")]]

    SHNG_TEST_A32 SHNG_TEST_NOINLINE auto a32_mul_add(int a, int b) -> int {
        return (a * b) + a + b;
    }

    SHNG_TEST_T32 SHNG_TEST_NOINLINE auto t32_mul_add(int a, int b) -> int {
        return (a * b) + a + b;
    }

    struct arm32_hot_only {
        static constexpr std::array forms {jump_form::hot_patch};
    };

    using mul_add_fn   = int (*)(int, int);
    using mul_add_hook = inline_hook<int(int, int), test_policies>;

    template<int N>
    struct state_slot {
        static inline mul_add_hook hook;

        SHNG_TEST_A32 static auto a32_minus(int a, int b) -> int {
            return hook.original()(a, b) - 1000;
        }

        SHNG_TEST_T32 static auto t32_minus(int a, int b) -> int {
            return hook.original()(a, b) - 1000;
        }
    };

    // GCC gives a function with a target attribute its own function type, which mangles like
    // the plain one, so a template over both would be defined twice. The pointers are cast to
    // the plain type here, and only that type reaches a template.
    auto a32_target() -> mul_add_fn {
        return reinterpret_cast<mul_add_fn>(&a32_mul_add);
    }

    auto t32_target() -> mul_add_fn {
        return reinterpret_cast<mul_add_fn>(&t32_mul_add);
    }

    template<int N>
    auto a32_destination() -> mul_add_fn {
        return reinterpret_cast<mul_add_fn>(&state_slot<N>::a32_minus);
    }

    template<int N>
    auto t32_destination() -> mul_add_fn {
        return reinterpret_cast<mul_add_fn>(&state_slot<N>::t32_minus);
    }

    template<int N>
    void check_state_hook(mul_add_fn target, mul_add_fn destination) {
        using s                = state_slot<N>;
        volatile mul_add_fn fn = target;
        REQUIRE(fn(2, 3) == 11);
        auto h = mul_add_hook::create(target, destination);
        REQUIRE(h.has_value());
        s::hook = std::move(*h);
        CHECK(s::hook.target() == addr(target));
        // original() runs in the target's state.
        CHECK((addr(s::hook.original()) & 1U) == (addr(target) & 1U));
        CHECK(fn(2, 3) == 11 - 1000);
        CHECK(s::hook.original()(2, 3) == 11);
        s::hook.reset();
        CHECK(fn(2, 3) == 11);
    }
} // namespace

TEST_CASE("ARM32 hooks compiled functions in both states", "[inline]") {
    // The attributes select the state, whatever the compiler defaults to.
    REQUIRE((addr(a32_target()) & 1U) == 0);
    REQUIRE((addr(t32_target()) & 1U) == 1);
    REQUIRE((addr(a32_destination<0>()) & 1U) == 0);
    REQUIRE((addr(t32_destination<0>()) & 1U) == 1);
    SECTION("A32 target, A32 destination") {
        check_state_hook<0>(a32_target(), a32_destination<0>());
    }
    SECTION("T32 target, T32 destination") {
        check_state_hook<1>(t32_target(), t32_destination<1>());
    }
    SECTION("T32 target, A32 destination") {
        check_state_hook<2>(t32_target(), a32_destination<2>());
    }
    SECTION("A32 target, T32 destination") {
        check_state_hook<3>(a32_target(), t32_destination<3>());
    }
}

TEST_CASE("ARM32 literal load and ADR in the stolen bytes", "[inline]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c  = literal_adr_code(thumb);
        const auto fn = c.as<int()>();
        REQUIRE(fn() == 1234);

        const auto check = [&](auto &hook, std::size_t stolen) -> void {
            CHECK(hook.original_bytes().size() == stolen);
            CHECK((addr(hook.original()) & 1U) == (thumb ? 1U : 0U));
            CHECK(fn() == 1334);
            CHECK(hook.original()() == 1234);
            hook.reset();
            CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
            CHECK(fn() == 1234);
        };

        {
            // A32 steals the LDR, T32 the LDR and the ADR.
            using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
            auto h = hook_t::create(reinterpret_cast<void *>(c.entry()), &slot<hook_t>::plus_100);
            INFO(test::describe(h));
            REQUIRE(h.has_value());
            slot<hook_t>::hook = std::move(*h);
            check(slot<hook_t>::hook, 4);
        }
        {
            // Both, with the trampoline out of every branch's reach.
            using hook_t = inline_hook<int(), user_patched<patch::abs_only>>;
            placed_arena far {c.buf.address(), k_far_distance};
            if (!far.ok()) {
                SKIP("no page could be mapped 64 MiB or more from the target");
            }
            auto h = hook_t::create(reinterpret_cast<void *>(c.entry()),
                                    &slot<hook_t>::plus_100,
                                    options {.user_arena = &far.region});
            REQUIRE(h.has_value());
            CHECK(addr(h->original()) >= far.mem.address());
            slot<hook_t>::hook = std::move(*h);
            check(slot<hook_t>::hook, 8);
        }
    }
}

TEST_CASE("ARM32 PIC literal-plus-pc pair in the stolen bytes", "[inline]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c  = pic_code(thumb);
        const auto fn = c.as<int()>();
        REQUIRE(fn() == 4321);

        const auto check = [&](auto &hook) -> void {
            CHECK(fn() == 4421);
            CHECK(hook.original()() == 4321);
            hook.reset();
            CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
            CHECK(fn() == 4321);
        };

        {
            // Both states steal the pair, which becomes one pool load.
            using hook_t = inline_hook<int(), patched<patch::abs_only>>;
            auto h = hook_t::create(reinterpret_cast<void *>(c.entry()), &slot<hook_t>::plus_100);
            REQUIRE(h.has_value());
            CHECK(h->original_bytes().size() == 8);
            slot<hook_t>::hook = std::move(*h);
            check(slot<hook_t>::hook);
        }
        {
            // T32 steals the pair; A32 only the LDR, and its ADD runs in place.
            using hook_t = inline_hook<int(), patched<patch::rel32_only>>;
            auto h = hook_t::create(reinterpret_cast<void *>(c.entry()), &slot<hook_t>::plus_100);
            INFO(test::describe(h));
            REQUIRE(h.has_value());
            CHECK(h->original_bytes().size() == 4);
            slot<hook_t>::hook = std::move(*h);
            check(slot<hook_t>::hook);
        }
    }
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM32 conditional branch in the stolen bytes", "[inline]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c  = cond_code(thumb);
        const auto fn = c.as<int(int)>();
        REQUIRE(fn(0) == 9);
        REQUIRE(fn(1) == 7);

        // Taken (1) and not taken (0), through the hook and through original().
        const auto check = [&](auto &hook) -> void {
            CHECK(fn(0) == 109);
            CHECK(fn(1) == 107);
            CHECK(hook.original()(0) == 9);
            CHECK(hook.original()(1) == 7);
            hook.reset();
            CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
            CHECK(fn(0) == 9);
            CHECK(fn(1) == 7);
        };

        {
            using hook_t = inline_hook<int(int), patched<patch::rel32_only>>;
            auto h       = hook_t::create(fn, &arg_slot<hook_t>::plus_100);
            INFO(test::describe(h));
            REQUIRE(h.has_value());
            arg_slot<hook_t>::hook = std::move(*h);
            check(arg_slot<hook_t>::hook);
        }
        {
            // The relocated branch becomes an inverted branch over a load of pc.
            using hook_t = inline_hook<int(int), user_patched<patch::abs_only>>;
            placed_arena far {c.buf.address(), k_far_distance};
            if (!far.ok()) {
                SKIP("no page could be mapped 64 MiB or more from the target");
            }
            auto h = hook_t::create(fn,
                                    &arg_slot<hook_t>::plus_100,
                                    options {.user_arena = &far.region});
            REQUIRE(h.has_value());
            arg_slot<hook_t>::hook = std::move(*h);
            check(arg_slot<hook_t>::hook);
        }
    }
}

TEST_CASE("ARM32 abs_only at a 2-mod-4 Thumb target", "[inline]") {
    using hook_t = inline_hook<int(), patched<patch::abs_only>>;
    // nop; then at +2: movs r0, #42; movs r1, #1; adds r0, r0, r1; nop; nop; bx lr
    const auto c =
        make_state_code(le({0xBF00, 0x202A, 0x2101, 0x1840, 0xBF00, 0xBF00, 0xBF00, 0x4770}, true),
                        true);
    const std::uintptr_t at     = c.buf.address() + 2;
    const auto           fn     = reinterpret_cast<int (*)()>(at | 1U);
    const auto           before = bytes_at(at, 14);
    REQUIRE(fn() == 43);
    auto h = hook_t::create(reinterpret_cast<void *>(at | 1U), &slot<hook_t>::plus_100);
    REQUIRE(h.has_value());
    slot<hook_t>::hook = std::move(*h);
    auto &hook         = slot<hook_t>::hook;
    CHECK(hook.form() == jump_form::abs_indirect);
    REQUIRE(hook.original_bytes().size() == 10);
    // nop; ldr.w pc, [pc]; .word destination, the literal word-aligned.
    CHECK(u16_at(at) == 0xBF00U);
    CHECK(u32_at(at + 2) == 0xF000'F8DFU);
    CHECK(u32_at(at + 6) == addr(&slot<hook_t>::plus_100));
    CHECK((addr(hook.original()) & 1U) == 1U);
    CHECK(fn() == 143);
    CHECK(hook.original()() == 43);
    hook.reset();
    CHECK(bytes_at(at, 14) == before);
    CHECK(fn() == 43);
}

TEST_CASE("ARM32 with no memory in rel32 reach", "[inline]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    placed_arena far {code.address(), k_far_distance};
    if (!far.ok()) {
        SKIP("no page could be mapped 64 MiB or more from the target");
    }
    const options o {.user_arena = &far.region};
    SECTION("rel32 alone fails and leaves the target unchanged") {
        using hook_t = inline_hook<int(), user_patched<patch::rel32_only>>;
        const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::no_memory_in_range);
        REQUIRE(h.error().attempt_count == 1);
        CHECK(h.error().attempts[0].form == jump_form::rel32);
        CHECK(bytes_at(code.address(), k_ret43.size()) == to_vector(k_ret43));
    }
    SECTION("the default forms fall back to abs_indirect") {
        using hook_t = inline_hook<int(), user_policies>;
        auto h       = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100, o);
        REQUIRE(h.has_value());
        slot<hook_t>::hook = std::move(*h);
        CHECK(slot<hook_t>::hook.form() == jump_form::abs_indirect);
        CHECK(code.as<int()>()() == 143);
        CHECK(slot<hook_t>::hook.original()() == 43);
        slot<hook_t>::hook.reset();
    }
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("ARM32 trampoline allocation failure leaves a Thumb target unchanged", "[inline]") {
    using hook_t = inline_hook<int(), with_alloc<test_policies, always_fail_alloc>>;
    // movs r0, #42; movs r1, #1; adds r0, r0, r1; nop x3; bx lr
    const auto c =
        make_state_code(le({0x202A, 0x2101, 0x1840, 0xBF00, 0xBF00, 0xBF00, 0x4770}, true), true);
    const auto h = hook_t::create(reinterpret_cast<void *>(c.entry()), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::no_memory_in_range);
    REQUIRE(h.error().attempt_count == 2);
    CHECK(h.error().attempts[0].form == jump_form::rel32);
    CHECK(h.error().attempts[1].form == jump_form::abs_indirect);
    CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
    CHECK(c.as<int()>()() == 43);
}

namespace {
    /// alloc::nearby, counting every allocate.
    struct counting_alloc {
        static inline int allocations = 0;

        static auto allocate(std::size_t size, alloc::near_range range, const options &o)
            -> std::expected<alloc::allocation, error> {
            ++allocations;
            return alloc::nearby::allocate(size, range, o);
        }
        static void free(const alloc::allocation &a) { alloc::nearby::free(a); }
    };
} // namespace

TEST_CASE("ARM32 misaligned A32 destination rejected without allocating", "[inline]") {
    using hook_t = inline_hook<int(), with_alloc<test_policies, counting_alloc>>;
    // A32 mov r0, #2; bx lr; a 2-mod-4 address with bit 0 clear selects A32, which no
    // interworking jump can enter there.
    const auto dest = make_state_code(le({0xE3A0'0002, 0xE12F'FF1E}, false), false);
    const auto bad  = reinterpret_cast<int (*)()>(dest.buf.address() + 2);
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c                = thumb
                                          ? make_state_code(
                                                le({0x202A, 0x2101, 0x1840, 0xBF00, 0xBF00, 0xBF00, 0x4770}, true),
                                                true)
                                          : make_state_code(to_vector(k_ret43), false);
        counting_alloc::allocations = 0;
        const auto h                = hook_t::create(reinterpret_cast<void *>(c.entry()), bad);
        REQUIRE_FALSE(h.has_value());
        CHECK(h.error().code == errc::invalid_argument);
        CHECK(counting_alloc::allocations == 0);
        CHECK(bytes_at(c.buf.address(), c.bytes.size()) == c.bytes);
        CHECK(c.as<int()>()() == 43);
    }
}

TEST_CASE("ARM32 hot_patch is refused", "[inline]") {
    STATIC_REQUIRE(patch::hot_patch_first::forms.size() == 2);
    STATIC_REQUIRE(patch::hot_patch_first::forms[0] == jump_form::rel32);
    STATIC_REQUIRE(patch::prefer_rel32::forms[1] == jump_form::abs_indirect);
    using hook_t = inline_hook<int(), patched<arm32_hot_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto h = hook_t::create(code.as<int()>(), &slot<hook_t>::plus_100);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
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
    // rel32 steals `mov eax, 42` (ARM64: `mov w0, #42`; RV64: `li a0, 42; li a1, 1`; ARM32:
    // `mov r0, #42`), copied unchanged, so the jump back follows the copy. On ARM64 the copy comes
    // after the `BTI jc` at the entry.
#ifdef SHNG_ARCH_ARM64
    constexpr std::size_t k_stolen = 4;
    constexpr std::size_t k_bti    = 4;
#elifdef SHNG_ARCH_RV64
    constexpr std::size_t k_stolen = 8;
    constexpr std::size_t k_bti    = 0;
#elifdef SHNG_ARCH_ARM32
    constexpr std::size_t k_stolen = 4;
    constexpr std::size_t k_bti    = 0;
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

TEST_CASE("default policy pack satisfies policy_pack", "[inline]") {
    using test_policies = shng::with_threads<shng::default_policies, shng::threads::none>;
    STATIC_REQUIRE(shng::policy_pack<shng::default_policies>);
    STATIC_REQUIRE(shng::policy_pack<test_policies>);
    STATIC_REQUIRE_FALSE(shng::policy_pack<int>);
    STATIC_REQUIRE(std::is_same_v<shng::inline_hook<int(int)>::fn_type, int (*)(int)>);
}
