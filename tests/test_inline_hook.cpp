#include <cstddef>
#include <cstdint>
#include <cstring>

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
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "support/code_buffer.hpp"
#include "support/counting_threads.hpp"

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

    /// mov eax, 42; mov ecx, 1; add eax, ecx; nop; nop; ret. 14 bytes before the ret, so every
    /// jump form fits, and the same bytes mean the same thing on x86 and x64.
    constexpr std::array<std::uint8_t, 15> k_ret43 {
        0xB8, 0x2A, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0x90, 0x90, 0xC3};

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
    // rel32 steals `mov eax, 42` alone, copied unchanged, so the jump back follows its copy.
    const std::size_t stolen = h->original_bytes().size();
    REQUIRE(stolen == 5);
    CHECK(test::counting_threads::has_map(code.address(), entry));
    REQUIRE(h->disable().has_value());
    CHECK(test::counting_threads::has_map(entry, code.address()));
    CHECK(test::counting_threads::has_map(entry + stolen, code.address() + stolen));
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
