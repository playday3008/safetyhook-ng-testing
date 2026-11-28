#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>
#include <type_traits>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/observer.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace {
    using namespace shng;

    struct good_threads {
        template<memory::memory_policy M>
        static auto run_frozen(std::span<const threads::ip_map>,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options &) -> std::expected<void, error> {
            return fn();
        }
    };

    struct no_threads {};

    struct good_alloc {
        static auto allocate(std::size_t, alloc::near_range, const options &)
            -> std::expected<alloc::allocation, error>;
        static void free(const alloc::allocation &);
    };

    struct alloc_missing_free {
        static auto allocate(std::size_t, alloc::near_range, const options &)
            -> std::expected<alloc::allocation, error>;
    };

    struct alloc_missing_allocate {
        static void free(const alloc::allocation &);
    };

    struct good_patch {
        static constexpr std::array forms {jump_form::rel32};
    };

    struct no_patch {};

    struct good_observer {
        static void on_patch(std::uintptr_t,
                             std::span<const std::uint8_t>,
                             std::span<const std::uint8_t>,
                             patch_kind);
        static void on_unpatch(std::uintptr_t, std::span<const std::uint8_t>, patch_kind);
    };

    struct observer_missing_unpatch {
        static void on_patch(std::uintptr_t,
                             std::span<const std::uint8_t>,
                             std::span<const std::uint8_t>,
                             patch_kind);
    };

    struct observer_missing_patch {
        static void on_unpatch(std::uintptr_t, std::span<const std::uint8_t>, patch_kind);
    };

    struct mem_missing_write {
        static auto protect(std::uintptr_t, std::size_t, os::access)
            -> std::expected<memory::restore_token, error>;
        static void restore(const memory::restore_token &);
    };

    struct mem_missing_restore {
        static auto protect(std::uintptr_t, std::size_t, os::access)
            -> std::expected<memory::restore_token, error>;
        static auto write(std::uintptr_t, std::span<const std::uint8_t>)
            -> std::expected<void, error>;
    };

    struct mem_missing_protect {
        static void restore(const memory::restore_token &);
        static auto write(std::uintptr_t, std::span<const std::uint8_t>)
            -> std::expected<void, error>;
    };

    int twice(int x) {
        return x * 2;
    }

    int thrice(int x) noexcept {
        return x * 3;
    }
} // namespace

TEST_CASE("memory archetype satisfies memory_policy") {
    STATIC_REQUIRE(memory::memory_policy<memory::detail::archetype>);
    STATIC_REQUIRE_FALSE(memory::memory_policy<mem_missing_write>);
    STATIC_REQUIRE_FALSE(memory::memory_policy<mem_missing_restore>);
    STATIC_REQUIRE_FALSE(memory::memory_policy<mem_missing_protect>);
}

TEST_CASE("thread_policy concept") {
    STATIC_REQUIRE(threads::thread_policy<good_threads>);
    STATIC_REQUIRE_FALSE(threads::thread_policy<no_threads>);
}

TEST_CASE("alloc_policy concept") {
    STATIC_REQUIRE(alloc::alloc_policy<good_alloc>);
    STATIC_REQUIRE_FALSE(alloc::alloc_policy<alloc_missing_free>);
    STATIC_REQUIRE_FALSE(alloc::alloc_policy<alloc_missing_allocate>);
}

TEST_CASE("patch_policy concept") {
    STATIC_REQUIRE(patch::patch_policy<good_patch>);
    STATIC_REQUIRE_FALSE(patch::patch_policy<no_patch>);
}

TEST_CASE("observer_policy concept") {
    STATIC_REQUIRE(observer::observer_policy<good_observer>);
    STATIC_REQUIRE_FALSE(observer::observer_policy<observer_missing_unpatch>);
    STATIC_REQUIRE_FALSE(observer::observer_policy<observer_missing_patch>);
}

TEST_CASE("os::access operators") {
    using os::access;
    constexpr auto rw = access::read | access::write;
    STATIC_REQUIRE(os::has(rw, access::read));
    STATIC_REQUIRE(os::has(rw, access::write));
    STATIC_REQUIRE_FALSE(os::has(rw, access::execute));
    STATIC_REQUIRE((rw & access::write) == access::write);
    STATIC_REQUIRE(os::has(~access::write & rw, access::read));
    STATIC_REQUIRE_FALSE(os::has(~access::write & rw, access::write));
}

TEST_CASE("function_ref calls a capturing lambda") {
    int  base = 10;
    auto add  = [&base](int x) {
        return base + x;
    };
    detail::function_ref<int(int)> ref {add};
    REQUIRE(ref(5) == 15);
    base = 20;
    REQUIRE(ref(5) == 25);

    int  calls = 0;
    auto inc   = [&calls] {
        ++calls;
    };
    detail::function_ref<void()> bump {inc};
    bump();
    bump();
    REQUIRE(calls == 2);
}

TEST_CASE("function_ref wraps a plain function") {
    detail::function_ref<int(int)> ref {twice};
    REQUIRE(ref(21) == 42);
    detail::function_ref<int(int)> from_ptr {&twice};
    REQUIRE(from_ptr(4) == 8);
}

TEST_CASE("function_ref is trivially copyable") {
    using ref_t = detail::function_ref<std::expected<void, error>()>;
    STATIC_REQUIRE(std::is_trivially_copyable_v<ref_t>);
    STATIC_REQUIRE(std::is_nothrow_copy_constructible_v<ref_t>);

    int  n = 0;
    auto f = [&n]() -> std::expected<void, error> {
        ++n;
        return {};
    };
    ref_t a {f};
    ref_t b = a;
    REQUIRE(a().has_value());
    REQUIRE(b().has_value());
    REQUIRE(n == 2);
}

TEST_CASE("function_ref wraps a noexcept function pointer without keeping the pointer object") {
    // The ref must hold the function itself, so it has to survive the pointer variable being
    // overwritten or destroyed.
    int (*volatile slot)(int) noexcept = &thrice;
    int (*lvalue)(int) noexcept        = slot;
    detail::function_ref<int(int)> from_lvalue {lvalue};
    lvalue = nullptr;
    REQUIRE(from_lvalue(2) == 6);

    auto make = [] {
        int (*local)(int) noexcept = &thrice;
        return detail::function_ref<int(int)> {local};
    };
    auto from_scope = make();
    char clobber[256];
    for (auto &c : clobber) {
        c = 0x55;
    }
    REQUIRE(from_scope(3) == 9);

    detail::function_ref<int(int)> from_prvalue {static_cast<int (*)(int) noexcept>(&thrice)};
    REQUIRE(from_prvalue(4) == 12);
    detail::function_ref<int(int)> from_name {thrice};
    REQUIRE(from_name(5) == 15);
}
