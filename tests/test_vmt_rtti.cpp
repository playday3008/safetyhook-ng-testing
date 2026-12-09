// Built with RTTI on, unlike the library (see tests/CMakeLists.txt).

#include <typeinfo>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/vmt_hook.hpp>

#if defined(SHNG_ARCH_X86) && defined(_MSC_VER) && !defined(__clang__)
// cl accepts thiscall only on member functions. fastcall takes `this` in ecx as thiscall does and
// pops the stack the same way, so a fastcall function with an unused edx parameter stands in.
#    define SHNG_TEST_THISCALL __fastcall
#    define SHNG_TEST_EDX      , void *
#elif defined(SHNG_ARCH_X86) && defined(_MSC_VER)
#    define SHNG_TEST_THISCALL __thiscall
#    define SHNG_TEST_EDX
#else
#    define SHNG_TEST_THISCALL
#    define SHNG_TEST_EDX
#endif

// External linkage, so the compiler cannot treat the class hierarchy as closed and
// devirtualize the calls these tests make through hooked objects.
namespace shng_test_vmt_rtti {
    struct animal {
        animal()                                      = default;
        animal(const animal &)                        = delete;
        auto operator=(const animal &) -> animal &    = delete;
        animal(animal &&)                             = delete;
        auto         operator=(animal &&) -> animal & = delete;
        virtual auto speak() -> int { return 1; }
        virtual ~animal() = default;
    };

    struct pet {
        pet()                                   = default;
        pet(const pet &)                        = delete;
        auto operator=(const pet &) -> pet &    = delete;
        pet(pet &&)                             = delete;
        auto         operator=(pet &&) -> pet & = delete;
        virtual auto name() -> int { return 10; }
        virtual ~pet() = default;
    };

    struct dog : animal, pet {
        auto speak() -> int override { return 2; }
    };
} // namespace shng_test_vmt_rtti

namespace {
    using namespace shng;
    using shng_test_vmt_rtti::animal;
    using shng_test_vmt_rtti::dog;
    using shng_test_vmt_rtti::pet;

    using speak_fn = int SHNG_TEST_THISCALL(animal *SHNG_TEST_EDX);

    auto SHNG_TEST_THISCALL hooked_speak(animal * /*self*/ SHNG_TEST_EDX) -> int {
        return 3;
    }
} // namespace

TEST_CASE("rtti still works on hooked object", "[vmt]") {
    dog d;
    animal *volatile p = &d;
    animal     *seen   = p;
    const auto &before = typeid(*seen);
    CHECK(before == typeid(dog));

    auto vmt = vmt_hook<>::create(&d);
    REQUIRE(vmt.has_value());
    auto h = vmt->hook_method<speak_fn>(0, &hooked_speak);
    REQUIRE(h.has_value());
    REQUIRE(vmt->apply(static_cast<animal *>(&d)).has_value());
    CHECK(p->speak() == 3);

    seen = p;
    CHECK(typeid(*seen) == before);
    CHECK(dynamic_cast<dog *>(p) == &d);
    // A cross cast reads offset-to-top (Itanium) or the locator's offset (MSVC) through the copy.
    pet *as_pet = dynamic_cast<pet *>(p);
    REQUIRE(as_pet == static_cast<pet *>(&d));
    CHECK(as_pet->name() == 10);
    CHECK(dynamic_cast<void *>(p) == static_cast<void *>(&d));

    vmt->remove(static_cast<animal *>(&d));
    CHECK(p->speak() == 2);
}
