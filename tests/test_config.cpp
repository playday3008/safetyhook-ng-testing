#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>

TEST_CASE("exactly one architecture macro matches the pointer size") {
    constexpr int matches = 0
#ifdef SHNG_ARCH_X86
                            + 1
#endif
#ifdef SHNG_ARCH_X64
                            + 1
#endif
#ifdef SHNG_ARCH_ARM64
                            + 1
#endif
#ifdef SHNG_ARCH_RV64
                            + 1
#endif
#ifdef SHNG_ARCH_ARM32
                            + 1
#endif
        ;
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
    STATIC_REQUIRE(sizeof(void *) == 8);
#elif defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_ARM32)
    STATIC_REQUIRE(sizeof(void *) == 4);
#endif
    STATIC_REQUIRE(matches == 1);
}
