// Built only off x86/x64. The test files for features this architecture does not have yet are
// left out of the build; each gets a skipped case here, so ctest lists what is missing instead
// of reporting a pass for tests that never ran.
#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>

#ifdef SHNG_OS_WINDOWS
TEST_CASE("test_threads_windows.cpp: hooks x86 code", "[threads]") {
    SKIP("needs ARM64 code for the Windows thread policy tests");
}
#endif
