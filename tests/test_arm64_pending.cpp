// Built only off x86/x64. The test files for features this architecture does not have yet are
// left out of the build; each gets a skipped case here, so ctest lists what is missing instead
// of reporting a pass for tests that never ran.
#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>

TEST_CASE("test_easy.cpp: easy mid hook is x86/x64 only until the ARM64 mid-hook stub", "[easy]") {
    SKIP("needs the ARM64 mid-hook stub");
}

TEST_CASE("test_mid_hook.cpp: x86/x64 only until the ARM64 mid-hook stub", "[mid]") {
    SKIP("needs the ARM64 mid-hook stub");
}

#ifdef SHNG_OS_LINUX
TEST_CASE("test_threads_linux.cpp: x86/x64 only until the ARM64 signal_stop tests", "[threads]") {
    SKIP("needs ARM64 code for the signal_stop tests");
}
#endif

#ifdef SHNG_OS_WINDOWS
TEST_CASE("test_threads_windows.cpp: x86/x64 only until ARM64 win_trap", "[threads]") {
    SKIP("needs ARM64 win_trap");
}
#endif
