// Built only off x86/x64. The test files for features this architecture does not have yet are
// left out of the build; each gets a skipped case here, so ctest lists what is missing instead
// of reporting a pass for tests that never ran.
#include <cstdint>
#include <cstring>

#include <array>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>

namespace {
#ifdef _MSC_VER
    __declspec(noinline)
#elifdef __clang__
    [[gnu::noinline]]
#else
    [[gnu::noipa]]
#endif
    auto pending_target(int a) -> int {
        return a + 1;
    }

    auto pending_destination(int a) -> int {
        return a + 2;
    }
} // namespace

TEST_CASE("inline_hook fails with unsupported_instruction and leaves the target unchanged",
          "[inline]") {
    std::array<std::uint8_t, 16> before {};
    std::memcpy(before.data(), reinterpret_cast<const void *>(&pending_target), before.size());

    auto hook = shng::inline_hook<int(int)>::create(&pending_target, &pending_destination);
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == shng::errc::unsupported_instruction);
    CHECK(std::memcmp(before.data(),
                      reinterpret_cast<const void *>(&pending_target),
                      before.size()) == 0);
}

TEST_CASE("test_inline_hook.cpp: x86/x64 only until the ARM64 inline engine", "[inline]") {
    SKIP("needs the ARM64 inline engine");
}

TEST_CASE("test_batch.cpp: x86/x64 only until the ARM64 inline engine", "[batch]") {
    SKIP("needs the ARM64 inline engine");
}

TEST_CASE("test_call_site_hook.cpp: x86/x64 only until ARM64 call-site hooks", "[call_site]") {
    SKIP("needs ARM64 call-site hooks");
}

TEST_CASE("test_easy.cpp: x86/x64 only until the ARM64 inline engine and mid-hook stub", "[easy]") {
    SKIP("needs the ARM64 inline engine and mid-hook stub");
}

TEST_CASE("test_mid_hook.cpp: x86/x64 only until the ARM64 mid-hook stub", "[mid]") {
    SKIP("needs the ARM64 mid-hook stub");
}

#ifdef SHNG_OS_LINUX
TEST_CASE("test_threads_linux.cpp: x86/x64 only until ARM64 inline hooks and signal_stop tests",
          "[threads]") {
    SKIP("needs the ARM64 inline engine");
}
#endif

#ifdef SHNG_OS_WINDOWS
TEST_CASE("test_threads_windows.cpp: x86/x64 only until ARM64 inline hooks and win_trap",
          "[threads]") {
    SKIP("needs the ARM64 inline engine and win_trap");
}
#endif
