#include <cstdint>

#include <set>
#include <string_view>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/patch.hpp>

TEST_CASE("every errc has a distinct non-empty string") {
    std::set<std::string_view> seen;
    for (std::uint8_t i = 0; i <= std::to_underlying(shng::errc::not_supported); ++i) {
        const auto s = shng::to_string(static_cast<shng::errc>(i));
        CHECK_FALSE(s.empty());
        CHECK(seen.insert(s).second);
    }
    CHECK(seen.size() == std::to_underlying(shng::errc::not_supported) + 1u);
}

TEST_CASE("make_error carries code, address and os code") {
    const auto e = shng::make_error(shng::errc::failed_to_protect, 0x1000, 5);
    CHECK(e.error().code == shng::errc::failed_to_protect);
    CHECK(e.error().address == 0x1000);
    CHECK(e.error().os_code == 5);
    CHECK(e.error().attempt_count == 0);
}

TEST_CASE("every jump_form has its enumerator's name") {
    CHECK(shng::to_string(shng::jump_form::rel32) == "rel32");
    CHECK(shng::to_string(shng::jump_form::abs_indirect) == "abs_indirect");
    CHECK(shng::to_string(shng::jump_form::hot_patch) == "hot_patch");
}

TEST_CASE("analyze_breakpoint rejects a null target on every architecture", "[breakpoint]") {
    const auto a = shng::detail::analyze_breakpoint(0);
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == shng::errc::invalid_argument);
}
