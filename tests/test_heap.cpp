#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>

#include "engine/heap_internal.hpp"
#include "support/counting_heap.hpp"

TEST_CASE("default heap returns aligned memory") {
    const auto &h = shng::current_heap();
    for (const std::size_t alignment : {std::size_t {1},
                                        std::size_t {4},
                                        std::size_t {16},
                                        std::size_t {64},
                                        std::size_t {4096}}) {
        void *p = h.allocate(24, alignment);
        REQUIRE(p != nullptr);
        CHECK(reinterpret_cast<std::uintptr_t>(p) % alignment == 0);
        h.deallocate(p, 24, alignment);
    }
}

TEST_CASE("set_heap routes allocations", "[.isolated]") {
    using shng::test::counting_heap;
    REQUIRE(shng::set_heap(counting_heap::make()).has_value());

    void *p = shng::current_heap().allocate(24, 64);
    REQUIRE(p != nullptr);
    CHECK(reinterpret_cast<std::uintptr_t>(p) % 64 == 0);
    shng::current_heap().deallocate(p, 24, 64);
    CHECK(counting_heap::allocations.load() == 1);
    CHECK(counting_heap::deallocations.load() == 1);

    const auto again = shng::set_heap(counting_heap::make());
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().code == shng::errc::invalid_argument);
}

TEST_CASE("set_heap fails once the heap is in use", "[.isolated_mark]") {
    shng::detail::mark_heap_in_use();
    const auto r = shng::set_heap(shng::test::counting_heap::make());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == shng::errc::invalid_argument);
}
