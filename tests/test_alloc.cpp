#include <cstddef>
#include <cstdint>

#include <array>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "support/counting_heap.hpp"

namespace {
    using shng::alloc::allocation;
    using shng::alloc::near_range;
    using shng::os::access;

    constexpr std::size_t chunk_size = 64 * 1024;

#if defined(SHNG_ARCH_X64)
#    if defined(_MSC_VER)
    __declspec(noinline)
#    else
    __attribute__((noinline))
#    endif
    int alloc_anchor_fn(int x) {
        return x + 1;
    }

    auto anchor() -> std::uintptr_t {
        volatile auto fn = &alloc_anchor_fn;
        return reinterpret_cast<std::uintptr_t>(fn);
    }
#endif

    auto near_fn() -> near_range {
#if defined(SHNG_ARCH_X64)
        return shng::alloc::range_around(anchor(), anchor(), 1U << 31);
#else
        return shng::alloc::anywhere;
#endif
    }

    auto in_range(const allocation &a, near_range r) -> bool {
        return a.exec >= r.lo && a.exec + a.size <= r.hi;
    }

    // A range nothing is mapped in, so no existing chunk can serve it.
    auto fresh_range() -> near_range {
        constexpr std::size_t span = 16 * chunk_size;
        auto                  mem  = shng::os::allocate(span, access::read | access::write);
        REQUIRE(mem.has_value());
        shng::os::free(*mem, span);
        return {*mem, *mem + span};
    }
} // namespace

TEST_CASE("range_around saturates") {
    constexpr auto max = ~std::uintptr_t {0};

    auto r = shng::alloc::range_around(0x1000, 0x2000, 0x10000);
    CHECK(r.lo == 0);
    CHECK(r.hi == 0x11000);

    r = shng::alloc::range_around(max - 0x2000, max - 0x1000, 0x10000);
    CHECK(r.lo == max - 0x11000);
    CHECK(r.hi == max);

    r = shng::alloc::range_around(0x100000, 0x200000, 0x10000);
    CHECK(r.lo == 0x1F0000);
    CHECK(r.hi == 0x110000);
}

TEST_CASE("nearby allocation lies within range") {
    const auto range = near_fn();
    auto       a     = shng::alloc::nearby::allocate(200, range, {});
    REQUIRE(a.has_value());
    CHECK(a->exec >= range.lo);
    CHECK(a->exec + 200 <= range.hi);
    CHECK(a->exec % 16 == 0);
    CHECK(a->write == a->exec);
    CHECK(a->size == 200);

    // The memory is executable and writable.
    auto q = shng::os::query(a->exec);
    REQUIRE(q.has_value());
    CHECK(q->prot == (access::read | access::write | access::execute));
    *reinterpret_cast<volatile std::uint8_t *>(a->write + 199) = 0xC3;

    shng::alloc::nearby::free(*a);
}

TEST_CASE("nearby allocations do not overlap") {
    const auto                range = near_fn();
    std::array<allocation, 8> list {};
    for (std::size_t i = 0; i < list.size(); ++i) {
        auto a = shng::alloc::nearby::allocate(24 + (i * 40), range, {});
        REQUIRE(a.has_value());
        CHECK(a->exec % 16 == 0);
        for (std::size_t j = 0; j < i; ++j) {
            const bool disjoint = a->exec + a->size <= list[j].exec ||
                                  list[j].exec + list[j].size <= a->exec;
            CHECK(disjoint);
        }
        list[i] = *a;
    }
    for (const auto &a : list) {
        shng::alloc::nearby::free(a);
    }
}

TEST_CASE("free does not use the heap", "[.isolated_alloc]") {
    using shng::test::counting_heap;
    REQUIRE(shng::set_heap(counting_heap::make()).has_value());

    const auto range = near_fn();
    for (int i = 0; i < 100; ++i) {
        auto a = shng::alloc::nearby::allocate(64, range, {});
        REQUIRE(a.has_value());
        const auto allocs   = counting_heap::allocations.load();
        const auto deallocs = counting_heap::deallocations.load();
        shng::alloc::nearby::free(*a);
        CHECK(counting_heap::allocations.load() == allocs);
        CHECK(counting_heap::deallocations.load() == deallocs);
    }
}

TEST_CASE("freed space is reused") {
    const auto range  = near_fn();
    auto       keeper = shng::alloc::nearby::allocate(16, range, {});
    REQUIRE(keeper.has_value());

    auto a = shng::alloc::nearby::allocate(96, range, {});
    REQUIRE(a.has_value());
    shng::alloc::nearby::free(*a);
    auto b = shng::alloc::nearby::allocate(96, range, {});
    REQUIRE(b.has_value());
    CHECK(b->exec == a->exec);

    shng::alloc::nearby::free(*b);
    shng::alloc::nearby::free(*keeper);
}

TEST_CASE("empty chunk is released") {
    const auto range = fresh_range();
    auto       a     = shng::alloc::nearby::allocate(128, range, {});
    REQUIRE(a.has_value());
    REQUIRE(in_range(*a, range));
    auto before = shng::os::query(a->exec);
    REQUIRE(before.has_value());
    REQUIRE_FALSE(before->free);

    shng::alloc::nearby::free(*a);
    auto after = shng::os::query(a->exec);
    REQUIRE(after.has_value());
    CHECK(after->free);
}

TEST_CASE("pool only uses pinned chunks") {
    const auto range  = fresh_range();
    auto       before = shng::alloc::pool::allocate(64, range, {});
    REQUIRE_FALSE(before.has_value());
    CHECK(before.error().code == shng::errc::no_memory_in_range);

    REQUIRE(shng::alloc::reserve_pool(range, chunk_size).has_value());

    auto a = shng::alloc::pool::allocate(64, range, {});
    REQUIRE(a.has_value());
    CHECK(in_range(*a, range));
    CHECK(a->exec % 16 == 0);

    shng::alloc::pool::free(*a);
    auto q = shng::os::query(a->exec);
    REQUIRE(q.has_value());
    CHECK_FALSE(q->free);

    // nearby shares the pinned chunk instead of mapping another one.
    auto n = shng::alloc::nearby::allocate(64, range, {});
    REQUIRE(n.has_value());
    CHECK(n->exec == a->exec);
    shng::alloc::nearby::free(*n);
}

TEST_CASE("impossible range fails") {
    int        local = 0;
    const auto p     = reinterpret_cast<std::uintptr_t>(&local);
    auto       a     = shng::alloc::nearby::allocate(16, {p, p + 16}, {});
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == shng::errc::no_memory_in_range);
}

TEST_CASE("zero-size allocation is rejected") {
    auto a = shng::alloc::nearby::allocate(0, shng::alloc::anywhere, {});
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == shng::errc::invalid_argument);
}

TEST_CASE("user arena allocates from caller memory") {
    constexpr std::size_t size = 4096;
    auto buf = shng::os::allocate(size, access::read | access::write | access::execute);
    REQUIRE(buf.has_value());

    {
        shng::arena   arena {*buf, *buf, size};
        shng::options opts {};
        opts.user_arena = &arena;

        // 100 bytes take 7 granules, so 256 granules hold 36 of them.
        std::array<allocation, 36> list {};
        for (auto &slot : list) {
            auto a = shng::alloc::user::allocate(100, shng::alloc::anywhere, opts);
            REQUIRE(a.has_value());
            CHECK(a->exec >= *buf);
            CHECK(a->exec + a->size <= *buf + size);
            CHECK(a->exec % 16 == 0);
            CHECK(a->write == a->exec);
            slot = *a;
        }
        auto full = shng::alloc::user::allocate(100, shng::alloc::anywhere, opts);
        REQUIRE_FALSE(full.has_value());
        CHECK(full.error().code == shng::errc::no_memory_in_range);

        shng::alloc::user::free(list[3]);
        auto again = shng::alloc::user::allocate(100, shng::alloc::anywhere, opts);
        REQUIRE(again.has_value());
        CHECK(again->exec == list[3].exec);

        const near_range upper {*buf + 2048, *buf + size};
        for (auto &slot : list) {
            shng::alloc::user::free(slot);
        }
        auto ranged = shng::alloc::user::allocate(100, upper, opts);
        REQUIRE(ranged.has_value());
        CHECK(ranged->exec >= upper.lo);
        CHECK(ranged->exec + ranged->size <= upper.hi);
        shng::alloc::user::free(*ranged);
    }

    const shng::options none {};
    auto                a = shng::alloc::user::allocate(100, shng::alloc::anywhere, none);
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == shng::errc::invalid_argument);

    shng::os::free(*buf, size);
}

TEST_CASE("arena keeps exec and write addresses apart") {
    std::array<std::uint8_t, 256> exec_view {};
    std::array<std::uint8_t, 256> write_view {};
    const auto                    exec  = reinterpret_cast<std::uintptr_t>(exec_view.data());
    const auto                    write = reinterpret_cast<std::uintptr_t>(write_view.data());
    shng::arena                   arena {exec, write, exec_view.size()};
    shng::options                 opts {};
    opts.user_arena = &arena;

    auto a = shng::alloc::user::allocate(32, shng::alloc::anywhere, opts);
    REQUIRE(a.has_value());
    CHECK(a->exec >= exec);
    CHECK(a->exec + a->size <= exec + exec_view.size());
    CHECK(a->write - write == a->exec - exec);
    shng::alloc::user::free(*a);
}
