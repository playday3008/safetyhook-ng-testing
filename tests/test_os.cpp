#include <cstddef>
#include <cstdint>

#include <bit>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace {
    using shng::os::access;

#if defined(_MSC_VER)
    __declspec(noinline)
#else
    __attribute__((noinline))
#endif
    int some_noinline_fn(int x) {
        return x + 1;
    }

    auto addr(const void *p) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(p);
    }
} // namespace

TEST_CASE("info reports sane page size") {
    const auto &i = shng::os::info();
    REQUIRE(i.page_size >= 4096);
    REQUIRE(std::has_single_bit(i.page_size));
    REQUIRE(i.max_address > i.min_address);
}

TEST_CASE("query on code reports executable") {
    volatile auto fn = &some_noinline_fn;
    REQUIRE(fn(1) == 2);
    const auto a = addr(reinterpret_cast<const void *>(fn));
    auto       r = shng::os::query(a);
    REQUIRE(r.has_value());
    REQUIRE(shng::os::has(r->prot, access::execute));
    REQUIRE_FALSE(r->free);
    REQUIRE(a >= r->base);
    REQUIRE(a < r->base + r->size);
}

TEST_CASE("query on stack reports read-write") {
    int  local = 0;
    auto r     = shng::os::query(addr(&local));
    REQUIRE(r.has_value());
    REQUIRE(shng::os::has(r->prot, access::read | access::write));
    REQUIRE_FALSE(r->free);
}

TEST_CASE("allocate then query") {
    const auto page = shng::os::info().page_size;
    auto       mem  = shng::os::allocate(page, access::read | access::write);
    REQUIRE(mem.has_value());
    auto r = shng::os::query(*mem);
    REQUIRE(r.has_value());
    REQUIRE(r->prot == (access::read | access::write));
    REQUIRE_FALSE(r->free);
    shng::os::free(*mem, page);
}

TEST_CASE("allocate_at lands exactly or fails") {
    const auto &i    = shng::os::info();
    auto        seed = shng::os::allocate(i.page_size, access::read | access::write);
    REQUIRE(seed.has_value());
    shng::os::free(*seed, i.page_size);

    auto gap = shng::os::query(*seed);
    REQUIRE(gap.has_value());
    REQUIRE(gap->free);

    const auto want = (gap->base + i.allocation_granularity - 1) / i.allocation_granularity *
                      i.allocation_granularity;
    auto       got  = shng::os::allocate_at(want, i.page_size, access::read | access::write);
    if (got) {
        REQUIRE(*got == want);
        shng::os::free(*got, i.page_size);
    } else {
        REQUIRE(got.error().code == shng::errc::no_memory_in_range);
    }
}

TEST_CASE("free gap is reported free") {
    const auto page = shng::os::info().page_size;
    auto       mem  = shng::os::allocate(page, access::read | access::write);
    REQUIRE(mem.has_value());
    shng::os::free(*mem, page);
    auto r = shng::os::query(*mem);
    REQUIRE(r.has_value());
    REQUIRE(r->free);
}

#if defined(SHNG_OS_LINUX) && defined(SHNG_ARCH_RV64)
TEST_CASE("info reports an RV64 Linux user address space", "[os]") {
    const auto &i = shng::os::info();
    // A power of two at most Sv48's 2^47, less a page, above everything mapped.
    const std::uintptr_t space = i.max_address + i.page_size;
    CHECK(std::has_single_bit(space));
    CHECK(space <= (std::uintptr_t {1} << 47));
    const int local = 0;
    CHECK(addr(&local) < i.max_address);
}
#endif

#ifdef SHNG_OS_FREEBSD
TEST_CASE("info reports the FreeBSD address limits", "[os]") {
    const auto &i = shng::os::info();
    REQUIRE(i.allocation_granularity == i.page_size);
    REQUIRE(i.min_address == 0x10000);
#    ifdef SHNG_ARCH_X64
    REQUIRE(i.max_address == (std::uintptr_t {1} << 47) - i.page_size);
#    elifdef SHNG_ARCH_ARM64
    REQUIRE(i.max_address == (std::uintptr_t {1} << 48) - i.page_size);
#    elifdef SHNG_ARCH_X86
    REQUIRE(i.max_address == 0xFFC00000 - i.page_size);
#    endif
}

TEST_CASE("allocate_at refuses an occupied range and leaves it intact", "[os]") {
    const auto page = shng::os::info().page_size;
    auto       mem  = shng::os::allocate(page, access::read | access::write);
    REQUIRE(mem.has_value());
    *reinterpret_cast<volatile int *>(*mem) = 42;

    auto got = shng::os::allocate_at(*mem, page, access::read);
    REQUIRE_FALSE(got.has_value());
    REQUIRE(got.error().code == shng::errc::no_memory_in_range);
    REQUIRE(got.error().os_code != 0);

    // MAP_FIXED alone would have replaced the page with a fresh read-only one.
    auto r = shng::os::query(*mem);
    REQUIRE(r.has_value());
    REQUIRE(r->prot == (access::read | access::write));
    REQUIRE(*reinterpret_cast<volatile int *>(*mem) == 42);
    shng::os::free(*mem, page);
}
#endif
