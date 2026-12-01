#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <fstream>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#ifdef SHNG_OS_LINUX
#    include "os/linux/maps.hpp"
#endif
#ifdef SHNG_ARCH_ARM32
#    include "support/code_buffer.hpp"
#endif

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
#    elifdef SHNG_ARCH_ARM32
    // An arm kernel's VM_MAXUSER_ADDRESS, or freebsd32's FREEBSD32_MAXUSER on arm64.
    CAPTURE(i.max_address);
    REQUIRE((i.max_address == 0xBFC00000 - i.page_size ||
             i.max_address == std::uintptr_t {0} - (2 * i.page_size)));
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

#ifdef SHNG_OS_LINUX
TEST_CASE("arm32 max_address rounds the highest mapping up to a GiB", "[os]") {
    using shng::detail::arm32_max_address;
    constexpr std::uint64_t k4  = 0x1000;
    constexpr std::uint64_t k64 = 0x10000;
    constexpr std::uint64_t gib = std::uint64_t {1} << 30;
    constexpr std::uint64_t b32 = std::uint64_t {1} << 32;
    // 3G/1G split: TASK_SIZE is 0xBF000000, the stack ends at or below it.
    STATIC_REQUIRE(arm32_max_address(0xBEFF'E000, k4) == (3 * gib) - k4);
    STATIC_REQUIRE(arm32_max_address(0xBF00'0000, k4) == (3 * gib) - k4);
    // 2G/2G and 1G/3G splits.
    STATIC_REQUIRE(arm32_max_address(0x7F00'0000, k4) == (2 * gib) - k4);
    STATIC_REQUIRE(arm32_max_address(0x3F00'0000, k4) == gib - k4);
    // qemu-user maps a 32-bit guest from 1 GiB up.
    STATIC_REQUIRE(arm32_max_address(0x4097'B000, k4) == (2 * gib) - k4);
    // An arm64 kernel: the stack ends at 4 GiB less a page, with 4 KiB or 64 KiB pages.
    STATIC_REQUIRE(arm32_max_address(b32 - k4, k4) == b32 - k4);
    STATIC_REQUIRE(arm32_max_address(b32 - k64, k64) == b32 - k64);
    // Nothing known: the x86 value.
    STATIC_REQUIRE(arm32_max_address(0, k4) == 0xFFFF'F000);
}
#endif

#if defined(SHNG_OS_LINUX) && defined(SHNG_ARCH_ARM32)
namespace {
    auto hex(std::string_view s) -> std::uint64_t {
        std::uint64_t v = 0;
        const auto    r = std::from_chars(s.data(), s.data() + s.size(), v, 16);
        REQUIRE(r.ec == std::errc {});
        return v;
    }
} // namespace

TEST_CASE("arm32 max_address follows the layout in /proc/self/maps", "[os]") {
    std::ifstream maps {"/proc/self/maps"};
    REQUIRE(maps.is_open());
    std::uint64_t end = 0;
    std::string   line;
    while (std::getline(maps, line)) {
        // "lo-hi perms offset dev inode [name]"
        const std::string_view l {line};
        const auto             dash  = l.find('-');
        const auto             space = l.find(' ');
        REQUIRE(dash < space);
        const std::uint64_t lo = hex(l.substr(0, dash));
        const std::uint64_t hi = hex(l.substr(dash + 1, space - dash - 1));
        // The vectors page sits at 0xFFFF0000, above the stack: named on a kernel, unnamed under
        // qemu-user.
        if (l.ends_with("[vectors]") || lo == 0xFFFF'0000U) {
            continue;
        }
        end = std::max(end, hi);
    }
    REQUIRE(end != 0);
    const auto             &i     = shng::os::info();
    constexpr std::uint64_t gib   = std::uint64_t {1} << 30;
    const std::uint64_t     limit = std::min((end + gib - 1) / gib * gib, std::uint64_t {1} << 32);
    CAPTURE(end);
    CHECK(i.max_address == limit - i.page_size);
    const int local = 0;
    CHECK(addr(&local) < i.max_address);
}
#endif

#ifdef SHNG_ARCH_ARM32
TEST_CASE("arm32 flush_icache makes rewritten code run", "[os]") {
    // mov r0, #1; bx lr, then mov r0, #2 over the mov.
    constexpr std::array<std::uint8_t, 8> k_ret1 {0x01, 0x00, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1};
    constexpr std::array<std::uint8_t, 4> k_mov2 {0x02, 0x00, 0xA0, 0xE3};
    auto                                  code = shng::test::make_code(k_ret1);
    REQUIRE(code.address() != 0);
    int (*volatile fn)() = code.as<int()>();
    REQUIRE(fn() == 1);
    std::memcpy(reinterpret_cast<void *>(code.address()), k_mov2.data(), k_mov2.size());
    shng::os::flush_icache(code.address(), k_mov2.size());
    CHECK(fn() == 2);
}
#endif
