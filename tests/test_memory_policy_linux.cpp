#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "os/posix/maps.hpp"
#include "support/code_buffer.hpp"

#if defined(SHNG_OS_LINUX)

namespace {
    using shng::os::access;

    constexpr auto rx  = access::read | access::execute;
    constexpr auto rw  = access::read | access::write;
    constexpr auto rwx = access::read | access::write | access::execute;

    auto page() -> std::size_t {
        return shng::os::info().page_size;
    }

    auto prot_at(std::uintptr_t a) -> access {
        auto r = shng::os::query(a);
        REQUIRE(r.has_value());
        REQUIRE_FALSE(r->free);
        return r->prot;
    }

    auto read_proc_maps() -> std::string {
        std::ifstream in("/proc/self/maps");
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }
} // namespace

TEMPLATE_TEST_CASE("memory policy writes RX code and restores protection",
                   "[memory]",
                   shng::memory::posix_mprotect,
                   shng::memory::linux_raw_syscall,
                   shng::memory::linux_proc_self_mem) {
    constexpr std::array<std::uint8_t, 1> ret {0xC3};
    auto                                  code = shng::test::make_code(ret);
    REQUIRE(code.address() != 0);
    REQUIRE(TestType::protect(code.address(), page(), rx).has_value());
    REQUIRE(prot_at(code.address()) == rx);

    constexpr std::array<std::uint8_t, 2> nop_ret {0x90, 0xC3};
    REQUIRE(TestType::write(code.address(), nop_ret).has_value());

    REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()), nop_ret.data(), 2) == 0);
    REQUIRE(prot_at(code.address()) == rx);
    code.as<void()>()();
}

TEMPLATE_TEST_CASE("protect spanning two regions restores both",
                   "[memory]",
                   shng::memory::posix_mprotect,
                   shng::memory::linux_raw_syscall,
                   shng::memory::linux_proc_self_mem) {
    const auto p   = page();
    auto       mem = shng::os::allocate(2 * p, rw);
    REQUIRE(mem.has_value());
    REQUIRE(TestType::protect(*mem + p, p, access::read).has_value());
    REQUIRE(prot_at(*mem) == rw);
    REQUIRE(prot_at(*mem + p) == access::read);

    auto token = TestType::protect(*mem, 2 * p, rwx);
    REQUIRE(token.has_value());
    REQUIRE(token->count == 2);
    REQUIRE(prot_at(*mem) == rwx);
    REQUIRE(prot_at(*mem + p) == rwx);

    TestType::restore(*token);
    REQUIRE(prot_at(*mem) == rw);
    REQUIRE(prot_at(*mem + p) == access::read);
    shng::os::free(*mem, 2 * p);
}

TEMPLATE_TEST_CASE("restore keeps PROT_NONE",
                   "[memory]",
                   shng::memory::posix_mprotect,
                   shng::memory::linux_raw_syscall,
                   shng::memory::linux_proc_self_mem) {
    auto mem = shng::os::allocate(page(), access::none);
    REQUIRE(mem.has_value());
    REQUIRE(prot_at(*mem) == access::none);

    auto token = TestType::protect(*mem, page(), rwx);
    REQUIRE(token.has_value());
    REQUIRE(prot_at(*mem) == rwx);

    TestType::restore(*token);
    REQUIRE(prot_at(*mem) == access::none);
    shng::os::free(*mem, page());
}

TEMPLATE_TEST_CASE("protect on unmapped memory fails",
                   "[memory]",
                   shng::memory::posix_mprotect,
                   shng::memory::linux_raw_syscall,
                   shng::memory::linux_proc_self_mem) {
    auto mem = shng::os::allocate(page(), rw);
    REQUIRE(mem.has_value());
    shng::os::free(*mem, page());

    auto token = TestType::protect(*mem, page(), rwx);
    REQUIRE_FALSE(token.has_value());
    REQUIRE(token.error().code == shng::errc::failed_to_protect);
}

TEMPLATE_TEST_CASE("protect reports the kernel errno",
                   "[memory]",
                   shng::memory::posix_mprotect,
                   shng::memory::linux_raw_syscall,
                   shng::memory::linux_proc_self_mem) {
    // A shared mapping of a read-only descriptor can never become writable: EACCES.
    const int fd = ::open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    REQUIRE(fd >= 0);
    void *m = ::mmap(nullptr, page(), PROT_READ, MAP_SHARED, fd, 0);
    ::close(fd);
    REQUIRE(m != MAP_FAILED);
    const auto a = reinterpret_cast<std::uintptr_t>(m);

    auto token = TestType::protect(a, page(), rw);
    REQUIRE_FALSE(token.has_value());
    REQUIRE(token.error().code == shng::errc::failed_to_protect);
    REQUIRE(token.error().os_code == EACCES);
    REQUIRE(prot_at(a) == access::read);
    ::munmap(m, page());
}

TEST_CASE("proc_self_mem writes without changing protection", "[memory]") {
    constexpr std::array<std::uint8_t, 1> ret {0xC3};
    auto                                  code = shng::test::make_code(ret);
    REQUIRE(code.address() != 0);
    REQUIRE(shng::memory::posix_mprotect::protect(code.address(), page(), rx).has_value());

    auto before = shng::detail::maps::find(code.address());
    REQUIRE(before.has_value());
    REQUIRE(before->prot == rx);

    constexpr std::array<std::uint8_t, 2> nop_ret {0x90, 0xC3};
    REQUIRE(shng::memory::linux_proc_self_mem::write(code.address(), nop_ret).has_value());

    auto after = shng::detail::maps::find(code.address());
    REQUIRE(after.has_value());
    REQUIRE(after->prot == rx);
    REQUIRE(after->base == before->base);
    REQUIRE(after->size == before->size);
    REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()), nop_ret.data(), 2) == 0);
    code.as<void()>()();
}

TEST_CASE("maps parser handles more than 4 KiB of maps", "[memory][os]") {
    // Alternating protection keeps the kernel from merging neighbours into one line.
    constexpr std::size_t count = 300;
    std::vector<void *>   maps;
    maps.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        void *m = ::mmap(nullptr,
                         page(),
                         (i % 2 == 0) ? PROT_READ : (PROT_READ | PROT_WRITE),
                         MAP_PRIVATE | MAP_ANONYMOUS,
                         -1,
                         0);
        REQUIRE(m != MAP_FAILED);
        maps.push_back(m);
    }
    REQUIRE(read_proc_maps().size() > 4096);

    const auto last = reinterpret_cast<std::uintptr_t>(maps.back());
    auto       r    = shng::os::query(last);
    REQUIRE(r.has_value());
    REQUIRE_FALSE(r->free);
    REQUIRE(r->base <= last);
    REQUIRE(last < r->base + r->size);
    REQUIRE(r->prot == ((count - 1) % 2 == 0 ? access::read : rw));

    for (void *m : maps) {
        ::munmap(m, page());
    }
}

TEST_CASE("maps parser reports the gap between two mappings as free", "[memory][os]") {
    const auto p   = page();
    auto       mem = shng::os::allocate(3 * p, rw);
    REQUIRE(mem.has_value());
    ::munmap(reinterpret_cast<void *>(*mem + p), p);

    auto gap = shng::detail::maps::find(*mem + p);
    REQUIRE(gap.has_value());
    REQUIRE(gap->free);
    REQUIRE(gap->base == *mem + p);
    REQUIRE(gap->size == p);

    shng::os::free(*mem, p);
    shng::os::free(*mem + 2 * p, p);
}

#endif
