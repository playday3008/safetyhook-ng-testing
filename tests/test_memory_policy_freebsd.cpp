#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <fcntl.h>
#include <span>
#include <sys/mman.h>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "policy/freebsd/procfs_mem.hpp"
#include "support/code_buffer.hpp"

// The list is a macro because TEMPLATE_TEST_CASE takes the types as macro arguments.
#define SHNG_TEST_MEMORY_POLICIES                                    \
    shng::memory::posix_mprotect, shng::memory::freebsd_raw_syscall, \
        shng::memory::freebsd_procfs_mem

namespace {
    using shng::os::access;

    // `ret`, and a no-op followed by `ret`, as executable bytes.
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    constexpr std::array<std::uint8_t, 1> k_ret {0xC3};
    constexpr std::array<std::uint8_t, 2> k_nop_ret {0x90, 0xC3};
#elifdef SHNG_ARCH_ARM64
    constexpr std::array<std::uint8_t, 4> k_ret {0xC0, 0x03, 0x5F, 0xD6};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};
#elifdef SHNG_ARCH_RV64
    constexpr std::array<std::uint8_t, 4> k_ret {0x67, 0x80, 0x00, 0x00};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x13, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00};
#elifdef SHNG_ARCH_ARM32
    // A32 bx lr, and nop; bx lr.
    constexpr std::array<std::uint8_t, 4> k_ret {0x1E, 0xFF, 0x2F, 0xE1};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x00, 0xF0, 0x20, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1};
#endif

    constexpr auto rx  = access::read | access::execute;
    constexpr auto rw  = access::read | access::write;
    constexpr auto rwx = access::read | access::write | access::execute;

    auto procfs_mounted() -> bool {
        return ::access("/proc/curproc/mem", F_OK) == 0;
    }

    template<typename Policy>
    auto procfs_unavailable() -> bool {
        return std::is_same_v<Policy, shng::memory::freebsd_procfs_mem> && !procfs_mounted();
    }

    auto page() -> std::size_t {
        return shng::os::info().page_size;
    }

    auto region_at(std::uintptr_t a) -> shng::os::region {
        auto r = shng::os::query(a);
        REQUIRE(r.has_value());
        REQUIRE_FALSE(r->free);
        return *r;
    }

    auto prot_at(std::uintptr_t a) -> access {
        return region_at(a).prot;
    }

    auto holds(std::uintptr_t a, std::span<const std::uint8_t> bytes) -> bool {
        return std::memcmp(reinterpret_cast<const void *>(a), bytes.data(), bytes.size()) == 0;
    }

    /// An RX copy of `bytes`, alone in its own mapping.
    auto make_rx(std::span<const std::uint8_t> bytes) -> shng::test::code_buffer {
        auto code = shng::test::make_code(bytes);
        REQUIRE(code.address() != 0);
        REQUIRE(shng::memory::posix_mprotect::protect(code.address(), page(), rx).has_value());
        REQUIRE(prot_at(code.address()) == rx);
        return code;
    }
} // namespace

TEMPLATE_TEST_CASE("freebsd memory policy protects RX as RW and restores it",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    if (procfs_unavailable<TestType>()) {
        SKIP("procfs is not mounted at /proc");
    }
    const auto code = make_rx(k_ret);

    auto token = TestType::protect(code.address(), page(), rw);
    REQUIRE(token.has_value());
    REQUIRE(token->count == 1);
    REQUIRE(prot_at(code.address()) == rw);

    TestType::restore(*token);
    REQUIRE(prot_at(code.address()) == rx);
}

TEMPLATE_TEST_CASE("freebsd memory policy writes RX code that then runs",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    if (procfs_unavailable<TestType>()) {
        SKIP("procfs is not mounted at /proc");
    }
    TestType::prepare();
    const auto code = make_rx(k_ret);

    REQUIRE(TestType::write(code.address(), k_nop_ret).has_value());

    REQUIRE(holds(code.address(), k_nop_ret));
    REQUIRE(prot_at(code.address()) == rx);
    code.as<void()>()();
}

TEMPLATE_TEST_CASE("freebsd memory policy reports the kernel errno",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    if (procfs_unavailable<TestType>()) {
        SKIP("procfs is not mounted at /proc");
    }
    // A shared mapping of a read-only descriptor can never become writable, and the region walk
    // cannot tell, so the EACCES comes from the mprotect call itself.
    const int fd = ::open("/bin/sh", O_RDONLY | O_CLOEXEC);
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

TEST_CASE("freebsd_raw_syscall protect on an unmapped page fails with ENOMEM", "[memory]") {
    auto mem = shng::os::allocate(page(), rw);
    REQUIRE(mem.has_value());
    shng::os::free(*mem, page());

    auto token = shng::memory::freebsd_raw_syscall::protect(*mem, page(), rwx);
    REQUIRE_FALSE(token.has_value());
    REQUIRE(token.error().code == shng::errc::failed_to_protect);
    REQUIRE(token.error().os_code == ENOMEM);
}

TEST_CASE("freebsd_procfs_mem writes RX code without changing its protection", "[memory]") {
    if (!procfs_mounted()) {
        SKIP("procfs is not mounted at /proc");
    }
    const auto code   = make_rx(k_ret);
    const auto before = region_at(code.address());

    REQUIRE(shng::memory::freebsd_procfs_mem::write(code.address(), k_nop_ret).has_value());

    const auto after = region_at(code.address());
    REQUIRE(after.prot == rx);
    REQUIRE(after.base == before.base);
    REQUIRE(after.size == before.size);
    REQUIRE(holds(code.address(), k_nop_ret));
    code.as<void()>()();
}

TEST_CASE("freebsd_procfs_mem write fails when the memory file cannot be opened", "[memory]") {
    const auto code = make_rx(k_ret);
    {
        const shng::detail::procfs_mem::path_override missing {"/nonexistent/shng/mem"};
        shng::memory::freebsd_procfs_mem::prepare();

        auto r = shng::memory::freebsd_procfs_mem::write(code.address(), k_nop_ret);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == shng::errc::failed_to_write);
        REQUIRE(r.error().os_code == ENOENT);
        REQUIRE(holds(code.address(), k_ret));
        REQUIRE(prot_at(code.address()) == rx);
    }
    if (!procfs_mounted()) {
        SKIP("procfs is not mounted at /proc");
    }
    // The process-wide descriptor is untouched by the override.
    REQUIRE(shng::memory::freebsd_procfs_mem::write(code.address(), k_nop_ret).has_value());
    REQUIRE(holds(code.address(), k_nop_ret));
}

TEST_CASE("freebsd_procfs_mem write in a forked child lands in the child", "[memory]") {
    if (!procfs_mounted()) {
        SKIP("procfs is not mounted at /proc");
    }
    shng::memory::freebsd_procfs_mem::prepare();
    const auto code = make_rx(k_ret);

    // The inherited descriptor is bound to the parent, so a child writing through it would
    // patch the parent instead of itself.
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        const bool ok = shng::memory::freebsd_procfs_mem::write(code.address(), k_nop_ret) &&
                        holds(code.address(), k_nop_ret);
        ::_exit(ok ? 0 : 1);
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 0);
    REQUIRE(holds(code.address(), k_ret));
}
