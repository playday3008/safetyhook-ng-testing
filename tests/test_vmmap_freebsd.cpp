#include <cstddef>
#include <cstdint>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/freebsd/vmmap.hpp"
#include "os/posix/regions.hpp"

namespace {
    using shng::os::access;
    using shng::detail::regions::mapping;

    auto addr(const void *p) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(p);
    }

    auto ptr(std::uintptr_t a) -> void * {
        return reinterpret_cast<void *>(a);
    }

    /// `pages` pages of PROT_NONE anonymous memory, unmapped when it goes out of scope. Pages
    /// mapped or protected inside it border on pages of another protection, so the kernel
    /// cannot merge them with a neighbour outside the test's control.
    class reservation {
      public:
        explicit reservation(std::size_t pages)
            : size_(pages * shng::os::info().page_size),
              base_(addr(::mmap(nullptr, size_, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0))) {}
        reservation(const reservation &)                     = delete;
        auto operator=(const reservation &) -> reservation & = delete;
        reservation(reservation &&)                          = delete;
        auto operator=(reservation &&) -> reservation &      = delete;
        ~reservation() {
            if (ok()) {
                ::munmap(ptr(base_), size_);
            }
        }

        [[nodiscard]] auto ok() const -> bool { return base_ != addr(MAP_FAILED); }

        /// The address of page `i`.
        [[nodiscard]] auto page(std::size_t i) const -> std::uintptr_t {
            return base_ + (i * shng::os::info().page_size);
        }

      private:
        std::size_t    size_;
        std::uintptr_t base_;
    };

    /// The mapping whose base is `base` as the kernel lists it, or an empty one.
    auto listed_at(std::uintptr_t base) -> mapping {
        mapping found {};
        auto    r = shng::detail::regions::for_each_mapping([&](const mapping &m) -> bool {
            if (m.base == base) {
                found = m;
                return false;
            }
            return m.base < base;
        });
        REQUIRE(r.has_value());
        return found;
    }

    /// Makes `count` pages starting at `base` read-write and every other one of them read-only,
    /// so the kernel lists each page as its own entry.
    void alternate(std::uintptr_t base, std::size_t count) {
        const auto page = shng::os::info().page_size;
        REQUIRE(::mprotect(ptr(base), count * page, PROT_READ | PROT_WRITE) == 0);
        for (std::size_t i = 1; i < count; i += 2) {
            REQUIRE(::mprotect(ptr(base + (i * page)), page, PROT_READ) == 0);
        }
    }
} // namespace

TEST_CASE("vmmap find reports a fresh mapping exactly", "[os][vmmap]") {
    const auto  p = shng::os::info().page_size;
    reservation res {3};
    REQUIRE(res.ok());
    void *mem = ::mmap(ptr(res.page(1)),
                       p,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                       -1,
                       0);
    REQUIRE(mem != MAP_FAILED);

    auto r = shng::detail::regions::find(res.page(1));
    REQUIRE(r.has_value());
    CHECK_FALSE(r->free);
    CHECK(r->base == res.page(1));
    CHECK(r->size == p);
    CHECK(r->prot == (access::read | access::write));

    auto x = shng::detail::regions::find(res.page(1) + p - 1);
    REQUIRE(x.has_value());
    CHECK(x->base == res.page(1));
}

TEST_CASE("vmmap find merges touching mappings only when their protection matches", "[os][vmmap]") {
    const auto  p = shng::os::info().page_size;
    reservation res {4};
    REQUIRE(res.ok());

    // A private anonymous page next to a shared memory page: two objects, which the kernel
    // keeps as two entries.
    void *anon = ::mmap(ptr(res.page(1)),
                        p,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                        -1,
                        0);
    REQUIRE(anon != MAP_FAILED);
    const int fd = ::shm_open(SHM_ANON, O_RDWR, 0600);
    REQUIRE(fd >= 0);
    REQUIRE(::ftruncate(fd, static_cast<off_t>(p)) == 0);
    void *shm = ::mmap(ptr(res.page(2)), p, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
    ::close(fd);
    REQUIRE(shm != MAP_FAILED);

    const auto first = listed_at(res.page(1));
    REQUIRE(first.end == res.page(2));
    REQUIRE(listed_at(res.page(2)).end == res.page(3));

    SECTION("same protection merges") {
        auto r = shng::detail::regions::find(res.page(2));
        REQUIRE(r.has_value());
        CHECK(r->base == res.page(1));
        CHECK(r->size == 2 * p);
        CHECK(r->prot == (access::read | access::write));
    }

    SECTION("different protection does not") {
        REQUIRE(::mprotect(ptr(res.page(2)), p, PROT_READ) == 0);
        auto a = shng::detail::regions::find(res.page(1));
        REQUIRE(a.has_value());
        CHECK(a->base == res.page(1));
        CHECK(a->size == p);
        CHECK(a->prot == (access::read | access::write));
        auto b = shng::detail::regions::find(res.page(2));
        REQUIRE(b.has_value());
        CHECK(b->base == res.page(2));
        CHECK(b->size == p);
        CHECK(b->prot == access::read);
    }
}

TEST_CASE("vmmap find reports the gap after munmap as free", "[os][vmmap]") {
    const auto  p = shng::os::info().page_size;
    reservation res {3};
    REQUIRE(res.ok());
    REQUIRE(::munmap(ptr(res.page(1)), p) == 0);

    auto r = shng::detail::regions::find(res.page(1) + 8);
    REQUIRE(r.has_value());
    CHECK(r->free);
    CHECK(r->base == res.page(1));
    CHECK(r->size == p);
}

TEST_CASE("vmmap find does not list the walk's own buffer", "[os][vmmap]") {
    // The kernel tends to place the walk's scratch buffer where a mapping was just freed.
    const auto size = std::size_t {1} << 20;
    void      *mem  = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    REQUIRE(mem != MAP_FAILED);
    REQUIRE(::munmap(mem, size) == 0);

    auto r = shng::detail::regions::find(addr(mem));
    REQUIRE(r.has_value());
    CHECK(r->free);
    CHECK(r->base <= addr(mem));
    CHECK(r->base + r->size >= addr(mem) + size);
}

TEST_CASE("vmmap highest_end is at or above the stack", "[os][vmmap]") {
    int        local = 0;
    const auto end   = shng::detail::regions::highest_end();
    REQUIRE(end.has_value());
    CHECK(*end > addr(&local));
}

TEST_CASE("arm32 max_address picks the arm or the freebsd32 limit", "[os][vmmap]") {
    using shng::detail::freebsd_arm32_max_address;
    constexpr std::uint64_t k4 = 0x1000;
    // An arm kernel: the shared page ends at VM_MAXUSER_ADDRESS.
    STATIC_REQUIRE(freebsd_arm32_max_address(0xBFC0'0000, k4) == 0xBFBF'F000);
    STATIC_REQUIRE(freebsd_arm32_max_address(0x2000'0000, k4) == 0xBFBF'F000);
    // freebsd32 on arm64: the shared page ends at FREEBSD32_MAXUSER, 4 GiB less a page.
    STATIC_REQUIRE(freebsd_arm32_max_address(0xFFFF'F000, k4) == 0xFFFF'E000);
    STATIC_REQUIRE(freebsd_arm32_max_address(0xBFC0'1000, k4) == 0xFFFF'E000);
    // Nothing known: the lower one.
    STATIC_REQUIRE(freebsd_arm32_max_address(0, k4) == 0xBFBF'F000);
}

#ifdef SHNG_ARCH_ARM32
TEST_CASE("arm32 max_address follows the highest mapping", "[os][vmmap]") {
    const auto end = shng::detail::regions::highest_end();
    REQUIRE(end.has_value());
    CAPTURE(*end);
    const auto page = shng::os::info().page_size;
    CHECK(shng::os::info().max_address == shng::detail::freebsd_arm32_max_address(*end, page));
    // The shared page ends at the top of user space.
    CHECK((*end == 0xBFC0'0000 || *end == (std::uint64_t {1} << 32) - page));
}
#endif

#ifdef SHNG_ARCH_RV64
TEST_CASE("rv64 max_address follows the highest mapping", "[os][vmmap]") {
    const auto end = shng::detail::regions::highest_end();
    REQUIRE(end.has_value());
    const auto page = shng::os::info().page_size;
    CHECK(shng::os::info().max_address == shng::detail::rv64_max_address(*end, page));
    // Sv39 or Sv48 (sys/riscv/include/vmparam.h).
    CHECK((shng::os::info().max_address == (std::uintptr_t {1} << 38) - page ||
           shng::os::info().max_address == (std::uintptr_t {1} << 47) - page));
}
#endif

TEST_CASE("vmmap walk retries when mappings are added after the size probe", "[os][vmmap]") {
    // Each page is its own entry, a packed record of 144 bytes or more, so each batch outgrows
    // the probe's headroom by far.
    constexpr std::size_t k_extra = 2000;
    reservation           before {k_extra + 1};
    reservation           during {k_extra + 1};
    REQUIRE(before.ok());
    REQUIRE(during.ok());
    alternate(before.page(0), k_extra);

    unsigned    reads = 0;
    std::size_t seen  = 0;
    bool        added = false;
    auto        r     = shng::detail::vmmap::for_each_mapping(
        [&](const mapping            &/*m*/) -> bool {
            ++seen;
            return true;
        },
        [&] {
            alternate(during.page(0), k_extra);
            added = true;
        },
        reads);
    REQUIRE(r.has_value());
    CHECK(added);
    CHECK(reads > 1);
    CHECK(seen > 2 * k_extra);

    // The walk lists the pages added during it, so a later lookup sees them too.
    auto last = shng::detail::regions::find(during.page(k_extra - 1));
    REQUIRE(last.has_value());
    CHECK(last->base == during.page(k_extra - 1));
    CHECK(last->prot == access::read);
}
