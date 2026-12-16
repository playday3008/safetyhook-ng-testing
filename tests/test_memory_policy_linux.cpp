#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <array>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>
#include <vector>

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>

#include <shng/error.hpp>
#include <shng/os.hpp>
#include <shng/policy/memory.hpp>

#include "os/linux/maps.hpp"
#include "support/code_buffer.hpp"
#include "support/proc_mem.hpp"

#if defined(SHNG_OS_LINUX)

// The list is a macro because TEMPLATE_TEST_CASE takes the types as macro arguments.
#    define SHNG_TEST_MEMORY_POLICIES                                  \
        shng::memory::posix_mprotect, shng::memory::linux_raw_syscall, \
            shng::memory::linux_proc_self_mem

namespace {
    using shng::os::access;

    // `ret`, and a no-op followed by `ret`, as executable bytes.
#    if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    constexpr std::array<std::uint8_t, 1> k_ret {0xC3};
    constexpr std::array<std::uint8_t, 2> k_nop_ret {0x90, 0xC3};
#    elifdef SHNG_ARCH_ARM64
    constexpr std::array<std::uint8_t, 4> k_ret {0xC0, 0x03, 0x5F, 0xD6};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};
#    elifdef SHNG_ARCH_RV64
    constexpr std::array<std::uint8_t, 4> k_ret {0x67, 0x80, 0x00, 0x00};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x13, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00};
#    elifdef SHNG_ARCH_ARM32
    // A32 `bx lr`, and `nop; bx lr`; the buffers are called as A32 code.
    constexpr std::array<std::uint8_t, 4> k_ret {0x1E, 0xFF, 0x2F, 0xE1};
    constexpr std::array<std::uint8_t, 8> k_nop_ret {
        0x00, 0xF0, 0x20, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1};
#    endif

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

    /// Whether a write of `Policy` over read-execute code fails by contract here: the
    /// linux_proc_self_mem write on a kernel that refuses forced writes through /proc/self/mem.
    template<class Policy>
    auto refuses_rx_write() -> bool {
        return std::is_same_v<Policy, shng::memory::linux_proc_self_mem> &&
               !shng::test::kernel_forces_proc_mem_writes();
    }

    /// Asserts the refusal on the read-execute code at `at`, which holds `old`: after prepare(),
    /// a linux_proc_self_mem write over it fails with errc::not_supported and EIO, and the bytes,
    /// the protection and what the code runs stay as they were.
    void check_refused_write(std::uintptr_t at, std::span<const std::uint8_t> old) {
        shng::memory::linux_proc_self_mem::prepare();
        std::vector<std::uint8_t> other(old.begin(), old.end());
        for (auto &b : other) {
            b = static_cast<std::uint8_t>(~b);
        }
        const auto r = shng::memory::linux_proc_self_mem::write(at, other);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::not_supported);
        CHECK(r.error().os_code == EIO);
        CHECK(r.error().address == at);
        REQUIRE(std::memcmp(reinterpret_cast<const void *>(at), old.data(), old.size()) == 0);
        CHECK(prot_at(at) == rx);
        reinterpret_cast<void (*)()>(at)();
    }

    auto read_proc_maps() -> std::string {
        std::ifstream in("/proc/self/maps");
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }

    struct maps_line {
        std::size_t    offset;
        std::uintptr_t start;
        std::uintptr_t end;
        access         prot;
    };

    auto parse_maps(const std::string &text) -> std::vector<maps_line> {
        std::vector<maps_line> out;
        for (std::size_t at = 0; at < text.size();) {
            char     *rest = nullptr;
            maps_line l {.offset = at, .start = 0, .end = 0, .prot = access::none};
            l.start = std::strtoull(text.c_str() + at, &rest, 16);
            l.end   = std::strtoull(rest + 1, &rest, 16);
            ++rest;
            if (rest[0] == 'r') {
                l.prot = l.prot | access::read;
            }
            if (rest[1] == 'w') {
                l.prot = l.prot | access::write;
            }
            if (rest[2] == 'x') {
                l.prot = l.prot | access::execute;
            }
            out.push_back(l);
            const auto nl = text.find('\n', at);
            at            = nl == std::string::npos ? text.size() : nl + 1;
        }
        return out;
    }

    /// Open descriptors of this process that refer to /proc/<pid>/mem or, as opened through
    /// /proc/thread-self, /proc/<pid>/task/<tid>/mem.
    auto mem_fds_of(pid_t pid) -> int {
        const std::string prefix = "/proc/" + std::to_string(pid) + "/";
        int               n      = 0;
        for (const auto &e : std::filesystem::directory_iterator("/proc/self/fd")) {
            std::error_code   ec;
            const std::string link = std::filesystem::read_symlink(e.path(), ec).string();
            if (ec || !link.starts_with(prefix) || !link.ends_with("/mem")) {
                continue;
            }
            const std::string middle = link.substr(prefix.size(), link.size() - prefix.size() - 4);
            const bool        task = middle.starts_with("task/") && middle.size() > 5 &&
                                     middle.find_first_not_of("0123456789", 5) == std::string::npos;
            if (middle.empty() || task) {
                ++n;
            }
        }
        return n;
    }

    /// A file under the temporary directory, removed on destruction.
    class temp_file {
      public:
        explicit temp_file(const std::string &text)
            : path_(std::filesystem::temp_directory_path() /
                    ("shng-test-" + std::to_string(::getpid()) + "-" + std::to_string(next_++))) {
            std::ofstream(path_) << text;
        }
        temp_file(const temp_file &)                     = delete;
        auto operator=(const temp_file &) -> temp_file & = delete;
        ~temp_file() {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
        }

        [[nodiscard]] auto c_str() const -> const char * { return path_.c_str(); }

      private:
        static inline int     next_ = 0;
        std::filesystem::path path_;
    };

    /// One /proc/<pid>/smaps entry for [start, end) with the given VmFlags and permissions.
    auto smaps_entry(std::uintptr_t     start,
                     std::uintptr_t     end,
                     const std::string &flags,
                     const char        *perms = "r-xp") -> std::string {
        char head[64];
        std::snprintf(head,
                      sizeof head,
                      "%llx-%llx %s 00000000 08:01 42",
                      static_cast<unsigned long long>(start),
                      static_cast<unsigned long long>(end),
                      perms);
        return std::string {head} + " /lib/libfake.so\n" +
               "Size:                  4 kB\n"
               "KernelPageSize:        4 kB\n"
               "Rss:                   4 kB\n"
               "THPeligible:           0\n"
               "ProtectionKey:         0\n"
               "VmFlags:" +
               flags + "\n";
    }
} // namespace

TEMPLATE_TEST_CASE("memory policy writes RX code and restores protection",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    auto code = shng::test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    REQUIRE(TestType::protect(code.address(), page(), rx).has_value());
    REQUIRE(prot_at(code.address()) == rx);
    if (refuses_rx_write<TestType>()) {
        check_refused_write(code.address(), k_ret);
        return;
    }

    REQUIRE(TestType::write(code.address(), k_nop_ret).has_value());

    REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()),
                        k_nop_ret.data(),
                        k_nop_ret.size()) == 0);
    REQUIRE(prot_at(code.address()) == rx);
    code.as<void()>()();
}

TEMPLATE_TEST_CASE("protect spanning two regions restores both",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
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

TEMPLATE_TEST_CASE("restore keeps PROT_NONE", "[memory]", SHNG_TEST_MEMORY_POLICIES) {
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

TEMPLATE_TEST_CASE("protect on unmapped memory fails", "[memory]", SHNG_TEST_MEMORY_POLICIES) {
    auto mem = shng::os::allocate(page(), rw);
    REQUIRE(mem.has_value());
    shng::os::free(*mem, page());

    auto token = TestType::protect(*mem, page(), rwx);
    REQUIRE_FALSE(token.has_value());
    REQUIRE(token.error().code == shng::errc::failed_to_protect);
}

TEMPLATE_TEST_CASE("protect reports the kernel errno", "[memory]", SHNG_TEST_MEMORY_POLICIES) {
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
    auto code = shng::test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    REQUIRE(shng::memory::posix_mprotect::protect(code.address(), page(), rx).has_value());

    auto before = shng::detail::maps::find(code.address());
    REQUIRE(before.has_value());
    REQUIRE(before->prot == rx);
    if (!shng::test::kernel_forces_proc_mem_writes()) {
        check_refused_write(code.address(), k_ret);
        const auto after = shng::detail::maps::find(code.address());
        REQUIRE(after.has_value());
        CHECK(after->base == before->base);
        CHECK(after->size == before->size);
        return;
    }

    REQUIRE(shng::memory::linux_proc_self_mem::write(code.address(), k_nop_ret).has_value());

    auto after = shng::detail::maps::find(code.address());
    REQUIRE(after.has_value());
    REQUIRE(after->prot == rx);
    REQUIRE(after->base == before->base);
    REQUIRE(after->size == before->size);
    REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()),
                        k_nop_ret.data(),
                        k_nop_ret.size()) == 0);
    code.as<void()>()();
}

TEST_CASE("proc_self_mem refuses a read-only page only where the kernel forbids forced writes",
          "[memory]") {
    using shng::memory::linux_proc_self_mem;
    linux_proc_self_mem::prepare();
    const bool forces = shng::test::kernel_forces_proc_mem_writes();
    CAPTURE(forces);
    constexpr std::array<std::uint8_t, 4> k_bytes {0x11, 0x22, 0x33, 0x44};
    constexpr std::array<std::uint8_t, 4> k_zero {};

    SECTION("read-only page") {
        auto mem = shng::os::allocate(page(), access::read);
        REQUIRE(mem.has_value());
        const auto r = linux_proc_self_mem::write(*mem, k_bytes);
        if (forces) {
            REQUIRE(r.has_value());
            CHECK(std::memcmp(reinterpret_cast<const void *>(*mem),
                              k_bytes.data(),
                              k_bytes.size()) == 0);
        } else {
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().code == shng::errc::not_supported);
            CHECK(r.error().os_code == EIO);
            CHECK(r.error().address == *mem);
            CHECK(std::memcmp(reinterpret_cast<const void *>(*mem), k_zero.data(), k_zero.size()) ==
                  0);
        }
        CHECK(prot_at(*mem) == access::read);
        shng::os::free(*mem, page());
    }
    SECTION("writable page") {
        auto mem = shng::os::allocate(page(), rw);
        REQUIRE(mem.has_value());
        REQUIRE(linux_proc_self_mem::write(*mem, k_bytes).has_value());
        CHECK(std::memcmp(reinterpret_cast<const void *>(*mem), k_bytes.data(), k_bytes.size()) ==
              0);
        CHECK(prot_at(*mem) == rw);
        shng::os::free(*mem, page());
    }
    SECTION("read-only shared page") {
        // A shared mapping is never copied on write, so no kernel forces a write to it.
        void *m = ::mmap(nullptr, page(), PROT_READ, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        REQUIRE(m != MAP_FAILED);
        const auto at = reinterpret_cast<std::uintptr_t>(m);
        const auto r  = linux_proc_self_mem::write(at, k_bytes);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_write);
        CHECK(r.error().os_code == EIO);
        CHECK(r.error().address == at);
        CHECK(std::memcmp(m, k_zero.data(), k_zero.size()) == 0);
        ::munmap(m, page());
    }
    SECTION("unmapped page") {
        auto mem = shng::os::allocate(page(), rw);
        REQUIRE(mem.has_value());
        shng::os::free(*mem, page());
        const auto r = linux_proc_self_mem::write(*mem, k_bytes);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().code == shng::errc::failed_to_write);
        CHECK(r.error().os_code == EIO);
        CHECK(r.error().address == *mem);
    }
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
    // Target one of our mappings whose line starts past the parser's first 4 KiB read, and whose
    // neighbours cannot merge with it, so base and size are exact.
    const auto       lines = parse_maps(read_proc_maps());
    const maps_line *target {};
    for (std::size_t i = 0; i < lines.size() && target == nullptr; ++i) {
        const auto &l    = lines[i];
        const bool  ours = std::ranges::find(maps, reinterpret_cast<void *>(l.start)) != maps.end();
        const bool  alone_before = i == 0 || lines[i - 1].end != l.start ||
                                   lines[i - 1].prot != l.prot;
        const bool  alone_after  = i + 1 == lines.size() || lines[i + 1].start != l.end ||
                                   lines[i + 1].prot != l.prot;
        if (l.offset > 4096 && ours && alone_before && alone_after) {
            target = &l;
        }
    }
    REQUIRE(target != nullptr);

    auto r = shng::detail::maps::find(target->start);
    REQUIRE(r.has_value());
    REQUIRE_FALSE(r->free);
    REQUIRE(r->base == target->start);
    REQUIRE(r->size == target->end - target->start);
    REQUIRE(r->prot == target->prot);

    auto q = shng::os::query(target->end - 1);
    REQUIRE(q.has_value());
    REQUIRE(q->base == target->start);
    REQUIRE(q->size == target->end - target->start);
    REQUIRE(q->prot == target->prot);

    for (void *m : maps) {
        ::munmap(m, page());
    }
}

TEST_CASE("arm64 max_address follows the highest mapping", "[os]") {
    constexpr std::uint64_t k4  = 0x1000;
    constexpr std::uint64_t k16 = 0x4000;
    constexpr std::uint64_t b39 = std::uint64_t {1} << 39;
    constexpr std::uint64_t b48 = std::uint64_t {1} << 48;
    // 39-bit kernel: the stack ends a little below 2^39.
    STATIC_REQUIRE(shng::detail::arm64_max_address(0x7FF7FFF000, k4) == b39 - k4);
    STATIC_REQUIRE(shng::detail::arm64_max_address(b39, k4) == b39 - k4);
    // 48-bit kernel, 16 KiB and 4 KiB pages.
    STATIC_REQUIRE(shng::detail::arm64_max_address(0xFFFFF7FFC000, k16) == b48 - k16);
    STATIC_REQUIRE(shng::detail::arm64_max_address(b48, k4) == b48 - k4);
    // 42-bit kernel, 64 KiB pages.
    constexpr std::uint64_t k64 = 0x10000;
    constexpr std::uint64_t b42 = std::uint64_t {1} << 42;
    STATIC_REQUIRE(shng::detail::arm64_max_address(b42 - (3 * k64), k64) == b42 - k64);
    // A mapping above 48 bits on a 52-bit kernel is capped.
    STATIC_REQUIRE(shng::detail::arm64_max_address(0xFFFFFFFFFF000, k4) == b48 - k4);
    // Nothing known.
    STATIC_REQUIRE(shng::detail::arm64_max_address(0, k4) == b48 - k4);

    const auto end = shng::detail::maps::highest_end();
    REQUIRE(end.has_value());
    CHECK(*end != 0);
#    ifdef SHNG_ARCH_ARM64
    CHECK(shng::os::info().max_address == shng::detail::arm64_max_address(*end, page()));
#    endif
}

TEST_CASE("rv64 max_address follows the highest mapping", "[os]") {
    constexpr std::uint64_t k4  = 0x1000;
    constexpr std::uint64_t b37 = std::uint64_t {1} << 37;
    constexpr std::uint64_t b38 = std::uint64_t {1} << 38;
    constexpr std::uint64_t b47 = std::uint64_t {1} << 47;
    // Sv39: the stack ends a little below 2^38.
    STATIC_REQUIRE(shng::detail::rv64_max_address(0x3F'FFFF'F000, k4) == b38 - k4);
    STATIC_REQUIRE(shng::detail::rv64_max_address(b38, k4) == b38 - k4);
    // Sv48.
    STATIC_REQUIRE(shng::detail::rv64_max_address(0x7FFF'FFFF'F000, k4) == b47 - k4);
    // Sv57 with a mapping above 47 bits, which needs a hint the library never passes: capped.
    STATIC_REQUIRE(shng::detail::rv64_max_address(0xFF'FFFF'FFFF'F000, k4) == b47 - k4);
    // An end just past a power of two rounds up to the next.
    STATIC_REQUIRE(shng::detail::rv64_max_address((b37 / 2) + k4, k4) == b37 - k4);
    // Nothing known: Sv39, the smallest user space.
    STATIC_REQUIRE(shng::detail::rv64_max_address(0, k4) == b38 - k4);

#    ifdef SHNG_ARCH_RV64
    const auto end = shng::detail::maps::highest_end();
    REQUIRE(end.has_value());
    CHECK(shng::os::info().max_address == shng::detail::rv64_max_address(*end, page()));
#    endif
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

TEMPLATE_TEST_CASE("prepare then protect and write succeed",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    TestType::prepare();

    auto code = shng::test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    auto token = TestType::protect(code.address(), page(), rx);
    REQUIRE(token.has_value());
    if (refuses_rx_write<TestType>()) {
        check_refused_write(code.address(), k_ret);
        return;
    }

    REQUIRE(TestType::write(code.address(), k_nop_ret).has_value());
    REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()),
                        k_nop_ret.data(),
                        k_nop_ret.size()) == 0);
    REQUIRE(prot_at(code.address()) == rx);
    code.as<void()>()();
}

TEST_CASE("proc_self_mem prepare opens the descriptor, also after fork", "[memory]") {
    shng::memory::linux_proc_self_mem::prepare();
    REQUIRE(mem_fds_of(::getpid()) >= 1);

    // The child inherits the parent's descriptor, which writes to the parent. prepare() in the
    // child must open one bound to the child itself.
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        const int before = mem_fds_of(::getpid());
        shng::memory::linux_proc_self_mem::prepare();
        const int after = mem_fds_of(::getpid());
        ::_exit(before == 0 && after == 1 ? 0 : 1);
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 0);
}

TEST_CASE("smaps parser finds the BTI guard and where it changes", "[memory][os]") {
    using shng::detail::maps::bti_guard;
    constexpr auto max = ~std::uintptr_t {0};
    // A header line longer than the parser's 4 KiB buffer, so an entry spans two reads.
    std::string text = smaps_entry(0x1000, 0x3000, " rd ex mr mw me bt");
    text.insert(text.find('\n'), std::string(5000, 'x'));
    text += smaps_entry(0x3000, 0x4000, " bt rd ex mr me");
    text += smaps_entry(0x4000, 0x5000, " rd ex mr me");
    text += smaps_entry(0x5000, 0x6000, " rd ex mr me");
    text += smaps_entry(0x7000, 0x8000, " rd ex mr me bt");
    text += smaps_entry(0x8000, 0x9000, " rd ex mr me btx");
    const temp_file                   file {text};
    const shng::detail::maps::sources from {.self = file.c_str(), .thread = nullptr};

    const auto at = [&](std::uintptr_t a) -> shng::detail::maps::guard_run {
        const auto r = bti_guard(a, from);
        REQUIRE(r.has_value());
        return *r;
    };
    // Touching guarded mappings form one run.
    CHECK(at(0x1800).guarded);
    CHECK(at(0x1800).end == 0x4000);
    CHECK(at(0x3000).end == 0x4000);
    CHECK_FALSE(at(0x4000).guarded);
    CHECK(at(0x4000).end == 0x6000);
    // The run stops at a gap even when the next mapping matches.
    CHECK(at(0x7000).guarded);
    CHECK(at(0x7000).end == 0x8000);
    // Only the whole token counts.
    CHECK_FALSE(at(0x8000).guarded);
    // Outside every mapping: unguarded and unbounded.
    CHECK_FALSE(at(0x6000).guarded);
    CHECK(at(0x6000).end == max);
    CHECK(at(0x9000).end == max);

    // A kernel without smaps (CONFIG_PROC_PAGE_MONITOR=n) reports nothing guarded.
    const shng::detail::maps::sources none {.self   = "/nonexistent/smaps",
                                            .thread = "/nonexistent/smaps"};
    const auto                        missing = bti_guard(0x1800, none);
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->guarded);
    CHECK(missing->end == max);
}

TEST_CASE("smaps parser tells private memory from shared, I/O, PFN-map and hugetlb mappings",
          "[memory][os]") {
    using shng::detail::maps::private_memory;
    std::string text = smaps_entry(0x1000, 0x2000, " rd ex mr mw me", "r-xp");
    // A header line longer than the parser's 4 KiB buffer, so an entry spans two reads.
    text.insert(text.find('\n'), std::string(5000, 'x'));
    text += smaps_entry(0x2000, 0x3000, " rd mr mw me sh", "r--s");
    text += smaps_entry(0x3000, 0x4000, " rd mr io pf", "r--p");
    text += smaps_entry(0x4000, 0x5000, " rd mr pf", "r--p");
    text += smaps_entry(0x5000, 0x6000, " rd mr ht", "r--p");
    text += smaps_entry(0x6000, 0x7000, " rd mr hti iox", "r--p");
    text += smaps_entry(0x7000, 0x8000, " rd io", "r--p");
    const temp_file                   file {text};
    const shng::detail::maps::sources from {.self = file.c_str(), .thread = nullptr};

    const auto at = [&](std::uintptr_t a) -> bool {
        const auto r = private_memory(a, from);
        REQUIRE(r.has_value());
        return *r;
    };
    CHECK(at(0x1800));
    CHECK_FALSE(at(0x2000));
    CHECK_FALSE(at(0x3000));
    CHECK_FALSE(at(0x4fff));
    CHECK_FALSE(at(0x5000));
    CHECK_FALSE(at(0x7000));
    // Only whole tokens count.
    CHECK(at(0x6000));
    // Outside every mapping.
    CHECK_FALSE(at(0x800));
    CHECK_FALSE(at(0x8000));

    // A kernel without smaps (CONFIG_PROC_PAGE_MONITOR=n) cannot tell, which is an error.
    const auto missing = private_memory(0x1800,
                                        shng::detail::maps::sources {.self   = "/nonexistent/smaps",
                                                                     .thread = nullptr});
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().code == shng::errc::failed_to_query);
    CHECK(missing.error().os_code == ENOENT);
}

TEST_CASE("maps falls back to thread-self only when self cannot be opened or reads empty",
          "[memory][os]") {
    using shng::detail::maps::find;
    using shng::detail::maps::sources;
    auto code = shng::test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    const temp_file empty {""};

    CHECK(find(code.address(), sources {.self = "/nonexistent/maps", .thread = "/proc/self/maps"})
              .has_value());
    CHECK(find(code.address(), sources {.self = empty.c_str(), .thread = "/proc/self/maps"})
              .has_value());
    // A read error after the file opened is reported, never retried on the other file: the
    // callback may already have seen part of the first.
    const auto dir = find(code.address(), sources {.self = "/", .thread = "/proc/self/maps"});
    REQUIRE_FALSE(dir.has_value());
    CHECK(dir.error().code == shng::errc::failed_to_query);
    CHECK(dir.error().os_code == EISDIR);
}

#    ifdef SHNG_ARCH_ARM64
namespace {
    constexpr int k_prot_bti = 0x10;

    // `bti c` accepts the indirect call the test makes; a guarded page raises SIGILL without it.
    constexpr std::array<std::uint8_t, 8> k_bti_ret {
        0x5F, 0x24, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};
    constexpr std::array<std::uint8_t, 12> k_bti_nop_ret {
        0x5F, 0x24, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6};

    /// Whether the VmFlags of the mapping holding `a` list `bt`, read independently of the
    /// library's parser.
    auto smaps_bt(std::uintptr_t a) -> bool {
        std::ifstream in("/proc/self/smaps");
        std::string   line;
        bool          inside = false;
        while (std::getline(in, line)) {
            // Entry headers start with the address range in lower-case hex; field names
            // start with an upper-case letter.
            const char c = line.empty() ? ' ' : line[0];
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
                char      *rest  = nullptr;
                const auto start = std::strtoull(line.c_str(), &rest, 16);
                const auto end   = std::strtoull(rest + 1, nullptr, 16);
                inside           = start <= a && a < end;
            } else if (inside && line.starts_with("VmFlags:")) {
                return (line + " ").find(" bt ") != std::string::npos;
            }
        }
        return false;
    }
} // namespace

TEMPLATE_TEST_CASE("protect, restore and write keep the BTI guard of a code page",
                   "[memory]",
                   SHNG_TEST_MEMORY_POLICIES) {
    auto code = shng::test::make_code(k_bti_ret);
    REQUIRE(code.address() != 0);
    if (::mprotect(reinterpret_cast<void *>(code.address()),
                   page(),
                   PROT_READ | PROT_EXEC | k_prot_bti) != 0) {
        SKIP("this kernel or CPU has no BTI");
    }
    if (!smaps_bt(code.address())) {
        FAIL("PROT_BTI is set, but /proc/self/smaps lists no bt flag for the page");
    }

    if (refuses_rx_write<TestType>()) {
        check_refused_write(code.address(), k_bti_ret);
    } else {
        REQUIRE(TestType::write(code.address(), k_bti_nop_ret).has_value());
        REQUIRE(std::memcmp(reinterpret_cast<const void *>(code.address()),
                            k_bti_nop_ret.data(),
                            k_bti_nop_ret.size()) == 0);
    }
    CHECK(smaps_bt(code.address()));
    CHECK(prot_at(code.address()) == rx);

    auto token = TestType::protect(code.address(), page(), rwx);
    REQUIRE(token.has_value());
    CHECK(smaps_bt(code.address()));
    TestType::restore(*token);
    CHECK(smaps_bt(code.address()));
    CHECK(prot_at(code.address()) == rx);
    code.as<void()>()();
}
#    endif

#endif
