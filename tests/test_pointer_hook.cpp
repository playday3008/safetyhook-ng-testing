#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <atomic>
#include <expected>
#include <initializer_list>
#include <span>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/detail/slot.hpp>
#include <shng/error.hpp>
#include <shng/os.hpp>
#include <shng/pointer_hook.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/observer.hpp>

#if defined(_MSC_VER)
#    define SHNG_TEST_NOINLINE __declspec(noinline)
#elif defined(__clang__)
#    define SHNG_TEST_NOINLINE [[gnu::noinline]]
#else
#    define SHNG_TEST_NOINLINE [[gnu::noipa]]
#endif

namespace {
    using namespace shng;

    using fn_t = int (*)(int);

    SHNG_TEST_NOINLINE auto add_one(int x) -> int {
        return x + 1;
    }

    SHNG_TEST_NOINLINE auto times_ten(int x) -> int {
        return x * 10;
    }

    SHNG_TEST_NOINLINE auto minus_five(int x) -> int {
        return x - 5;
    }

    fn_t g_callback = &add_one;

    using noexcept_fn_t = int (*)(int) noexcept;

    SHNG_TEST_NOINLINE auto add_one_noexcept(int x) noexcept -> int {
        return x + 1;
    }

    SHNG_TEST_NOINLINE auto times_ten_noexcept(int x) noexcept -> int {
        return x * 10;
    }

    noexcept_fn_t g_noexcept_callback = &add_one_noexcept;

    using variadic_fn_t = int (*)(int, ...);

    /// Sum of the `n` int arguments after `n`, plus `bias`.
    auto sum_ints(int bias, int n, va_list args) -> int {
        int sum = bias;
        for (int i = 0; i < n; ++i) {
            sum += va_arg(args, int);
        }
        return sum;
    }

    SHNG_TEST_NOINLINE auto sum(int n, ...) -> int {
        va_list args;
        va_start(args, n);
        const int out = sum_ints(0, n, args);
        va_end(args);
        return out;
    }

    SHNG_TEST_NOINLINE auto sum_plus_100(int n, ...) -> int {
        va_list args;
        va_start(args, n);
        const int out = sum_ints(100, n, args);
        va_end(args);
        return out;
    }

    variadic_fn_t g_variadic_callback = &sum;

    /// Reads `*slot` at call time, so the caller sees what the hook wrote.
    template<class Fn>
    SHNG_TEST_NOINLINE auto load_slot(Fn *slot) -> Fn {
        Fn *volatile p = slot;
        return *p;
    }

    /// Loads the slot at call time, so the call sees what the hook wrote.
    SHNG_TEST_NOINLINE auto call_through(fn_t *slot, int x) -> int {
        fn_t *volatile p = slot;
        return (*p)(x);
    }

    auto word_bytes(fn_t fn) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(sizeof(fn));
        std::memcpy(out.data(), static_cast<const void *>(&fn), sizeof(fn));
        return out;
    }

    auto to_vector(std::span<const std::uint8_t> s) -> std::vector<std::uint8_t> {
        return {s.begin(), s.end()};
    }

    struct recording_observer {
        static inline int                       patches {};
        static inline int                       unpatches {};
        static inline patch_kind                kind {};
        static inline std::uintptr_t            address {};
        static inline std::vector<std::uint8_t> original;
        static inline std::vector<std::uint8_t> replacement;
        static inline std::vector<std::uint8_t> restored;

        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> before,
                             std::span<const std::uint8_t> after,
                             patch_kind                    k) {
            ++patches;
            kind        = k;
            address     = a;
            original    = to_vector(before);
            replacement = to_vector(after);
        }

        static void
            on_unpatch(std::uintptr_t a, std::span<const std::uint8_t> bytes, patch_kind k) {
            ++unpatches;
            kind     = k;
            address  = a;
            restored = to_vector(bytes);
        }
    };

    auto prot_at(std::uintptr_t address) -> os::access {
        auto r = os::query(address);
        REQUIRE(r.has_value());
        return r->prot;
    }
} // namespace

TEST_CASE("pointer hook swaps a function pointer variable", "[pointer]") {
    g_callback = &add_one;
    auto h     = pointer_hook<int(int)>::create(&g_callback, &times_ten);
    REQUIRE(h.has_value());
    CHECK(h->enabled());
    CHECK(h->slot() == reinterpret_cast<std::uintptr_t>(&g_callback));
    CHECK(call_through(&g_callback, 4) == 40);
    CHECK(h->original() == &add_one);
    CHECK(h->original()(4) == 5);

    REQUIRE(h->disable().has_value());
    CHECK_FALSE(h->enabled());
    CHECK(call_through(&g_callback, 4) == 5);
    CHECK(h->disable().error().code == errc::not_enabled);
    REQUIRE(h->enable().has_value());
    CHECK(h->enable().error().code == errc::already_enabled);
    CHECK(call_through(&g_callback, 4) == 40);

    h->reset();
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(g_callback == &add_one);
    CHECK(call_through(&g_callback, 4) == 5);
}

TEST_CASE("pointer hook start_disabled leaves the slot alone", "[pointer]") {
    g_callback = &add_one;
    auto h     = pointer_hook<int(int)>::create(static_cast<void *>(&g_callback),
                                                &times_ten,
                                                options {.start_disabled = true});
    REQUIRE(h.has_value());
    CHECK_FALSE(h->enabled());
    CHECK(g_callback == &add_one);
    REQUIRE(h->enable().has_value());
    CHECK(g_callback == &times_ten);
}

TEST_CASE("read-only slot installs and keeps protection", "[pointer]") {
    const std::size_t page = os::info().page_size;
    auto              base = os::allocate(page, os::access::read | os::access::write);
    REQUIRE(base.has_value());
    auto *slot = reinterpret_cast<fn_t *>(*base);
    *slot      = &add_one;
    REQUIRE(default_policies::memory::protect(*base, page, os::access::read).has_value());
    REQUIRE(prot_at(*base) == os::access::read);

    auto h = pointer_hook<int(int)>::create(slot, &times_ten);
    REQUIRE(h.has_value());
    CHECK(call_through(slot, 3) == 30);
    CHECK(prot_at(*base) == os::access::read);

    h->reset();
    CHECK(call_through(slot, 3) == 4);
    CHECK(prot_at(*base) == os::access::read);
    os::free(*base, page);
}

TEST_CASE("two threads hooking slots on one read-only page keep it read-only", "[pointer]") {
    const std::size_t page = os::info().page_size;
    auto              base = os::allocate(page, os::access::read | os::access::write);
    REQUIRE(base.has_value());
    // Different cache lines of one page, so only the page protection is shared.
    auto *first  = reinterpret_cast<fn_t *>(*base);
    auto *second = reinterpret_cast<fn_t *>(*base + 128);
    *first       = &add_one;
    *second      = &add_one;
    REQUIRE(default_policies::memory::protect(*base, page, os::access::read).has_value());

    constexpr int    k_rounds = 2000;
    std::atomic<int> ready {0};
    std::atomic<int> failures {0};
    auto             hammer = [&](fn_t *slot, fn_t destination) -> void {
        ready.fetch_add(1);
        while (ready.load() < 2) {
            std::this_thread::yield();
        }
        for (int i = 0; i < k_rounds; ++i) {
            auto h = pointer_hook<int(int)>::create(slot, destination);
            if (!h || *slot != destination) {
                failures.fetch_add(1);
                continue;
            }
            h->reset();
            if (*slot != &add_one) {
                failures.fetch_add(1);
            }
        }
    };
    std::thread a {hammer, first, &times_ten};
    std::thread b {hammer, second, &minus_five};
    a.join();
    b.join();

    CHECK(failures.load() == 0);
    CHECK(prot_at(*base) == os::access::read);
    CHECK(*first == &add_one);
    CHECK(*second == &add_one);
    os::free(*base, page);
}

TEST_CASE("reset leaves a slot another hook replaced", "[pointer]") {
    g_callback = &add_one;
    auto a     = pointer_hook<int(int)>::create(&g_callback, &times_ten);
    REQUIRE(a.has_value());
    auto b = pointer_hook<int(int)>::create(&g_callback, &minus_five);
    REQUIRE(b.has_value());
    CHECK(b->original() == &times_ten);

    a->reset();
    CHECK(g_callback == &minus_five);
    CHECK(call_through(&g_callback, 20) == 15);

    // B restores what it replaced, which is A's destination: stacked slot hooks are meant to be
    // removed in reverse order.
    b->reset();
    CHECK(g_callback == &times_ten);

    g_callback = &add_one;
    auto c     = pointer_hook<int(int)>::create(&g_callback, &times_ten);
    REQUIRE(c.has_value());
    auto d = pointer_hook<int(int)>::create(&g_callback, &minus_five);
    REQUIRE(d.has_value());
    d->reset();
    CHECK(g_callback == &times_ten);
    c->reset();
    CHECK(g_callback == &add_one);
}

TEST_CASE("pointer hook takes noexcept and variadic signatures", "[pointer]") {
    g_noexcept_callback = &add_one_noexcept;
    auto nx = pointer_hook<int(int) noexcept>::create(&g_noexcept_callback, &times_ten_noexcept);
    REQUIRE(nx.has_value());
    static_assert(std::is_same_v<decltype(nx->original()), noexcept_fn_t>);
    CHECK(load_slot(&g_noexcept_callback)(4) == 40);
    CHECK(nx->original()(4) == 5);
    nx->reset();
    CHECK(g_noexcept_callback == &add_one_noexcept);

    g_variadic_callback = &sum;
    auto va             = pointer_hook<int(int, ...)>::create(&g_variadic_callback, &sum_plus_100);
    REQUIRE(va.has_value());
    static_assert(std::is_same_v<decltype(va->original()), variadic_fn_t>);
    CHECK(load_slot(&g_variadic_callback)(3, 1, 2, 3) == 106);
    CHECK(va->original()(2, 5, 6) == 11);
    va->reset();
    CHECK(g_variadic_callback == &sum);
}

TEST_CASE("misaligned slot is rejected", "[pointer]") {
    alignas(fn_t) unsigned char storage[2 * sizeof(fn_t)] {};
    auto h = pointer_hook<int(int)>::create(static_cast<void *>(&storage[1]), &times_ten);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
}

TEST_CASE("unmapped slot is rejected", "[pointer]") {
    const std::size_t page = os::info().page_size;
    auto              base = os::allocate(page, os::access::read | os::access::write);
    REQUIRE(base.has_value());
    os::free(*base, page);
    auto h = pointer_hook<int(int)>::create(reinterpret_cast<void *>(*base), &times_ten);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
}

TEST_CASE("no-access slot is rejected and left alone", "[pointer]") {
    const std::size_t page = os::info().page_size;
    auto              base = os::allocate(page, os::access::read | os::access::write);
    REQUIRE(base.has_value());
    auto *slot = reinterpret_cast<fn_t *>(*base);
    *slot      = &add_one;
    REQUIRE(default_policies::memory::protect(*base, page, os::access::none).has_value());
    auto h = pointer_hook<int(int)>::create(slot, &times_ten);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
    CHECK(prot_at(*base) == os::access::none);
    REQUIRE(default_policies::memory::protect(*base, page, os::access::read).has_value());
    CHECK(*slot == &add_one);
    os::free(*base, page);
}

TEST_CASE("slot_cas32 swaps one 4-byte word", "[pointer]") {
    auto protect = [](std::uintptr_t address,
                      std::size_t    size,
                      os::access     prot) -> std::expected<memory::restore_token, error> {
        return default_policies::memory::protect(address, size, prot);
    };
    auto restore = [](const memory::restore_token &token) -> void {
        default_policies::memory::restore(token);
    };
    const detail::slot_io io {.protect           = protect,
                              .restore           = restore,
                              .lock_timeout_ms   = 1000,
                              .freeze_timeout_ms = 1000};

    // Word 1 is 4-byte aligned but, on x64, not pointer aligned.
    alignas(8) std::uint32_t words[3] {0x11111111U, 0x22222222U, 0x33333333U};
    const auto               slot = reinterpret_cast<std::uintptr_t>(&words[1]);

    auto swapped = detail::slot_cas32(slot, 0x22222222U, 0xAABBCCDDU, io);
    REQUIRE(swapped.has_value());
    CHECK(*swapped);
    CHECK(words[0] == 0x11111111U);
    CHECK(words[1] == 0xAABBCCDDU);
    CHECK(words[2] == 0x33333333U);

    auto stale = detail::slot_cas32(slot, 0x22222222U, 0x44444444U, io);
    REQUIRE(stale.has_value());
    CHECK_FALSE(*stale);
    CHECK(words[1] == 0xAABBCCDDU);

    // Bytes 2..5 of the run hold 0x3333AABB, so a misaligned compare against 0 misses.
    auto misaligned = detail::slot_cas32(slot + 2, 0U, 1U, io);
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || \
    (defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64))
    REQUIRE(misaligned.has_value());
    CHECK_FALSE(*misaligned);
#else
    REQUIRE_FALSE(misaligned.has_value());
    CHECK(misaligned.error().code == errc::invalid_argument);
#endif
    CHECK(words[1] == 0xAABBCCDDU);
    CHECK(words[2] == 0x33333333U);
}

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || \
    (defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64))
// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("slot_load and slot_cas32 take a misaligned word on a read-only page", "[pointer]") {
    auto protect = [](std::uintptr_t address,
                      std::size_t    size,
                      os::access     prot) -> std::expected<memory::restore_token, error> {
        return default_policies::memory::protect(address, size, prot);
    };
    auto restore = [](const memory::restore_token &token) -> void {
        default_policies::memory::restore(token);
    };
    const detail::slot_io io {.protect           = protect,
                              .restore           = restore,
                              .lock_timeout_ms   = 1000,
                              .freeze_timeout_ms = 1000};

    const std::size_t page = os::info().page_size;
    auto              base = os::allocate(page, os::access::read | os::access::write);
    REQUIRE(base.has_value());

    // Offset 1 stays inside the first 64-byte line; offset 62 covers bytes 62..65, so it
    // crosses into the second line (a split lock for the exchange).
    for (const std::size_t offset : {std::size_t {1}, std::size_t {62}}) {
        INFO("offset " << offset);
        REQUIRE(default_policies::memory::protect(*base, page, os::access::read | os::access::write)
                    .has_value());
        std::memset(reinterpret_cast<void *>(*base), 0xEE, 128);
        const std::uintptr_t word     = *base + offset;
        const std::uint32_t  original = 0x1234'5678U;
        std::memcpy(reinterpret_cast<void *>(word), &original, sizeof(original));
        REQUIRE(default_policies::memory::protect(*base, page, os::access::read).has_value());

        CHECK(detail::slot_load(word, sizeof(std::uint32_t)) == original);
        auto swapped = detail::slot_cas32(word, original, 0xA1B2'C3D4U, io);
        REQUIRE(swapped.has_value());
        CHECK(*swapped);
        CHECK(detail::slot_load(word, sizeof(std::uint32_t)) == 0xA1B2'C3D4U);
        auto stale = detail::slot_cas32(word, original, 0x5555'5555U, io);
        REQUIRE(stale.has_value());
        CHECK_FALSE(*stale);

        std::uint32_t now = 0;
        std::memcpy(&now, reinterpret_cast<const void *>(word), sizeof(now));
        CHECK(now == 0xA1B2'C3D4U);
        CHECK(*reinterpret_cast<const std::uint8_t *>(word - 1) == 0xEE);
        CHECK(*reinterpret_cast<const std::uint8_t *>(word + 4) == 0xEE);
        CHECK(prot_at(word) == os::access::read);
    }

    // Pointer-sized slots still need natural alignment, including on x86.
    auto pointer = detail::slot_cas(*base + 2, 0U, 1U, io);
    REQUIRE_FALSE(pointer.has_value());
    CHECK(pointer.error().code == errc::invalid_argument);

    os::free(*base, page);
}
#endif

TEST_CASE("null slot or destination is rejected", "[pointer]") {
    g_callback   = &add_one;
    auto no_slot = pointer_hook<int(int)>::create(static_cast<fn_t *>(nullptr), &times_ten);
    REQUIRE_FALSE(no_slot.has_value());
    CHECK(no_slot.error().code == errc::invalid_argument);
    auto no_dest = pointer_hook<int(int)>::create(&g_callback, nullptr);
    REQUIRE_FALSE(no_dest.has_value());
    CHECK(no_dest.error().code == errc::invalid_argument);
    CHECK(g_callback == &add_one);
}

TEST_CASE("observer sees pointer_slot", "[pointer]") {
    using hook_t = pointer_hook<int(int), with_observer<default_policies, recording_observer>>;
    g_callback   = &add_one;
    recording_observer::patches   = 0;
    recording_observer::unpatches = 0;
    auto h                        = hook_t::create(&g_callback, &times_ten);
    REQUIRE(h.has_value());
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::kind == patch_kind::pointer_slot);
    CHECK(recording_observer::address == reinterpret_cast<std::uintptr_t>(&g_callback));
    CHECK(recording_observer::original == word_bytes(&add_one));
    CHECK(recording_observer::replacement == word_bytes(&times_ten));
    h->reset();
    CHECK(recording_observer::unpatches == 1);
    CHECK(recording_observer::kind == patch_kind::pointer_slot);
    CHECK(recording_observer::restored == word_bytes(&add_one));
}

TEST_CASE("move transfers a pointer hook", "[pointer]") {
    g_callback = &add_one;
    pointer_hook<int(int)> outer;
    {
        auto h = pointer_hook<int(int)>::create(&g_callback, &times_ten);
        REQUIRE(h.has_value());
        outer = std::move(*h);
        CHECK_FALSE(static_cast<bool>(*h));
    }
    CHECK(g_callback == &times_ten);
    CHECK(static_cast<bool>(outer));
    outer.reset();
    CHECK(g_callback == &add_one);
}
