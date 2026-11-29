#include <cstddef>
#include <cstdint>
#include <cstring>

#include <span>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/pointer_hook.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/observer.hpp>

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

TEST_CASE("misaligned slot is rejected", "[pointer]") {
    alignas(fn_t) unsigned char storage[2 * sizeof(fn_t)] {};
    auto h = pointer_hook<int(int)>::create(static_cast<void *>(&storage[1]), &times_ten);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
}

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
