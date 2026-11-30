#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/batch.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

#include "support/code_buffer.hpp"
#include "support/counting_threads.hpp"
#include "support/sample_code.hpp"

namespace {
    using namespace shng;
    using test::counting_threads;
    using test::k_ret43;

// ARM32 cannot create hooks until the inline hook engine lands; the helpers below serve those.
#ifndef SHNG_ARCH_ARM32
    auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(size);
        std::memcpy(out.data(), reinterpret_cast<const void *>(address), size);
        return out;
    }

    auto original_code() -> std::vector<std::uint8_t> {
        return {k_ret43.begin(), k_ret43.end()};
    }

    template<class Hook>
    auto entry(const Hook &h) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(h.original());
    }

    /// Where the relocated copy of the first stolen instruction starts: after the `BTI jc` that
    /// begins original() on ARM64.
    template<class Hook>
    auto first_copy(const Hook &h) -> std::uintptr_t {
#    ifdef SHNG_ARCH_ARM64
        return entry(h) + 4;
#    else
        return entry(h);
#    endif
    }

    auto seven() -> int {
        return 7;
    }

    auto seven_of(int /*x*/) -> int {
        return 7;
    }

    /// The default memory policy, except that writes to `fail_at` fail.
    struct failing_memory : default_policies::memory {
        static inline std::uintptr_t fail_at = 0;

        static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
            if (address == fail_at) {
                return make_error(errc::failed_to_write, address);
            }
            return default_policies::memory::write(address, bytes);
        }
    };
#endif // SHNG_ARCH_ARM32

    struct counting_observer {
        static inline int patches   = 0;
        static inline int unpatches = 0;

        static void on_patch(std::uintptr_t /*address*/,
                             std::span<const std::uint8_t> /*original*/,
                             std::span<const std::uint8_t> /*replacement*/,
                             patch_kind /*kind*/) {
            ++patches;
        }
        static void on_unpatch(std::uintptr_t /*address*/,
                               std::span<const std::uint8_t> /*restored*/,
                               patch_kind /*kind*/) {
            ++unpatches;
        }
    };

    using counted =
        with_observer<with_threads<default_policies, counting_threads>, counting_observer>;
#ifndef SHNG_ARCH_ARM32
    using failing = with_memory<counted, failing_memory>;

    constexpr options k_disabled {.start_disabled = true};
#endif // SHNG_ARCH_ARM32

    void reset_counters() {
        counting_threads::calls      = 0;
        counting_observer::patches   = 0;
        counting_observer::unpatches = 0;
    }
} // namespace

#ifndef SHNG_ARCH_ARM32
TEST_CASE("batch enables all with one freeze", "[batch]") {
    using hook_t  = inline_hook<int(), counted>;
    using hook1_t = inline_hook<int(int), counted>;
    auto c0       = test::make_code(k_ret43);
    auto c1       = test::make_code(k_ret43);
    auto c2       = test::make_code(k_ret43);
    REQUIRE(c0.address() != 0);
    REQUIRE(c1.address() != 0);
    REQUIRE(c2.address() != 0);
    reset_counters();
    auto h0 = hook_t::create(c0.as<int()>(), &seven, k_disabled);
    auto h1 = hook_t::create(c1.as<int()>(), &seven, k_disabled);
    auto h2 = hook1_t::create(c2.as<int(int)>(), &seven_of, k_disabled);
    REQUIRE(h0.has_value());
    REQUIRE(h1.has_value());
    REQUIRE(h2.has_value());
    CHECK(counting_threads::calls == 0);

    batch<counted> b;
    b.add(*h0);
    b.add(*h1);
    b.add(*h2);
    REQUIRE(b.enable().has_value());
    CHECK(counting_threads::calls == 1);
    CHECK(counting_observer::patches == 3);
    CHECK(h0->enabled());
    CHECK(h1->enabled());
    CHECK(h2->enabled());
    CHECK(c0.as<int()>()() == 7);
    CHECK(c1.as<int()>()() == 7);
    CHECK(c2.as<int(int)>()(1) == 7);
    // The maps of every hook go into the one freeze.
    CHECK(counting_threads::has_map(c0.address(), first_copy(*h0)));
    CHECK(counting_threads::has_map(c2.address(), first_copy(*h2)));

    CHECK(b.enable().error().code == errc::already_enabled);
    CHECK(counting_threads::calls == 1);

    REQUIRE(b.disable().has_value());
    CHECK(counting_threads::calls == 2);
    CHECK(counting_observer::unpatches == 3);
    CHECK_FALSE(h0->enabled());
    CHECK_FALSE(h1->enabled());
    CHECK_FALSE(h2->enabled());
    CHECK(bytes_at(c0.address(), k_ret43.size()) == original_code());
    CHECK(bytes_at(c1.address(), k_ret43.size()) == original_code());
    CHECK(bytes_at(c2.address(), k_ret43.size()) == original_code());
    CHECK(counting_threads::has_map(entry(*h0), c0.address()));
    CHECK(b.disable().error().code == errc::not_enabled);
}

TEST_CASE("batch rolls back on failure", "[batch]") {
    using hook_t = inline_hook<int(), failing>;
    auto c0      = test::make_code(k_ret43);
    auto c1      = test::make_code(k_ret43);
    auto c2      = test::make_code(k_ret43);
    REQUIRE(c0.address() != 0);
    REQUIRE(c1.address() != 0);
    REQUIRE(c2.address() != 0);
    auto h0 = hook_t::create(c0.as<int()>(), &seven, k_disabled);
    auto h1 = hook_t::create(c1.as<int()>(), &seven, k_disabled);
    auto h2 = hook_t::create(c2.as<int()>(), &seven, k_disabled);
    REQUIRE(h0.has_value());
    REQUIRE(h1.has_value());
    REQUIRE(h2.has_value());
    reset_counters();

    batch<failing> b;
    b.add(*h0);
    b.add(*h1);
    b.add(*h2);
    failing_memory::fail_at = c2.address();
    const auto r            = b.enable();
    failing_memory::fail_at = 0;
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == errc::failed_to_write);
    CHECK(r.error().address == c2.address());
    CHECK(counting_threads::calls == 1);
    CHECK(counting_observer::patches == 0);
    CHECK_FALSE(h0->enabled());
    CHECK_FALSE(h1->enabled());
    CHECK_FALSE(h2->enabled());
    CHECK(bytes_at(c0.address(), k_ret43.size()) == original_code());
    CHECK(bytes_at(c1.address(), k_ret43.size()) == original_code());
    CHECK(bytes_at(c2.address(), k_ret43.size()) == original_code());

    REQUIRE(b.enable().has_value());
    CHECK(c0.as<int()>()() == 7);
    CHECK(c2.as<int()>()() == 7);

    // A failed disable puts the patches already removed back in place.
    failing_memory::fail_at = c1.address();
    const auto d            = b.disable();
    failing_memory::fail_at = 0;
    REQUIRE_FALSE(d.has_value());
    CHECK(counting_observer::unpatches == 0);
    CHECK(h0->enabled());
    CHECK(h1->enabled());
    CHECK(h2->enabled());
    CHECK(c0.as<int()>()() == 7);
    CHECK(c1.as<int()>()() == 7);
}

#endif // SHNG_ARCH_ARM32

TEST_CASE("empty batch does not freeze", "[batch]") {
    reset_counters();
    batch<counted> b;
    CHECK(b.enable().has_value());
    CHECK(b.disable().has_value());
    CHECK(counting_threads::calls == 0);
}

TEST_CASE("freeze lock is recursive for the owner", "[batch]") {
    using namespace std::chrono_literals;
    detail::freeze_lock_acquire();
    detail::freeze_lock_acquire();

    std::atomic<bool> taken {false};
    std::thread       other([&] {
        detail::freeze_lock_acquire();
        taken.store(true);
        detail::freeze_lock_release();
    });
    std::this_thread::sleep_for(50ms);
    CHECK_FALSE(taken.load());
    detail::freeze_lock_release();
    std::this_thread::sleep_for(50ms);
    CHECK_FALSE(taken.load());
    detail::freeze_lock_release();
    other.join();
    CHECK(taken.load());

    // Free again: this thread takes it without waiting.
    detail::freeze_lock_acquire();
    detail::freeze_lock_release();
}
