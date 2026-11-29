#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/call_site_hook.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/observer.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "support/code_buffer.hpp"

namespace {
    using namespace shng;

    using fn_t = int (*)();

    enum class event : std::uint8_t { allocate, free, freeze, thaw };

    auto to_vector(std::span<const std::uint8_t> s) -> std::vector<std::uint8_t> {
        return {s.begin(), s.end()};
    }

    auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(size);
        std::memcpy(out.data(), reinterpret_cast<const void *>(address), size);
        return out;
    }

    /// What the policies below saw, in order.
    struct record {
        static inline std::vector<event>                        events;
        static inline std::vector<std::vector<threads::ip_map>> maps;
        static inline alloc::allocation                         last_alloc {};
        static inline int                                       patches {};
        static inline int                                       unpatches {};
        static inline patch_kind                                kind {};
        static inline std::uintptr_t                            address {};
        static inline std::vector<std::uint8_t>                 original;
        static inline std::vector<std::uint8_t>                 replacement;
        static inline std::vector<std::uint8_t>                 restored;

        static void clear() {
            events.clear();
            maps.clear();
            last_alloc = {};
            patches    = 0;
            unpatches  = 0;
            kind       = {};
            address    = 0;
            original.clear();
            replacement.clear();
            restored.clear();
        }
    };

    /// Freezes nothing; logs each run_frozen and its maps.
    struct logging_threads {
        template<memory::memory_policy M>
        static auto run_frozen(std::span<const threads::ip_map>                   m,
                               detail::function_ref<std::expected<void, error>()> fn,
                               const options & /*opts*/) -> std::expected<void, error> {
            record::events.push_back(event::freeze);
            record::maps.emplace_back(m.begin(), m.end());
            auto r = fn();
            record::events.push_back(event::thaw);
            return r;
        }
    };

    /// alloc::nearby, logging every allocate and free.
    struct logging_alloc {
        static auto allocate(std::size_t size, alloc::near_range range, const options &o)
            -> std::expected<alloc::allocation, error> {
            auto a = alloc::nearby::allocate(size, range, o);
            if (a) {
                record::events.push_back(event::allocate);
                record::last_alloc = *a;
            }
            return a;
        }
        static void free(const alloc::allocation &a) {
            record::events.push_back(event::free);
            alloc::nearby::free(a);
        }
    };

    struct recording_observer {
        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> before,
                             std::span<const std::uint8_t> after,
                             patch_kind                    k) {
            ++record::patches;
            record::kind        = k;
            record::address     = a;
            record::original    = to_vector(before);
            record::replacement = to_vector(after);
        }
        static void
            on_unpatch(std::uintptr_t a, std::span<const std::uint8_t> restored, patch_kind k) {
            ++record::unpatches;
            record::kind     = k;
            record::address  = a;
            record::restored = to_vector(restored);
        }
    };

    using test_policies =
        with_observer<with_alloc<with_threads<default_policies, logging_threads>, logging_alloc>,
                      recording_observer>;

    using hook_t = call_site_hook<int(), test_policies>;

    /// `mov eax, 1; ret`, `mov eax, 2; ret` and `mov eax, 3; ret`, placed after the caller in
    /// every buffer.
    constexpr std::size_t                 k_f_off = 16;
    constexpr std::size_t                 k_g_off = 24;
    constexpr std::size_t                 k_h_off = 32;
    constexpr std::array<std::uint8_t, 6> k_ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret2 {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret3 {0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3};

    // The caller keeps the stack aligned across its call, as the ABI expects at f's entry.
#ifdef SHNG_ARCH_X64
    constexpr std::array<std::uint8_t, 4> k_prologue {0x48, 0x83, 0xEC, 0x08}; // sub rsp, 8
    constexpr std::array<std::uint8_t, 4> k_epilogue {0x48, 0x83, 0xC4, 0x08}; // add rsp, 8
#else
    constexpr std::array<std::uint8_t, 3> k_prologue {0x83, 0xEC, 0x0C}; // sub esp, 12
    constexpr std::array<std::uint8_t, 3> k_epilogue {0x83, 0xC4, 0x0C}; // add esp, 12
#endif

    /// Code buffer whose entry runs `opcode rel32` at `site_off` to f, followed by `tail`.
    auto make_branch(std::uint8_t                  opcode,
                     std::span<const std::uint8_t> head,
                     std::span<const std::uint8_t> tail) -> test::code_buffer {
        std::vector<std::uint8_t> code(40, 0xCC);
        std::ranges::copy(head, code.begin());
        const std::size_t site = head.size();
        code[site]             = opcode;
        const auto rel         = static_cast<std::int32_t>(static_cast<std::ptrdiff_t>(k_f_off) -
                                                           static_cast<std::ptrdiff_t>(site + 5));
        std::memcpy(&code[site + 1], &rel, sizeof(rel));
        std::ranges::copy(tail, code.begin() + static_cast<std::ptrdiff_t>(site + 5));
        std::ranges::copy(k_ret1, code.begin() + k_f_off);
        std::ranges::copy(k_ret2, code.begin() + k_g_off);
        std::ranges::copy(k_ret3, code.begin() + k_h_off);
        return test::make_code(code);
    }

    /// `sub sp; call f; add sp; ret`, with the call at prologue size.
    auto make_call() -> test::code_buffer {
        std::vector<std::uint8_t> tail(k_epilogue.begin(), k_epilogue.end());
        tail.push_back(0xC3);
        return make_branch(0xE8, k_prologue, tail);
    }

    /// `jmp f` at offset 0.
    auto make_jmp() -> test::code_buffer {
        return make_branch(0xE9, {}, {});
    }

    /// True if `maps` holds exactly the given entries, in any order.
    auto maps_are(const std::vector<threads::ip_map> &maps, std::vector<threads::ip_map> want)
        -> bool {
        const auto same = [](const threads::ip_map &l, const threads::ip_map &r) -> bool {
            return l.from == r.from && l.to == r.to;
        };
        return maps.size() == want.size() &&
               std::ranges::all_of(want, [&](const threads::ip_map &w) -> bool {
                   return std::ranges::any_of(maps, [&](const auto &m) { return same(m, w); });
               });
    }

    auto at(const test::code_buffer &b, std::size_t off) -> fn_t {
        return reinterpret_cast<fn_t>(b.address() + off);
    }

    auto return_seven_noexcept() noexcept -> int {
        return 7;
    }

    /// Never reads its variadic arguments, so the branch at the site needs to pass none.
    auto return_eight_variadic(...) -> int {
        return 8;
    }

#ifdef SHNG_ARCH_X64
    auto frees() -> std::ptrdiff_t {
        return std::ranges::count(record::events, event::free);
    }

    /// One RWX page 3 GiB or more from `near`, scanning up and then down in 16 MiB steps, holding
    /// `mov eax, 2; ret`; 0 if none could be mapped.
    auto map_far(std::uintptr_t near) -> std::uintptr_t {
        const auto    &info = os::info();
        const auto     rwx  = os::access::read | os::access::write | os::access::execute;
        constexpr auto gib3 = std::uintptr_t {3} << 30;
        constexpr auto step = std::uintptr_t {16} << 20;
        const auto     gran = info.allocation_granularity;
        std::uintptr_t far  = 0;
        for (std::uintptr_t n = 0; far == 0 && n < 64; ++n) {
            const std::uintptr_t up   = (near + gib3 + n * step) / gran * gran;
            const std::uintptr_t down = (near - gib3 - n * step) / gran * gran;
            for (const std::uintptr_t want : {up, down}) {
                if (far == 0 && want >= info.min_address &&
                    want + info.page_size <= info.max_address) {
                    if (const auto got = os::allocate_at(want, info.page_size, rwx)) {
                        far = *got;
                    }
                }
            }
        }
        if (far != 0) {
            std::memcpy(reinterpret_cast<void *>(far), k_ret2.data(), k_ret2.size());
            os::flush_icache(far, k_ret2.size());
        }
        return far;
    }
#endif
} // namespace

TEST_CASE("call rel32 redirect") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry  = buf.as<int()>();
    const auto f      = at(buf, k_f_off);
    const auto g      = at(buf, k_g_off);
    const auto site   = buf.address() + k_prologue.size();
    const auto before = bytes_at(site, 5);
    REQUIRE(entry() == 1);

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), g);
    REQUIRE(hook.has_value());
    CHECK(entry() == 2);
    CHECK(hook->original() == f);
    CHECK(hook->original()() == 1);
    CHECK(hook->destination() == g);
    CHECK(hook->site() == site);
    CHECK(hook->enabled());
    CHECK(static_cast<bool>(*hook));

    // In reach: no thunk, one freeze mapping the site to itself (so trap policies cover its
    // page), the 4 displacement bytes reported.
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}}));
    CHECK(record::patches == 1);
    CHECK(record::kind == patch_kind::call_site);
    CHECK(record::address == site + 1);
    CHECK(record::original == std::vector(before.begin() + 1, before.end()));
    CHECK(record::replacement == bytes_at(site + 1, 4));

    hook->reset();
    CHECK_FALSE(static_cast<bool>(*hook));
    CHECK(entry() == 1);
    CHECK(bytes_at(site, 5) == before);
    CHECK(record::unpatches == 1);
    CHECK(record::restored == std::vector(before.begin() + 1, before.end()));
    CHECK(record::events == std::vector {event::freeze, event::thaw, event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 2);
    CHECK(maps_are(record::maps[1], {{.from = site, .to = site}}));
}

TEST_CASE("jmp rel32 redirect") {
    auto buf = make_jmp();
    REQUIRE(buf.address() != 0);
    const auto entry  = buf.as<int()>();
    const auto f      = at(buf, k_f_off);
    const auto g      = at(buf, k_g_off);
    const auto before = bytes_at(buf.address(), 5);
    REQUIRE(entry() == 1);

    record::clear();
    auto hook = hook_t::create(buf.as<void>(), g, options {.start_disabled = true});
    REQUIRE(hook.has_value());
    CHECK_FALSE(hook->enabled());
    CHECK(record::events.empty());
    CHECK(entry() == 1);
    CHECK(hook->original() == f);

    REQUIRE(hook->enable().has_value());
    CHECK(entry() == 2);
    CHECK(hook->enable().error().code == errc::already_enabled);
    REQUIRE(hook->disable().has_value());
    CHECK(entry() == 1);
    CHECK(hook->disable().error().code == errc::not_enabled);
    REQUIRE(hook->enable().has_value());
    CHECK(entry() == 2);

    hook_t moved = std::move(*hook);
    CHECK_FALSE(static_cast<bool>(*hook));
    CHECK(moved.enabled());
    moved.reset();
    CHECK(entry() == 1);
    CHECK(bytes_at(buf.address(), 5) == before);
}

#ifdef SHNG_ARCH_X64
TEST_CASE("far destination uses a thunk") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry = buf.as<int()>();
    const auto f     = at(buf, k_f_off);
    const auto site  = buf.address() + k_prologue.size();
    const auto far   = map_far(buf.address());
    if (far == 0) {
        SKIP("no page could be mapped 3 GiB or more from the call site");
    }
    const auto g = reinterpret_cast<fn_t>(far);

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), g);
    REQUIRE(hook.has_value());
    CHECK(entry() == 2);
    CHECK(hook->original() == f);
    CHECK(record::events == std::vector {event::allocate, event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}}));

    // The displacement lands on the thunk, an absolute jump to g.
    std::int32_t disp {};
    std::memcpy(&disp, reinterpret_cast<const void *>(site + 1), sizeof(disp));
    const std::uintptr_t thunk = site + 5 + static_cast<std::uintptr_t>(std::intptr_t {disp});
    CHECK(thunk == record::last_alloc.exec);
    std::vector<std::uint8_t> expect {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
        expect.push_back(static_cast<std::uint8_t>(far >> (i * 8)));
    }
    CHECK(bytes_at(thunk, expect.size()) == expect);

    // A thread stopped on the thunk while the hook is removed resumes at the old target. The
    // thunk has been published, so a later hook may have recorded it as its original: it is
    // never freed and still jumps to g.
    record::events.clear();
    record::maps.clear();
    hook->reset();
    CHECK(entry() == 1);
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0],
                   {{.from = site, .to = site},
                    {.from = thunk, .to = reinterpret_cast<std::uintptr_t>(f)}}));
    CHECK(bytes_at(thunk, expect.size()) == expect);

    os::free(far, os::info().page_size);
}

TEST_CASE("unpublished thunk is freed on reset") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto site = buf.address() + k_prologue.size();
    const auto far  = map_far(buf.address());
    if (far == 0) {
        SKIP("no page could be mapped 3 GiB or more from the call site");
    }

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site),
                               reinterpret_cast<fn_t>(far),
                               options {.start_disabled = true});
    REQUIRE(hook.has_value());
    hook->reset();
    CHECK(record::events == std::vector {event::allocate, event::free});

    os::free(far, os::info().page_size);
}

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("stacked call-site hooks keep the earlier hook's thunk") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry = buf.as<int()>();
    const auto h3    = at(buf, k_h_off);
    const auto site  = buf.address() + k_prologue.size();
    const auto far   = map_far(buf.address());
    if (far == 0) {
        SKIP("no page could be mapped 3 GiB or more from the call site");
    }
    const auto g = reinterpret_cast<fn_t>(far);

    SECTION("reverse order") {
        record::clear();
        auto a = hook_t::create(reinterpret_cast<void *>(site), g);
        REQUIRE(a.has_value());
        const std::uintptr_t thunk = record::last_alloc.exec;
        auto                 b     = hook_t::create(reinterpret_cast<void *>(site), h3);
        REQUIRE(b.has_value());
        CHECK(reinterpret_cast<std::uintptr_t>(b->original()) == thunk);
        CHECK(entry() == 3);
        b->reset();
        CHECK(entry() == 2);
        a->reset();
        CHECK(entry() == 1);
        CHECK(frees() == 0);
    }

    SECTION("creation order") {
        record::clear();
        auto a = hook_t::create(reinterpret_cast<void *>(site), g);
        REQUIRE(a.has_value());
        const std::uintptr_t thunk = record::last_alloc.exec;
        auto                 b     = hook_t::create(reinterpret_cast<void *>(site), h3);
        REQUIRE(b.has_value());
        CHECK(reinterpret_cast<std::uintptr_t>(b->original()) == thunk);

        // A finds B's displacement at the site and leaves it; B still calls through A's thunk.
        record::unpatches = 0;
        a->reset();
        CHECK(entry() == 3);
        CHECK(record::unpatches == 0);
        CHECK(b->original()() == 2);

        // B puts back what it found, A's thunk, which must still be there.
        b->reset();
        CHECK(entry() == 2);
        CHECK(frees() == 0);
    }

    os::free(far, os::info().page_size);
}
#endif

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("stacked call-site hooks leave a site another hook replaced") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry = buf.as<int()>();
    const auto g     = at(buf, k_g_off);
    const auto h3    = at(buf, k_h_off);
    const auto site  = buf.address() + k_prologue.size();
    const auto clean = bytes_at(site, 5);

    SECTION("reverse order") {
        auto a = hook_t::create(reinterpret_cast<void *>(site), g);
        REQUIRE(a.has_value());
        auto b = hook_t::create(reinterpret_cast<void *>(site), h3);
        REQUIRE(b.has_value());
        CHECK(b->original() == g);
        CHECK(entry() == 3);
        b->reset();
        CHECK(entry() == 2);
        a->reset();
        CHECK(entry() == 1);
        CHECK(bytes_at(site, 5) == clean);
    }

    SECTION("creation order") {
        auto a = hook_t::create(reinterpret_cast<void *>(site), g);
        REQUIRE(a.has_value());
        auto b = hook_t::create(reinterpret_cast<void *>(site), h3);
        REQUIRE(b.has_value());

        record::clear();
        REQUIRE(a->disable().has_value());
        CHECK(entry() == 3);
        CHECK(record::unpatches == 0);
        // The site no longer holds the displacement A replaced, so A cannot be enabled again.
        const auto again = a->enable();
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error().code == errc::invalid_argument);
        CHECK(entry() == 3);

        a->reset();
        CHECK(entry() == 3);
        // B restores what it replaced, A's destination: stacked hooks are meant to be removed in
        // reverse order.
        b->reset();
        CHECK(entry() == 2);
    }
}

TEST_CASE("call site hook takes noexcept and variadic signatures") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry = buf.as<int()>();
    auto      *site  = reinterpret_cast<void *>(buf.address() + k_prologue.size());

    auto nx = call_site_hook<int() noexcept, test_policies>::create(site, &return_seven_noexcept);
    REQUIRE(nx.has_value());
    static_assert(std::is_same_v<decltype(nx->original()), int (*)() noexcept>);
    CHECK(entry() == 7);
    CHECK(nx->original()() == 1);
    nx->reset();
    CHECK(entry() == 1);

    auto va = call_site_hook<int(...), test_policies>::create(site, &return_eight_variadic);
    REQUIRE(va.has_value());
    static_assert(std::is_same_v<decltype(va->original()), int (*)(...)>);
    CHECK(entry() == 8);
    CHECK(va->original()() == 1);
    va->reset();
    CHECK(entry() == 1);
}

TEST_CASE("non-branch site rejected") {
    constexpr std::array<std::uint8_t, 6> code {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
    auto                                  buf = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    auto hook = hook_t::create(buf.as<void>(), at(buf, 0));
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

TEST_CASE("short jmp rejected") {
    constexpr std::array<std::uint8_t, 3> code {0xEB, 0x00, 0xC3};
    auto                                  buf = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    auto hook = hook_t::create(buf.as<void>(), at(buf, 2));
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

TEST_CASE("unreadable or null call site rejected") {
    const auto page = os::info().page_size;
    const auto mem  = os::allocate(page, os::access::none);
    REQUIRE(mem.has_value());
    const auto g = reinterpret_cast<fn_t>(*mem);

    auto hook = hook_t::create(reinterpret_cast<void *>(*mem), g);
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    os::free(*mem, page);

    auto null_site = hook_t::create(nullptr, g);
    REQUIRE_FALSE(null_site.has_value());
    CHECK(null_site.error().code == errc::invalid_argument);
}
