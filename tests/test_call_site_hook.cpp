#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <iterator>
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
#include "support/sample_code.hpp"

// RV64 cannot create these hooks until the call-site engine (Task 5) lands.
#ifndef SHNG_ARCH_RV64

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

    /// `mov eax, 1; ret`, `mov eax, 2; ret` and `mov eax, 3; ret` (ARM64: `mov w0, #n; ret`),
    /// placed after the caller in every buffer.
    constexpr std::size_t k_f_off = 16;
    constexpr std::size_t k_g_off = 24;
    constexpr std::size_t k_h_off = 32;
#ifdef SHNG_ARCH_ARM64
    constexpr auto k_ret1 = test::a64<2>({0x5280'0020, 0xD65F'03C0});
    constexpr auto k_ret2 = test::a64<2>({0x5280'0040, 0xD65F'03C0});
    constexpr auto k_ret3 = test::a64<2>({0x5280'0060, 0xD65F'03C0});

    // The caller saves its frame and link register across the BL: stp x29, x30, [sp, #-16]!,
    // then ldp x29, x30, [sp], #16; ret.
    constexpr auto          k_prologue = test::a64<1>({0xA9BF'7BFD});
    constexpr auto          k_tail     = test::a64<2>({0xA8C1'7BFD, 0xD65F'03C0});
    constexpr std::uint32_t k_call_op  = 0x9400'0000; // BL
    constexpr std::uint32_t k_jmp_op   = 0x1400'0000; // B
    /// The whole instruction word is the displacement.
    constexpr std::size_t k_branch_size = 4;
    constexpr std::size_t k_disp_off    = 0;
    /// brk #0
    constexpr auto k_fill = test::a64<1>({0xD420'0000});
#else
    constexpr std::array<std::uint8_t, 6> k_ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret2 {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret3 {0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3};

    // The caller keeps the stack aligned across its call, as the ABI expects at f's entry.
#    ifdef SHNG_ARCH_X64
    constexpr std::array<std::uint8_t, 4> k_prologue {0x48, 0x83, 0xEC, 0x08};   // sub rsp, 8
    constexpr std::array<std::uint8_t, 5> k_tail {0x48, 0x83, 0xC4, 0x08, 0xC3}; // add rsp, 8; ret
#    else
    constexpr std::array<std::uint8_t, 3> k_prologue {0x83, 0xEC, 0x0C};   // sub esp, 12
    constexpr std::array<std::uint8_t, 4> k_tail {0x83, 0xC4, 0x0C, 0xC3}; // add esp, 12; ret
#    endif
    constexpr std::uint32_t               k_call_op     = 0xE8;
    constexpr std::uint32_t               k_jmp_op      = 0xE9;
    constexpr std::size_t                 k_branch_size = 5;
    constexpr std::size_t                 k_disp_off    = 1;
    constexpr std::array<std::uint8_t, 1> k_fill {0xCC};
#endif

    /// Code buffer whose entry runs `head`, then `opcode rel32` (ARM64: B or BL imm26) to f,
    /// then `tail`.
    auto make_branch(std::uint32_t                 opcode,
                     std::span<const std::uint8_t> head,
                     std::span<const std::uint8_t> tail) -> test::code_buffer {
        std::vector<std::uint8_t> code(40);
        for (std::size_t i = 0; i < code.size(); ++i) {
            code[i] = k_fill.at(i % k_fill.size());
        }
        std::ranges::copy(head, code.begin());
        const std::size_t site = head.size();
#ifdef SHNG_ARCH_ARM64
        const std::uint32_t word = opcode | static_cast<std::uint32_t>((k_f_off - site) / 4);
        std::ranges::copy(test::a64<1>({word}), code.begin() + static_cast<std::ptrdiff_t>(site));
#else
        code[site]     = static_cast<std::uint8_t>(opcode);
        const auto rel = static_cast<std::int32_t>(static_cast<std::ptrdiff_t>(k_f_off) -
                                                   static_cast<std::ptrdiff_t>(site + 5));
        std::memcpy(&code[site + 1], &rel, sizeof(rel));
#endif
        std::ranges::copy(tail, code.begin() + static_cast<std::ptrdiff_t>(site + k_branch_size));
        std::ranges::copy(k_ret1, code.begin() + k_f_off);
        std::ranges::copy(k_ret2, code.begin() + k_g_off);
        std::ranges::copy(k_ret3, code.begin() + k_h_off);
        return test::make_code(code);
    }

    /// `sub sp; call f; add sp; ret` (ARM64: `stp; bl f; ldp; ret`), with the call at
    /// prologue size.
    auto make_call() -> test::code_buffer {
        return make_branch(k_call_op, k_prologue, k_tail);
    }

    /// `jmp f` (ARM64: `b f`) at offset 0.
    auto make_jmp() -> test::code_buffer {
        return make_branch(k_jmp_op, {}, {});
    }

    /// Where the branch at `site` goes now.
    auto branch_target(std::uintptr_t site) -> std::uintptr_t {
#ifdef SHNG_ARCH_ARM64
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(site), sizeof(w));
        auto imm = static_cast<std::int64_t>(w & 0x03FF'FFFFU);
        if ((imm & 0x0200'0000) != 0) {
            imm -= 0x0400'0000;
        }
        return site + static_cast<std::uintptr_t>(imm * 4);
#else
        std::int32_t disp {};
        std::memcpy(&disp, reinterpret_cast<const void *>(site + 1), sizeof(disp));
        return site + 5 + static_cast<std::uintptr_t>(std::intptr_t {disp});
#endif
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

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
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
    const auto before = bytes_at(site, k_branch_size);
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
    // page), the 4 displacement bytes (ARM64: the instruction word) reported.
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}}));
    CHECK(record::patches == 1);
    CHECK(record::kind == patch_kind::call_site);
    CHECK(record::address == site + k_disp_off);
    CHECK(record::original == std::vector(before.begin() + k_disp_off, before.end()));
    CHECK(record::replacement == bytes_at(site + k_disp_off, 4));
    CHECK(branch_target(site) == reinterpret_cast<std::uintptr_t>(g));

    hook->reset();
    CHECK_FALSE(static_cast<bool>(*hook));
    CHECK(entry() == 1);
    CHECK(bytes_at(site, k_branch_size) == before);
    CHECK(record::unpatches == 1);
    CHECK(record::restored == std::vector(before.begin() + k_disp_off, before.end()));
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
    const auto before = bytes_at(buf.address(), k_branch_size);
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
    CHECK(bytes_at(buf.address(), k_branch_size) == before);
}

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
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
    const std::uintptr_t thunk = branch_target(site);
    CHECK(thunk == record::last_alloc.exec);
    const auto quad = [](std::uintptr_t v) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(v) >> (i * 8)));
        }
        return out;
    };
#    ifdef SHNG_ARCH_ARM64
    // ldr x16, #8; br x16
    std::vector<std::uint8_t> head {0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6};
#    else
    std::vector<std::uint8_t> head {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
#    endif
    std::vector<std::uint8_t> expect = head;
    std::ranges::copy(quad(far), std::back_inserter(expect));
    CHECK(bytes_at(thunk, expect.size()) == expect);

    // A thread stopped on the thunk while the hook is removed resumes at the old target. The
    // thunk has been published, so a later hook may have recorded it as its original: it is
    // never freed. On x64 it still jumps to g; on ARM64 it is retargeted to the old target.
    record::events.clear();
    record::maps.clear();
    hook->reset();
    CHECK(entry() == 1);
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    const auto old = reinterpret_cast<std::uintptr_t>(f);
#    ifdef SHNG_ARCH_ARM64
    CHECK(maps_are(
        record::maps[0],
        {{.from = site, .to = site}, {.from = thunk, .to = old}, {.from = thunk + 4, .to = old}}));
    expect = head;
    std::ranges::copy(quad(old), std::back_inserter(expect));
#    else
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}, {.from = thunk, .to = old}}));
#    endif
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

        // A finds B's displacement at the site and leaves it; B still calls through A's thunk,
        // which on ARM64 now forwards to the original.
#    ifdef SHNG_ARCH_ARM64
        constexpr int k_through_thunk = 1;
#    else
        constexpr int k_through_thunk = 2;
#    endif
        record::unpatches = 0;
        a->reset();
        CHECK(entry() == 3);
        CHECK(record::unpatches == 0);
        CHECK(b->original()() == k_through_thunk);

        // B puts back what it found, A's thunk, which must still be there.
        b->reset();
        CHECK(entry() == k_through_thunk);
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
    const auto clean = bytes_at(site, k_branch_size);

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
        CHECK(bytes_at(site, k_branch_size) == clean);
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
#ifdef SHNG_ARCH_ARM64
    // mov w0, #42; ret
    constexpr auto code = test::a64<2>({0x5280'0540, 0xD65F'03C0});
#else
    constexpr std::array<std::uint8_t, 6> code {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
#endif
    auto buf = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    auto hook = hook_t::create(buf.as<void>(), at(buf, 0));
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

#ifdef SHNG_ARCH_ARM64
TEST_CASE("conditional branch and unaligned sites rejected") {
    // b.eq #8; ret; ret
    constexpr auto code = test::a64<3>({0x5400'0040, 0xD65F'03C0, 0xD65F'03C0});
    auto           buf  = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    for (const std::size_t off : {std::size_t {0}, std::size_t {2}}) {
        auto hook = hook_t::create(reinterpret_cast<void *>(buf.address() + off), at(buf, 8));
        REQUIRE_FALSE(hook.has_value());
        CHECK(hook.error().code == errc::invalid_argument);
    }
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

TEST_CASE("misaligned destination rejected without allocating") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto site   = buf.address() + k_prologue.size();
    const auto before = bytes_at(site, k_branch_size);
    // In reach of the site and misaligned: no B can encode it.
    const auto near_odd = reinterpret_cast<fn_t>(buf.address() + k_g_off + 2);
    // Out of reach and misaligned: would otherwise take a thunk.
    const auto far_odd = reinterpret_cast<fn_t>(buf.address() + (std::uintptr_t {1} << 30) + 2);
    for (const fn_t dest : {near_odd, far_odd}) {
        record::clear();
        auto hook = hook_t::create(reinterpret_cast<void *>(site), dest);
        REQUIRE_FALSE(hook.has_value());
        CHECK(hook.error().code == errc::invalid_argument);
        CHECK(record::events.empty());
    }
    CHECK(bytes_at(site, k_branch_size) == before);
    CHECK(buf.as<int()>()() == 1);
}
#else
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
#endif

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

#endif // SHNG_ARCH_RV64
