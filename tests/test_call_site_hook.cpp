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

#ifdef SHNG_ARCH_RV64
#    include <sys/mman.h>
#endif

#include "support/code_buffer.hpp"
#include "support/sample_code.hpp"

// ARM32 cannot create these hooks until the call-site engine lands.
#ifndef SHNG_ARCH_ARM32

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

    /// `mov eax, 1; ret`, `mov eax, 2; ret` and `mov eax, 3; ret` (ARM64: `mov w0, #n; ret`,
    /// RV64: `li a0, n; ret`), placed after the caller in every buffer.
#    ifdef SHNG_ARCH_RV64
    constexpr std::size_t k_f_off = 32;
    constexpr std::size_t k_g_off = 40;
    constexpr std::size_t k_h_off = 48;
#    else
    constexpr std::size_t k_f_off = 16;
    constexpr std::size_t k_g_off = 24;
    constexpr std::size_t k_h_off = 32;
#    endif
    constexpr std::size_t k_code_size = k_h_off + 8;
#    ifdef SHNG_ARCH_ARM64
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
#    elifdef SHNG_ARCH_RV64
    constexpr auto k_ret1 = test::words<2>({0x0010'0513, 0x0000'8067});
    constexpr auto k_ret2 = test::words<2>({0x0020'0513, 0x0000'8067});
    constexpr auto k_ret3 = test::words<2>({0x0030'0513, 0x0000'8067});

    // The caller saves its link register across the call: addi sp, sp, -16; sd ra, 8(sp), then
    // ld ra, 8(sp); addi sp, sp, 16; ret.
    constexpr auto          k_prologue = test::words<2>({0xFF01'0113, 0x0011'3423});
    constexpr auto          k_tail     = test::words<3>({0x0081'3083, 0x0101'0113, 0x0000'8067});
    constexpr std::uint32_t k_call_op  = 0x0000'00EF; // JAL ra
    /// `AUIPC ra, 0` then `JALR ra, lo(ra)`: the unrelaxed `call`.
    constexpr std::uint32_t k_pair_op = 0x0000'0097;
    /// The whole instruction word (both words of a pair) is the displacement.
    constexpr std::size_t k_branch_size = 4;
    constexpr std::size_t k_pair_size   = 8;
    constexpr std::size_t k_disp_off    = 0;
    /// ebreak
    constexpr auto k_fill = test::words<1>({0x0010'0073});

    /// `JAL rd, delta`, encoded here independently of the library.
    constexpr auto jal_word(std::uint32_t rd, std::int64_t delta) -> std::uint32_t {
        const auto d = static_cast<std::uint32_t>(delta);
        return (((d >> 20) & 1U) << 31) | (((d >> 1) & 0x3FFU) << 21) | (((d >> 11) & 1U) << 20) |
               (((d >> 12) & 0xFFU) << 12) | (rd << 7) | 0x6FU;
    }

    auto sext(std::uint64_t v, unsigned bits) -> std::int64_t {
        const std::uint64_t sign = std::uint64_t {1} << (bits - 1);
        return static_cast<std::int64_t>(v ^ sign) - static_cast<std::int64_t>(sign);
    }

    auto word_at(std::uintptr_t a) -> std::uint32_t {
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(a), sizeof(w));
        return w;
    }
#    else
    constexpr std::array<std::uint8_t, 6> k_ret1 {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret2 {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::array<std::uint8_t, 6> k_ret3 {0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3};

    // The caller keeps the stack aligned across its call, as the ABI expects at f's entry.
#        ifdef SHNG_ARCH_X64
    constexpr std::array<std::uint8_t, 4> k_prologue {0x48, 0x83, 0xEC, 0x08};   // sub rsp, 8
    constexpr std::array<std::uint8_t, 5> k_tail {0x48, 0x83, 0xC4, 0x08, 0xC3}; // add rsp, 8; ret
#        else
    constexpr std::array<std::uint8_t, 3> k_prologue {0x83, 0xEC, 0x0C};   // sub esp, 12
    constexpr std::array<std::uint8_t, 4> k_tail {0x83, 0xC4, 0x0C, 0xC3}; // add esp, 12; ret
#        endif
    constexpr std::uint32_t               k_call_op     = 0xE8;
    constexpr std::uint32_t               k_jmp_op      = 0xE9;
    constexpr std::size_t                 k_branch_size = 5;
    constexpr std::size_t                 k_disp_off    = 1;
    constexpr std::array<std::uint8_t, 1> k_fill {0xCC};
#    endif

    /// Code buffer whose entry runs `head`, then `opcode rel32` (ARM64: B or BL imm26; RV64:
    /// JAL ra, or AUIPC ra; JALR ra for k_pair_op) to f, then `tail`.
    auto make_branch(std::uint32_t                 opcode,
                     std::span<const std::uint8_t> head,
                     std::span<const std::uint8_t> tail) -> test::code_buffer {
        std::vector<std::uint8_t> code(k_code_size);
        for (std::size_t i = 0; i < code.size(); ++i) {
            code[i] = k_fill.at(i % k_fill.size());
        }
        std::ranges::copy(head, code.begin());
        const std::size_t site = head.size();
#    ifdef SHNG_ARCH_ARM64
        const std::uint32_t word = opcode | static_cast<std::uint32_t>((k_f_off - site) / 4);
        std::ranges::copy(test::a64<1>({word}), code.begin() + static_cast<std::ptrdiff_t>(site));
#    elifdef SHNG_ARCH_RV64
        const auto delta = static_cast<std::int64_t>(k_f_off - site);
        if (opcode == k_pair_op) {
            // jalr ra, delta(ra)
            const auto jalr = (static_cast<std::uint32_t>(delta) << 20) | 0x0000'80E7U;
            std::ranges::copy(test::words<2>({k_pair_op, jalr}),
                              code.begin() + static_cast<std::ptrdiff_t>(site));
            std::ranges::copy(tail, code.begin() + static_cast<std::ptrdiff_t>(site + k_pair_size));
        } else {
            std::ranges::copy(test::words<1>({jal_word((opcode >> 7) & 0x1FU, delta)}),
                              code.begin() + static_cast<std::ptrdiff_t>(site));
        }
#    else
        code[site]     = static_cast<std::uint8_t>(opcode);
        const auto rel = static_cast<std::int32_t>(static_cast<std::ptrdiff_t>(k_f_off) -
                                                   static_cast<std::ptrdiff_t>(site + 5));
        std::memcpy(&code[site + 1], &rel, sizeof(rel));
#    endif
#    ifdef SHNG_ARCH_RV64
        if (opcode != k_pair_op) {
            std::ranges::copy(tail,
                              code.begin() + static_cast<std::ptrdiff_t>(site + k_branch_size));
        }
#    else
        std::ranges::copy(tail, code.begin() + static_cast<std::ptrdiff_t>(site + k_branch_size));
#    endif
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

#    ifdef SHNG_ARCH_RV64
    /// `addi sp; sd ra; auipc ra; jalr ra; ld ra; addi sp; ret`, with the pair at prologue
    /// size.
    auto make_pair() -> test::code_buffer {
        return make_branch(k_pair_op, k_prologue, k_tail);
    }
#    else
    /// `jmp f` (ARM64: `b f`) at offset 0.
    auto make_jmp() -> test::code_buffer {
        return make_branch(k_jmp_op, {}, {});
    }
#    endif

    /// Where the branch at `site` goes now.
    auto branch_target(std::uintptr_t site) -> std::uintptr_t {
#    ifdef SHNG_ARCH_ARM64
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(site), sizeof(w));
        auto imm = static_cast<std::int64_t>(w & 0x03FF'FFFFU);
        if ((imm & 0x0200'0000) != 0) {
            imm -= 0x0400'0000;
        }
        return site + static_cast<std::uintptr_t>(imm * 4);
#    elifdef SHNG_ARCH_RV64
        const std::uint32_t w = word_at(site);
        if ((w & 0x7FU) == 0x6FU) {
            const std::uint32_t imm = (((w >> 31) & 1U) << 20) | (((w >> 21) & 0x3FFU) << 1) |
                                      (((w >> 20) & 1U) << 11) | (((w >> 12) & 0xFFU) << 12);
            return site + static_cast<std::uintptr_t>(sext(imm, 21));
        }
        REQUIRE((w & 0xFFFU) == 0x097U); // auipc ra
        const std::uint32_t j = word_at(site + 4);
        REQUIRE((j & 0xF'FFFFU) == 0x0'80E7U); // jalr ra, lo(ra)
        const std::int64_t hi = sext(w & 0xFFFF'F000U, 32);
        const std::int64_t lo = sext(j >> 20, 12);
        return site + static_cast<std::uintptr_t>(hi + lo);
#    else
        std::int32_t disp {};
        std::memcpy(&disp, reinterpret_cast<const void *>(site + 1), sizeof(disp));
        return site + 5 + static_cast<std::uintptr_t>(std::intptr_t {disp});
#    endif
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

#    if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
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
#    endif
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

#    ifndef SHNG_ARCH_RV64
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
#    else
// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("RV64 call site AUIPC ra; JALR ra pair redirect") {
    auto buf = make_pair();
    REQUIRE(buf.address() != 0);
    const auto entry  = buf.as<int()>();
    const auto f      = at(buf, k_f_off);
    const auto g      = at(buf, k_g_off);
    const auto site   = buf.address() + k_prologue.size();
    const auto before = bytes_at(site, k_pair_size);
    REQUIRE(entry() == 1);

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), g, options {.start_disabled = true});
    REQUIRE(hook.has_value());
    CHECK_FALSE(hook->enabled());
    CHECK(record::events.empty());
    CHECK(entry() == 1);
    CHECK(hook->original() == f);

    // Both words are rewritten in place, as AUIPC ra and JALR ra again. A thread stopped
    // between them has run only the AUIPC into ra, which the JALR overwrites, so it maps back to
    // the site, on enable and on disable alike.
    REQUIRE(hook->enable().has_value());
    CHECK(entry() == 2);
    CHECK(branch_target(site) == reinterpret_cast<std::uintptr_t>(g));
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}, {.from = site + 4, .to = site}}));
    CHECK(record::address == site);
    CHECK(record::original == before);
    CHECK(record::replacement == bytes_at(site, k_pair_size));
    CHECK(hook->enable().error().code == errc::already_enabled);

    REQUIRE(hook->disable().has_value());
    CHECK(entry() == 1);
    CHECK(bytes_at(site, k_pair_size) == before);
    REQUIRE(record::maps.size() == 2);
    CHECK(maps_are(record::maps[1], {{.from = site, .to = site}, {.from = site + 4, .to = site}}));
    CHECK(record::restored == before);
    CHECK(hook->disable().error().code == errc::not_enabled);
    REQUIRE(hook->enable().has_value());
    CHECK(entry() == 2);

    hook_t moved = std::move(*hook);
    CHECK_FALSE(static_cast<bool>(*hook));
    CHECK(moved.enabled());
    moved.reset();
    CHECK(entry() == 1);
    CHECK(bytes_at(site, k_pair_size) == before);
}
#    endif

#    if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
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
#        ifdef SHNG_ARCH_ARM64
    // ldr x16, #8; br x16
    std::vector<std::uint8_t> head {0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1F, 0xD6};
#        elifdef SHNG_ARCH_RV64
    // auipc t1, 0; ld t1, 16(t1); jr t1; nop
    const auto thunk_words = test::words<4>({0x0000'0317, 0x0103'3303, 0x0003'0067, 0x0000'0013});
    std::vector<std::uint8_t> head {thunk_words.begin(), thunk_words.end()};
#        else
    std::vector<std::uint8_t> head {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
#        endif
    std::vector<std::uint8_t> expect = head;
    std::ranges::copy(quad(far), std::back_inserter(expect));
    CHECK(bytes_at(thunk, expect.size()) == expect);

    // A thread stopped on the thunk while the hook is removed resumes at the old target. The
    // thunk has been published, so a later hook may have recorded it as its original: it is
    // never freed. On x64 it still jumps to g; on ARM64 and RV64 it is retargeted to the old
    // target.
    record::events.clear();
    record::maps.clear();
    hook->reset();
    CHECK(entry() == 1);
    CHECK(record::events == std::vector {event::freeze, event::thaw});
    REQUIRE(record::maps.size() == 1);
    const auto old = reinterpret_cast<std::uintptr_t>(f);
#        ifdef SHNG_ARCH_ARM64
    CHECK(maps_are(
        record::maps[0],
        {{.from = site, .to = site}, {.from = thunk, .to = old}, {.from = thunk + 4, .to = old}}));
    expect = head;
    std::ranges::copy(quad(old), std::back_inserter(expect));
#        elifdef SHNG_ARCH_RV64
    CHECK(maps_are(record::maps[0],
                   {{.from = site, .to = site},
                    {.from = thunk, .to = old},
                    {.from = thunk + 4, .to = old},
                    {.from = thunk + 8, .to = old}}));
    expect = head;
    std::ranges::copy(quad(old), std::back_inserter(expect));
#        else
    CHECK(maps_are(record::maps[0], {{.from = site, .to = site}, {.from = thunk, .to = old}}));
#        endif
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
        // which on ARM64 and RV64 now forwards to the original.
#        if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
        constexpr int k_through_thunk = 1;
#        else
        constexpr int k_through_thunk = 2;
#        endif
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
#    endif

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
#    ifdef SHNG_ARCH_ARM64
    // mov w0, #42; ret
    constexpr auto code = test::a64<2>({0x5280'0540, 0xD65F'03C0});
#    elifdef SHNG_ARCH_RV64
    // li a0, 42; ret
    constexpr auto code = test::words<2>({0x02A0'0513, 0x0000'8067});
#    else
    constexpr std::array<std::uint8_t, 6> code {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
#    endif
    auto buf = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    auto hook = hook_t::create(buf.as<void>(), at(buf, 0));
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

#    ifdef SHNG_ARCH_ARM64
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
#    elifdef SHNG_ARCH_RV64
TEST_CASE("RV64 call site far AUIPC ra; JALR ra pair uses a thunk") {
    auto buf = make_pair();
    REQUIRE(buf.address() != 0);
    const auto entry  = buf.as<int()>();
    const auto f      = at(buf, k_f_off);
    const auto site   = buf.address() + k_prologue.size();
    const auto before = bytes_at(site, k_pair_size);
    const auto far    = map_far(buf.address());
    if (far == 0) {
        SKIP("no page could be mapped 3 GiB or more from the call site");
    }

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), reinterpret_cast<fn_t>(far));
    REQUIRE(hook.has_value());
    CHECK(entry() == 2);
    CHECK(record::events == std::vector {event::allocate, event::freeze, event::thaw});
    const std::uintptr_t thunk = branch_target(site);
    CHECK(thunk == record::last_alloc.exec);
    std::uint64_t literal {};
    std::memcpy(&literal, reinterpret_cast<const void *>(thunk + 16), sizeof(literal));
    CHECK(literal == far);

    record::maps.clear();
    hook->reset();
    CHECK(entry() == 1);
    CHECK(bytes_at(site, k_pair_size) == before);
    const auto old = reinterpret_cast<std::uintptr_t>(f);
    REQUIRE(record::maps.size() == 1);
    CHECK(maps_are(record::maps[0],
                   {{.from = site, .to = site},
                    {.from = site + 4, .to = site},
                    {.from = thunk, .to = old},
                    {.from = thunk + 4, .to = old},
                    {.from = thunk + 8, .to = old}}));
    std::memcpy(&literal, reinterpret_cast<const void *>(thunk + 16), sizeof(literal));
    CHECK(literal == old);

    os::free(far, os::info().page_size);
}

TEST_CASE("RV64 call sites other than JAL ra and AUIPC ra; JALR ra rejected") {
    // j .+8; jal t0, .+4; auipc ra, 0 + addi a0, a0, 1; auipc t1, 0 + jr t1 (a tail call);
    // beq a0, a0, .+4; auipc ra, 0 + jalr ra, 0(t1) (JALR base is not ra); auipc ra, 0 +
    // jalr x0, 8(ra) (JALR links nothing); then li a0, 42; ret.
    constexpr auto code = test::words<13>({0x0080'006F,
                                           0x0040'02EF,
                                           0x0000'0097,
                                           0x0015'0513,
                                           0x0000'0317,
                                           0x0003'0067,
                                           0x00A5'0263,
                                           0x0000'0097,
                                           0x0003'00E7,
                                           0x0000'0097,
                                           0x0080'8067,
                                           0x02A0'0513,
                                           0x0000'8067});
    auto           buf  = test::make_code(code);
    REQUIRE(buf.address() != 0);
    record::clear();
    // Each instruction above, and an odd address.
    for (const std::size_t off : std::array<std::size_t, 8> {0, 4, 8, 16, 24, 28, 36, 1}) {
        CAPTURE(off);
        auto hook = hook_t::create(reinterpret_cast<void *>(buf.address() + off), at(buf, 44));
        REQUIRE_FALSE(hook.has_value());
        CHECK(hook.error().code == errc::invalid_argument);
    }
    CHECK(bytes_at(buf.address(), code.size()) == to_vector(code));
    CHECK(record::events.empty());
}

TEST_CASE("RV64 call site AUIPC ra in the last readable bytes rejected") {
    const auto page = os::info().page_size;
    const auto mem  = os::allocate(2 * page, os::access::read | os::access::write);
    REQUIRE(mem.has_value());
    // Frees both pages however the test ends.
    const test::code_buffer pages {*mem, 2 * page};
    REQUIRE(::mprotect(reinterpret_cast<void *>(*mem + page), page, PROT_NONE) == 0);
    // auipc ra, 0, with its JALR partner's place unreadable.
    const auto     site  = *mem + page - 4;
    constexpr auto auipc = test::words<1>({0x0000'0097});
    std::memcpy(reinterpret_cast<void *>(site), auipc.data(), auipc.size());

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), reinterpret_cast<fn_t>(*mem));
    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::invalid_argument);
    CHECK(record::events.empty());
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("RV64 call site pair with a nonzero hi and a negative lo redirect") {
    // addi sp; sd ra; auipc ra, 1; jalr ra, -16(ra); ld ra; addi sp; ret, with f 4080 bytes
    // past the AUIPC: hi 1 and lo -16, so a fold that drops the sign of lo misses f by 8 KiB.
    constexpr std::size_t     site  = k_prologue.size();
    constexpr std::size_t     f_off = site + 0x1000 - 16;
    constexpr std::size_t     g_off = f_off + 8;
    constexpr auto            pair  = test::words<2>({0x0000'1097, 0xFF00'80E7});
    std::vector<std::uint8_t> code(g_off + k_ret2.size());
    for (std::size_t i = 0; i < code.size(); ++i) {
        code[i] = k_fill.at(i % k_fill.size());
    }
    std::ranges::copy(k_prologue, code.begin());
    std::ranges::copy(pair, code.begin() + site);
    std::ranges::copy(k_tail, code.begin() + site + k_pair_size);
    std::ranges::copy(k_ret1, code.begin() + f_off);
    std::ranges::copy(k_ret2, code.begin() + g_off);
    auto buf = test::make_code(code);
    REQUIRE(buf.address() != 0);
    const auto entry  = buf.as<int()>();
    const auto before = bytes_at(buf.address() + site, k_pair_size);
    REQUIRE(entry() == 1);

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(buf.address() + site), at(buf, g_off));
    REQUIRE(hook.has_value());
    CHECK(hook->original() == at(buf, f_off));
    CHECK(branch_target(buf.address() + site) == buf.address() + g_off);
    CHECK(entry() == 2);
    hook->reset();
    CHECK(entry() == 1);
    CHECK(bytes_at(buf.address() + site, k_pair_size) == before);
}

TEST_CASE("RV64 call site odd destination rejected without allocating") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto site   = buf.address() + k_prologue.size();
    const auto before = bytes_at(site, k_branch_size);
    // In reach of the site and odd: no JAL can encode it.
    const auto near_odd = reinterpret_cast<fn_t>(buf.address() + k_g_off + 1);
    // Out of reach and odd: would otherwise take a thunk.
    const auto far_odd = reinterpret_cast<fn_t>(buf.address() + (std::uintptr_t {1} << 24) + 1);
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

TEST_CASE("RV64 call site JAL ra beyond 1 MiB goes through a thunk in JAL reach") {
    auto buf = make_call();
    REQUIRE(buf.address() != 0);
    const auto entry = buf.as<int()>();
    const auto site  = buf.address() + k_prologue.size();
    // 16 to 80 MiB away: beyond JAL reach. Under qemu-user, memory the emulator itself maps
    // is hidden from the guest's view, so several distances are tried.
    const auto far = test::make_code_away(site, std::uintptr_t {16} << 20, k_ret3);
    if (far.address() == 0) {
        SKIP("no page could be mapped 16 to 80 MiB from the call site");
    }

    record::clear();
    auto hook = hook_t::create(reinterpret_cast<void *>(site), far.as<int()>());
    REQUIRE(hook.has_value());
    CHECK(entry() == 3);
    const std::uintptr_t thunk = branch_target(site);
    CHECK(thunk == record::last_alloc.exec);
    const auto delta = static_cast<std::intptr_t>(thunk - site);
    CHECK(delta >= -(std::intptr_t {1} << 20));
    CHECK(delta < (std::intptr_t {1} << 20));
    hook->reset();
    CHECK(entry() == 1);
}
#    else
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
#    endif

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

#endif // SHNG_ARCH_ARM32
