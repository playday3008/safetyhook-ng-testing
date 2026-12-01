#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/call_site_hook.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include "arch/x86/jumps.hpp"
#elifdef SHNG_ARCH_ARM64
#    include "arch/arm64/jumps.hpp"
#elifdef SHNG_ARCH_RV64
#    include "arch/rv64/jumps.hpp"
#elifdef SHNG_ARCH_ARM32
#    include "arch/arm32/jumps.hpp"
#endif
#include "decode/decoder.hpp"
#include "engine/readable.hpp"

namespace shng::detail {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    namespace {
        using decode::kind;

        /// Longest x86 instruction.
        constexpr std::size_t k_max_insn  = 15;
        constexpr std::size_t k_disp_size = 4;

        auto is_rel32_branch(const decode::insn &i) -> bool {
            return (i.kind == kind::rel_call || i.kind == kind::rel_jump) &&
                   i.imm_size == k_disp_size && i.imm_offset + k_disp_size <= i.length;
        }

        auto disp_to(std::uintptr_t next, std::uintptr_t to) -> std::uint32_t {
            return static_cast<std::uint32_t>(to - next);
        }

        void set_disp(call_site_plan &p, std::uint32_t disp) {
            std::memcpy(p.new_disp.data(), &disp, sizeof(disp));
        }
    } // namespace

    auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error> {
        if (site == 0) {
            return make_error(errc::invalid_argument, site);
        }
        std::array<std::uint8_t, k_max_insn> window {};
        const std::size_t                    avail = readable(site, window.size());
        if (avail == 0) {
            return make_error(errc::invalid_argument, site);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(site), avail);

        auto dec = decode::decoder::open(decode::native_isa());
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        auto i = dec->decode(site, std::span {window}.first(avail));
        if (!i) {
            return std::unexpected {i.error()};
        }
        if (!is_rel32_branch(*i)) {
            return make_error(errc::invalid_argument, site);
        }
        return i;
    }

    auto plan_call_site(const decode::insn      &i,
                        std::uintptr_t           destination,
                        const alloc::allocation *thunk) -> std::expected<call_site_plan, error> {
        if (destination == 0 || !is_rel32_branch(i)) {
            return make_error(errc::invalid_argument, i.address);
        }
        const std::uintptr_t next = i.address + i.length;
        call_site_plan       p {.site         = i.address,
                                .disp_address = i.address + i.imm_offset,
                                .disp_size    = k_disp_size,
                                .old_target   = i.target};
        std::memcpy(p.old_disp.data(), &i.bytes.at(i.imm_offset), k_disp_size);

        if (x86::fits_rel32(next, destination)) {
            set_disp(p, disp_to(next, destination));
            return p;
        }
#    ifdef SHNG_ARCH_X64
        if (thunk == nullptr || thunk->exec == 0 || !x86::fits_rel32(next, thunk->exec)) {
            return make_error(errc::ip_relative_out_of_range, i.address);
        }
        const auto jmp = x86::encode_jmp_abs(destination);
        if (thunk->size < jmp.size()) {
            return make_error(errc::not_enough_space, thunk->exec);
        }
        std::ranges::copy(jmp, p.thunk.begin());
        p.thunk_size  = jmp.size();
        p.needs_thunk = true;
        set_disp(p, disp_to(next, thunk->exec));
        return p;
#    else
        (void)thunk;
        return make_error(errc::ip_relative_out_of_range, i.address);
#    endif
    }
#elifdef SHNG_ARCH_ARM64
    namespace {
        /// B or BL with an imm26 field.
        auto is_b26_branch(const decode::insn &i) -> bool {
            return i.length == arm64::k_insn_size && (i.raw & 0x7C00'0000U) == 0x1400'0000U;
        }

        /// The branch `i` (B or BL) re-encoded to reach `to`, which the caller checked fits.
        auto retarget(const decode::insn &i, std::uintptr_t to) -> std::uint32_t {
            return (i.raw & 0xFC00'0000U) | arm64::imm_field(i.address, to, 26);
        }

        void set_word(call_site_plan &p, std::uint32_t word) {
            std::memcpy(p.new_disp.data(), &word, sizeof(word));
        }
    } // namespace

    auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error> {
        if (site == 0 || site % arm64::k_insn_size != 0) {
            return make_error(errc::invalid_argument, site);
        }
        std::array<std::uint8_t, arm64::k_insn_size> window {};
        if (readable(site, window.size()) != window.size()) {
            return make_error(errc::invalid_argument, site);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(site), window.size());

        auto dec = decode::decoder::open(decode::native_isa());
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        auto i = dec->decode(site, window);
        if (!i) {
            return std::unexpected {i.error()};
        }
        if (!is_b26_branch(*i)) {
            return make_error(errc::invalid_argument, site);
        }
        return i;
    }

    auto plan_call_site(const decode::insn      &i,
                        std::uintptr_t           destination,
                        const alloc::allocation *thunk) -> std::expected<call_site_plan, error> {
        if (destination == 0 || destination % arm64::k_insn_size != 0 || !is_b26_branch(i)) {
            return make_error(errc::invalid_argument, i.address);
        }
        call_site_plan p {.site         = i.address,
                          .disp_address = i.address,
                          .disp_size    = arm64::k_insn_size,
                          .old_target   = i.target};
        std::memcpy(p.old_disp.data(), i.bytes.data(), arm64::k_insn_size);

        if (arm64::fits_b26(i.address, destination)) {
            set_word(p, retarget(i, destination));
            return p;
        }
        if (thunk == nullptr || thunk->exec == 0 || !arm64::fits_b26(i.address, thunk->exec)) {
            return make_error(errc::ip_relative_out_of_range, i.address);
        }
        // The literal at +8 is retargeted with one aligned 8-byte store.
        if (thunk->exec % sizeof(std::uint64_t) != 0 || thunk->write % sizeof(std::uint64_t) != 0) {
            return make_error(errc::invalid_argument, thunk->exec);
        }
        if (thunk->size < arm64::k_abs_branch_size) {
            return make_error(errc::not_enough_space, thunk->exec);
        }
        std::size_t off = 0;
        for (const std::uint32_t w : arm64::encode_abs_branch(destination)) {
            for (std::size_t b = 0; b < arm64::k_insn_size; ++b) {
                p.thunk.at(off++) = static_cast<std::uint8_t>(w >> (8 * b));
            }
        }
        p.thunk_size  = off;
        p.needs_thunk = true;
        set_word(p, retarget(i, thunk->exec));
        return p;
    }
#elifdef SHNG_ARCH_RV64
    namespace {
        using rv64::k_insn_size;

        /// Both words of the unrelaxed `call`.
        constexpr std::size_t k_pair_size = 2 * k_insn_size;

        /// `JAL ra, off`.
        auto is_jal_ra(std::uint32_t w) -> bool {
            return (w & 0xFFFU) == ((std::uint32_t {rv64::k_ra} << 7) | 0x6FU);
        }

        /// `AUIPC ra, hi`.
        auto is_auipc_ra(std::uint32_t w) -> bool {
            return (w & 0xFFFU) == ((std::uint32_t {rv64::k_ra} << 7) | 0x17U);
        }

        /// `JALR ra, lo(ra)`.
        auto is_jalr_ra_ra(std::uint32_t w) -> bool {
            return (w & 0xF'FFFFU) ==
                   ((std::uint32_t {rv64::k_ra} << 15) | (std::uint32_t {rv64::k_ra} << 7) | 0x67U);
        }

        auto word_at(const decode::insn &i, std::size_t off) -> std::uint32_t {
            std::uint32_t w {};
            std::memcpy(&w, &i.bytes.at(off), sizeof(w));
            return w;
        }

        /// A site analyze_call_site accepted: a `JAL ra` (4 bytes) or the pair (8 bytes).
        auto is_call_site(const decode::insn &i) -> bool {
            if (i.length == k_insn_size) {
                return is_jal_ra(word_at(i, 0));
            }
            return i.length == k_pair_size && is_auipc_ra(word_at(i, 0)) &&
                   is_jalr_ra_ra(word_at(i, k_insn_size));
        }

        /// Whether the site `i` reaches `to` directly.
        auto reaches(const decode::insn &i, std::uintptr_t to) -> bool {
            return i.length == k_insn_size ? rv64::fits_jal(i.address, to)
                                           : rv64::fits_pcrel32(i.address, to);
        }

        /// The site `i` re-encoded, in the same shape, to call `to`, which the caller checked it
        /// reaches.
        void retarget(const decode::insn &i, std::uintptr_t to, call_site_plan &p) {
            rv64::code_writer w {p.new_disp.data()};
            if (i.length == k_insn_size) {
                w.u32(rv64::jal(rv64::k_ra, rv64::pc_delta(i.address, to)));
                return;
            }
            for (const std::uint32_t word :
                 rv64::encode_auipc_jalr(i.address, to, rv64::k_ra, rv64::k_ra)) {
                w.u32(word);
            }
        }
    } // namespace

    auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error> {
        if (site == 0 || site % rv64::k_c_insn_size != 0) {
            return make_error(errc::invalid_argument, site);
        }
        std::array<std::uint8_t, k_pair_size> window {};
        const std::size_t                     avail = readable(site, window.size());
        // A compressed instruction is never a call site.
        if (avail < k_insn_size) {
            return make_error(errc::invalid_argument, site);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(site), avail);

        auto dec = decode::decoder::open(decode::native_isa());
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        auto i = dec->decode(site, std::span {window}.first(avail));
        if (!i) {
            return std::unexpected {i.error()};
        }
        if (i->length == k_insn_size && is_jal_ra(i->raw)) {
            return i;
        }
        if (i->length != k_insn_size || !is_auipc_ra(i->raw) || avail < k_pair_size) {
            return make_error(errc::invalid_argument, site);
        }
        std::uint32_t second {};
        std::memcpy(&second, &window.at(k_insn_size), sizeof(second));
        if (!is_jalr_ra_ra(second)) {
            return make_error(errc::invalid_argument, site);
        }
        // One 8-byte call: i->target is the AUIPC's value, and JALR adds its low 12 bits and
        // clears bit 0.
        const auto lo = static_cast<std::int32_t>(second) >> 20;
        i->target     = (i->target + static_cast<std::uintptr_t>(std::intptr_t {lo})) &
                        ~std::uintptr_t {1};
        i->kind       = decode::kind::rel_call;
        i->length     = k_pair_size;
        std::ranges::copy(window, i->bytes.begin());
        return i;
    }

    auto plan_call_site(const decode::insn      &i,
                        std::uintptr_t           destination,
                        const alloc::allocation *thunk) -> std::expected<call_site_plan, error> {
        if (destination == 0 || destination % rv64::k_c_insn_size != 0 || !is_call_site(i)) {
            return make_error(errc::invalid_argument, i.address);
        }
        call_site_plan p {.site         = i.address,
                          .disp_address = i.address,
                          .disp_size    = i.length,
                          .mid_site     = i.length == k_pair_size ? i.address + k_insn_size : 0,
                          .old_target   = i.target};
        std::memcpy(p.old_disp.data(), i.bytes.data(), i.length);

        if (reaches(i, destination)) {
            retarget(i, destination, p);
            return p;
        }
        if (thunk == nullptr || thunk->exec == 0 || !reaches(i, thunk->exec)) {
            return make_error(errc::ip_relative_out_of_range, i.address);
        }
        // The literal at +16 is retargeted with one aligned 8-byte store.
        if (thunk->exec % sizeof(std::uint64_t) != 0 || thunk->write % sizeof(std::uint64_t) != 0) {
            return make_error(errc::invalid_argument, thunk->exec);
        }
        // t1 is dead at the callee's entry under the psABI's call-clobber rules, as every `tail`
        // call clobbers it; callers built to narrower rules are a documented call_site_hook limit.
        const rv64::abs_jump jump = rv64::encode_abs_jump(thunk->exec, rv64::k_t1, destination);
        static_assert(rv64::abs_jump_size(0) == call_site_thunk_size);
        if (thunk->size < jump.size) {
            return make_error(errc::not_enough_space, thunk->exec);
        }
        std::ranges::copy(std::span {jump.bytes}.first(jump.size), p.thunk.begin());
        p.thunk_size  = jump.size;
        p.needs_thunk = true;
        retarget(i, thunk->exec, p);
        return p;
    }
#elifdef SHNG_ARCH_ARM32
    namespace {
        using arm32::k_a32_size;

        /// The A32 condition field of the unconditional space, where BLX imm lives.
        constexpr std::uint32_t k_cond_none = 0xF;

        /// A32 BL<c> or BLX imm, or T32 BL or BLX imm: the only call sites.
        auto is_call_site(const decode::insn &i) -> bool {
            if (i.length != k_a32_size) {
                return false;
            }
            if (!i.thumb) {
                const bool bl  = (i.raw & 0x0F00'0000U) == 0x0B00'0000U &&
                                 i.raw >> 28 != k_cond_none;
                const bool blx = (i.raw & 0xFE00'0000U) == 0xFA00'0000U;
                return bl || blx;
            }
            const std::uint32_t hw1 = i.raw & 0xFFFFU;
            const std::uint32_t hw2 = i.raw >> 16;
            return (hw1 & 0xF800U) == 0xF000U &&
                   ((hw2 & 0xD000U) == 0xD000U || (hw2 & 0xD001U) == 0xC000U);
        }

        /// The site `i` re-encoded to call `to`, whose bit 0 is the callee's state: BL when the
        /// states match, else BLX imm, and an A32 BL keeps its condition.
        /// errc::ip_relative_out_of_range when no such instruction reaches `to`, and for a
        /// conditional A32 site calling Thumb code, since BLX imm has no condition.
        auto retarget(const decode::insn &i, std::uintptr_t to)
            -> std::expected<std::uint32_t, error> {
            const bool to_thumb = (to & 1U) != 0;
            auto       w = arm32::encode_bl(i.address, to & ~std::uintptr_t {1}, i.thumb, to_thumb);
            if (!w || i.thumb) {
                return w;
            }
            const std::uint32_t cond = i.raw >> 28;
            if (cond == k_cond_none || cond == arm32::k_cond_al) {
                return w;
            }
            if (to_thumb) {
                return make_error(errc::ip_relative_out_of_range, i.address);
            }
            return (*w & 0x0FFF'FFFFU) | (cond << 28);
        }

        void set_word(call_site_plan &p, std::uint32_t word) {
            std::memcpy(p.new_disp.data(), &word, sizeof(word));
        }
    } // namespace

    auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error> {
        // Bit 0 selects T32; the instruction starts at the address without it.
        const std::uintptr_t at = site & ~std::uintptr_t {1};
        if (at == 0 || ((site & 1U) == 0 && at % k_a32_size != 0)) {
            return make_error(errc::invalid_argument, site);
        }
        std::array<std::uint8_t, k_a32_size> window {};
        if (readable(at, window.size()) != window.size()) {
            return make_error(errc::invalid_argument, site);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(at), window.size());

        auto dec = decode::decoder::open(decode::isa_for(site));
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        auto i = dec->decode(at, window);
        if (!i) {
            return std::unexpected {i.error()};
        }
        if (!is_call_site(*i)) {
            return make_error(errc::invalid_argument, site);
        }
        return i;
    }

    auto plan_call_site(const decode::insn      &i,
                        std::uintptr_t           destination,
                        const alloc::allocation *thunk) -> std::expected<call_site_plan, error> {
        // Bit 0 clear selects A32, which is word-aligned code.
        if (destination == 0 || (destination & 3U) == 2U || !is_call_site(i)) {
            return make_error(errc::invalid_argument, i.address);
        }
        call_site_plan p {.site         = i.address,
                          .disp_address = i.address,
                          .disp_size    = k_a32_size,
                          .old_target   = i.target};
        std::memcpy(p.old_disp.data(), i.bytes.data(), k_a32_size);

        if (const auto w = retarget(i, destination)) {
            set_word(p, *w);
            return p;
        }
        if (thunk == nullptr || thunk->exec == 0) {
            return make_error(errc::ip_relative_out_of_range, i.address);
        }
        // The literal at +4 is retargeted with one aligned 4-byte store, and a T32 LDR.W pc at a
        // 4-aligned thunk needs no leading NOP.
        if (thunk->exec % sizeof(std::uint32_t) != 0 || thunk->write % sizeof(std::uint32_t) != 0) {
            return make_error(errc::invalid_argument, thunk->exec);
        }
        if (thunk->size < call_site_thunk_size) {
            return make_error(errc::not_enough_space, thunk->exec);
        }
        // The thunk runs in the site's state, so the site keeps its form: BL, with an A32
        // condition.
        const auto w = retarget(i, thunk->exec | (i.thumb ? 1U : 0U));
        if (!w) {
            return make_error(errc::ip_relative_out_of_range, i.address);
        }
        static_assert(arm32::abs_jump_size(0, false) == call_site_thunk_size &&
                      arm32::abs_jump_size(0, true) == call_site_thunk_size);
        const arm32::abs_jump jump = arm32::encode_abs_jump(thunk->exec, destination, i.thumb);
        std::ranges::copy(std::span {jump.bytes}.first(jump.size), p.thunk.begin());
        p.thunk_size  = jump.size;
        p.needs_thunk = true;
        set_word(p, *w);
        return p;
    }
#else
#    error "safetyhook-ng: no call-site engine for this architecture"
#endif
} // namespace shng::detail
