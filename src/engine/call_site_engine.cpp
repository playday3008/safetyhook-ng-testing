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
                                .old_target   = i.target};
        std::memcpy(&p.old_disp, &i.bytes.at(i.imm_offset), sizeof(p.old_disp));

        if (x86::fits_rel32(next, destination)) {
            p.new_disp = disp_to(next, destination);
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
        p.new_disp    = disp_to(next, thunk->exec);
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
        call_site_plan p {.site = i.address, .disp_address = i.address, .old_target = i.target};
        std::memcpy(&p.old_disp, i.bytes.data(), sizeof(p.old_disp));

        if (arm64::fits_b26(i.address, destination)) {
            p.new_disp = retarget(i, destination);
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
        p.new_disp    = retarget(i, thunk->exec);
        return p;
    }
#elifdef SHNG_ARCH_RV64
    // The RV64 call-site engine arrives in a later step; creation fails cleanly until then.
    auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error> {
        return make_error(errc::unsupported_instruction, site);
    }

    auto plan_call_site(const decode::insn &i, std::uintptr_t, const alloc::allocation *)
        -> std::expected<call_site_plan, error> {
        return make_error(errc::unsupported_instruction, i.address);
    }
#else
#    error "safetyhook-ng: no call-site engine for this architecture"
#endif
} // namespace shng::detail
