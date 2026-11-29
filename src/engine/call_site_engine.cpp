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

#include "arch/x86/jumps.hpp"
#include "decode/decoder.hpp"

namespace shng::detail {
    namespace {
        using decode::kind;

        /// Longest x86 instruction.
        constexpr std::size_t k_max_insn  = 15;
        constexpr std::size_t k_disp_size = 4;

        /// Number of bytes from `address` (at most `max`) that lie in readable pages.
        auto readable(std::uintptr_t address, std::size_t max) -> std::size_t {
            std::size_t n = 0;
            while (n < max) {
                const auto r = os::query(address + n);
                if (!r || r->free || !os::has(r->prot, os::access::read)) {
                    break;
                }
                const std::uintptr_t end = r->base + r->size;
                if (end <= address + n) {
                    break;
                }
                n = end - address;
            }
            return std::min(n, max);
        }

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
#ifdef SHNG_ARCH_X64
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
#else
        (void)thunk;
        return make_error(errc::ip_relative_out_of_range, i.address);
#endif
    }
} // namespace shng::detail
