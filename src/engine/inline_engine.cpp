#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include "arch/x86/jumps.hpp"
#    include "arch/x86/relocate.hpp"
#    include "decode/decoder.hpp"
#    include "engine/readable.hpp"
#elifdef SHNG_ARCH_ARM64
#    include "arch/arm64/inline_plan.hpp"
#    include "engine/readable.hpp"
#elifdef SHNG_ARCH_RV64
#    include "arch/rv64/inline_plan.hpp"
#    include "engine/readable.hpp"
#elifdef SHNG_ARCH_ARM32
#    include "arch/arm32/inline_plan.hpp"
#    include "arch/arm32/relocate.hpp"
#    include "engine/readable.hpp"
#endif

namespace shng::detail {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    namespace {
        using decode::kind;

        /// Padding a hot patch puts its rel32 jump into.
        constexpr std::size_t k_hot_pad = 5;
        /// `EB F9` at the target lands on the rel32 jump at target - 5.
        constexpr std::int8_t k_hot_back =
            -static_cast<std::int8_t>(k_hot_pad + x86::k_hot_patch_size);
        /// Enough for 8 instructions covering up to 14 bytes, the last one up to 15 long.
        constexpr std::size_t k_window = 64;
        /// Widest relocation of one branch (x64 call or jcc through an absolute jump).
        constexpr std::size_t k_max_branch_reloc = 16;
#    ifdef SHNG_ARCH_X64
        constexpr std::size_t k_jump_back_max = x86::k_abs_size;
#    else
        constexpr std::size_t k_jump_back_max = x86::k_rel32_size;
#    endif

        auto patch_size_of(jump_form form) -> std::size_t {
            switch (form) {
                case jump_form::rel32:
                    return x86::k_rel32_size;
                case jump_form::abs_indirect:
#    ifdef SHNG_ARCH_X64
                    return x86::k_abs_size;
#    else
                    return 0;
#    endif
                case jump_form::hot_patch:
                    return x86::k_hot_patch_size;
            }
            return 0;
        }

        auto relocated_bound(const decode::insn &i) -> std::size_t {
            switch (i.kind) {
                case kind::rel_jump:
                case kind::rel_call:
                case kind::cond_jump:
                    return std::max<std::size_t>(i.length, k_max_branch_reloc);
                default:
                    return i.length;
            }
        }

        auto has_hot_patch_padding(std::uintptr_t target) -> bool {
            if (target < k_hot_pad || readable(target - k_hot_pad, k_hot_pad) != k_hot_pad) {
                return false;
            }
            std::array<std::uint8_t, k_hot_pad> pad {};
            std::memcpy(pad.data(), reinterpret_cast<const void *>(target - k_hot_pad), pad.size());
            const auto all = [&](std::uint8_t b) -> bool {
                return std::ranges::all_of(pad, [b](std::uint8_t v) -> bool { return v == b; });
            };
            return all(0xCC) || all(0x90);
        }

        auto stolen_size(const inline_analysis &a) -> std::size_t {
            std::size_t n = 0;
            for (std::size_t i = 0; i < a.insn_count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                n += a.insns[i].length;
            }
            return n;
        }
    } // namespace

    auto
        analyze_inline(std::uintptr_t target, jump_form form, const options &o, patch_site /*site*/)
            -> std::expected<inline_analysis, error> {
        const std::size_t need = patch_size_of(form);
        if (target == 0 || need == 0) {
            return make_error(errc::invalid_argument, target);
        }
        if (form == jump_form::hot_patch && !has_hot_patch_padding(target)) {
            return make_error(errc::not_enough_space, target);
        }

        std::array<std::uint8_t, k_window> window {};
        const std::size_t                  avail = readable(target, window.size());
        if (avail == 0) {
            return make_error(errc::failed_to_query, target);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(target), avail);

        auto dec = decode::decoder::open(decode::native_isa());
        if (!dec) {
            return std::unexpected {dec.error()};
        }

        inline_analysis out {.target                = target,
                             .form                  = form,
                             .patch_size            = need,
                             .allow_scratch_clobber = o.allow_scratch_clobber};
        std::size_t     covered = 0;
        while (covered < need) {
            if (out.insn_count == out.insns.size()) {
                return make_error(errc::not_enough_space, target + covered);
            }
            const auto i =
                dec->decode(target + covered, std::span {window}.first(avail).subspan(covered));
            if (!i) {
                return std::unexpected {i.error()};
            }
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            out.insns[out.insn_count++] = *i;
            covered += i->length;
            if (form == jump_form::hot_patch && i->length < x86::k_hot_patch_size) {
                return make_error(errc::not_enough_space, i->address);
            }
            // The bytes after a flow end may belong to something else, such as the slot of a
            // `jmp [rip+x]` thunk or the next function.
            if (covered < need && i->ends_flow) {
                return make_error(errc::not_enough_space, i->address);
            }
        }

        std::size_t size = k_jump_back_max;
        for (std::size_t n = 0; n < out.insn_count; ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            size += relocated_bound(out.insns[n]);
        }
#    ifdef SHNG_ARCH_X64
        // Absolute thunk to a destination out of rel32 reach of the patch.
        if (form != jump_form::abs_indirect) {
            size += x86::k_abs_size;
        }
#    endif
        out.trampoline_size = size;

        out.trampoline_range = alloc::anywhere;
#    ifdef SHNG_ARCH_X64
        const std::uintptr_t reach  = (std::uintptr_t {1} << 31) - size;
        const auto           narrow = [&](std::uintptr_t around) -> void {
            const auto r            = alloc::range_around(around, around, reach);
            out.trampoline_range.lo = std::max(out.trampoline_range.lo, r.lo);
            out.trampoline_range.hi = std::min(out.trampoline_range.hi, r.hi);
        };
        // The absolute form jumps to the trampoline and back without a rel32 field.
        if (form != jump_form::abs_indirect) {
            narrow(target);
        }
        for (std::size_t n = 0; n < out.insn_count; ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            if (out.insns[n].kind == kind::pc_rel_mem) {
                narrow(out.insns[n].target);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
        }
        if (out.trampoline_range.lo >= out.trampoline_range.hi) {
            return make_error(errc::ip_relative_out_of_range, target);
        }
#    endif
        return out;
    }

    auto plan_inline(const inline_analysis   &a,
                     std::uintptr_t           destination,
                     const alloc::allocation &trampoline) -> std::expected<inline_plan, error> {
        if (a.insn_count == 0 || destination == 0 || trampoline.exec == 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        const std::size_t stolen = stolen_size(a);
        inline_plan       p {};
        if (a.form == jump_form::hot_patch) {
            p.patch_address = a.target - k_hot_pad;
            p.patch_size    = k_hot_pad + x86::k_hot_patch_size;
        } else {
            p.patch_address = a.target;
            p.patch_size    = stolen;
        }
        std::memcpy(p.original.data(),
                    reinterpret_cast<const void *>(p.patch_address),
                    p.patch_size);
        // Stolen bytes past the jump are never executed; int3 makes a stray jump into them fault.
        std::ranges::fill(p.patch, std::uint8_t {0xCC});

        std::size_t off = 0;
        if (a.form == jump_form::abs_indirect) {
#    ifdef SHNG_ARCH_X64
            const auto jmp = x86::encode_jmp_abs(destination);
            std::ranges::copy(jmp, p.patch.begin());
#    else
            return make_error(errc::invalid_argument, a.target);
#    endif
        } else {
            std::uintptr_t to = destination;
#    ifdef SHNG_ARCH_X64
            if (!x86::fits_rel32(p.patch_address + x86::k_rel32_size, destination)) {
                const auto thunk = x86::encode_jmp_abs(destination);
                std::ranges::copy(thunk, p.trampoline.begin());
                off = thunk.size();
                to  = trampoline.exec;
            }
#    endif
            const auto jmp = x86::encode_jmp_rel32(p.patch_address, to);
            if (!jmp) {
                return std::unexpected {jmp.error()};
            }
            std::ranges::copy(*jmp, p.patch.begin());
            if (a.form == jump_form::hot_patch) {
                const auto back = x86::encode_short_jmp(k_hot_back);
                std::ranges::copy(back, p.patch.begin() + k_hot_pad);
            }
        }

        p.original_entry = trampoline.exec + off;
        const auto rel   = x86::relocate(std::span {a.insns}.first(a.insn_count), p.original_entry);
        if (!rel) {
            return std::unexpected {rel.error()};
        }
        std::memcpy(p.trampoline.data() + off, rel->code.data(), rel->size);
        off += rel->size;

        const std::uintptr_t resume    = a.target + stolen;
        const std::uintptr_t jump_back = trampoline.exec + off;
        if (const auto back = x86::encode_jmp_rel32(trampoline.exec + off, resume)) {
            std::ranges::copy(*back, p.trampoline.begin() + static_cast<std::ptrdiff_t>(off));
            off += back->size();
        } else {
#    ifdef SHNG_ARCH_X64
            const auto abs = x86::encode_jmp_abs(resume);
            std::ranges::copy(abs, p.trampoline.begin() + static_cast<std::ptrdiff_t>(off));
            off += abs.size();
#    else
            return std::unexpected {back.error()};
#    endif
        }
        if (off > trampoline.size) {
            return make_error(errc::not_enough_space, trampoline.exec);
        }
        p.trampoline_size = off;

        std::ranges::copy(std::span {rel->maps}.first(rel->map_count), p.maps.begin());
        p.map_count = rel->map_count;

        const auto back = [&](std::uintptr_t from, std::uintptr_t to) -> void {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.back_maps[p.back_count++] = threads::ip_map {.from = from, .to = to};
        };
        // A thread on the destination thunk has not entered the hook yet.
        if (p.original_entry != trampoline.exec) {
            back(trampoline.exec, a.target);
        }
        // Nor has one on the hot patch's rel32 jump, which turns back into padding.
        if (a.form == jump_form::hot_patch) {
            back(p.patch_address, a.target);
        }
        for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
            back(m.from, m.to);
        }
        back(jump_back, resume);
        return p;
    }
#elifdef SHNG_ARCH_ARM64
    auto
        analyze_inline(std::uintptr_t target, jump_form form, const options &o, patch_site /*site*/)
            -> std::expected<inline_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        // The widest patch, abs_indirect, covers 4 instructions, after a BTI pad or with the
        // BTI c that replaces a PACIxSP.
        std::array<std::uint8_t, 20> window {};
        const std::size_t            avail = readable(target, window.size());
        std::memcpy(window.data(), reinterpret_cast<const void *>(target), avail);
        return arm64::analyze(target,
                              form,
                              o.allow_scratch_clobber,
                              std::span {window}.first(avail));
    }

    auto plan_inline(const inline_analysis   &a,
                     std::uintptr_t           destination,
                     const alloc::allocation &trampoline) -> std::expected<inline_plan, error> {
        return arm64::plan(a, destination, trampoline);
    }
#elifdef SHNG_ARCH_RV64
    auto analyze_inline(std::uintptr_t target, jump_form form, const options &o, patch_site site)
        -> std::expected<inline_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        std::array<std::uint8_t, rv64::k_analyze_window> window {};
        const std::size_t                                avail = readable(target, window.size());
        std::memcpy(window.data(), reinterpret_cast<const void *>(target), avail);
        return rv64::analyze(target,
                             form,
                             o.scratch_register,
                             site,
                             std::span {window}.first(avail));
    }

    auto plan_inline(const inline_analysis   &a,
                     std::uintptr_t           destination,
                     const alloc::allocation &trampoline) -> std::expected<inline_plan, error> {
        return rv64::plan(a, destination, trampoline);
    }
#elifdef SHNG_ARCH_ARM32
    auto analyze_inline(std::uintptr_t target,
                        jump_form      form,
                        const options & /*o*/,
                        patch_site /*site*/) -> std::expected<inline_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        // Bit 0 selects the instruction set; the code starts at the address without it.
        const std::uintptr_t                              at = target & ~std::uintptr_t {1};
        std::array<std::uint8_t, arm32::k_analyze_window> window {};
        const std::size_t                                 avail = readable(at, window.size());
        std::memcpy(window.data(), reinterpret_cast<const void *>(at), avail);
        return arm32::analyze(target, form, std::span {window}.first(avail));
    }

    auto plan_inline(const inline_analysis   &a,
                     std::uintptr_t           destination,
                     const alloc::allocation &trampoline) -> std::expected<inline_plan, error> {
        // The literals the stolen loads read, as they are now: nothing is patched yet.
        const auto window = arm32::literal_window_of(std::span {a.insns}.first(a.insn_count));
        if (window.size != 0 && readable(window.address, window.size) != window.size) {
            return make_error(errc::failed_to_query, window.address);
        }
        const std::span literals {reinterpret_cast<const std::uint8_t *>(window.address),
                                  window.size};
        return arm32::plan(a, destination, trampoline, literals);
    }
#else
#    error "safetyhook-ng: no inline hook engine for this architecture"
#endif
} // namespace shng::detail
