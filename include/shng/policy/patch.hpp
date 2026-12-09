#pragma once

#include <cstdint>

#include <array>
#include <concepts>
#include <span>

#include <shng/config.hpp>
#include <shng/error.hpp>

namespace shng {
    /// How the target jumps away. The names are the x86 ones; each form also says what it is on
    /// ARM64, RV64 and ARM32.
    enum class jump_form : std::uint8_t {
        /// The short direct branch. x86/x64: `E9 rel32` at the target; the trampoline must lie
        /// within +/-2 GiB. ARM64: `B imm26`, 4 bytes; the trampoline must lie within +/-128 MiB.
        /// RV64: `AUIPC t1, hi; JALR x0, lo(t1)`, 8 bytes, clobbering t1 (dead at a function
        /// entry under the psABI's call-clobber rules) or options::scratch_register; the
        /// trampoline must lie within +/-2 GiB. A mid hook without scratch_register uses `JAL x0`,
        /// 4 bytes, +/-1 MiB, clobbering nothing. ARM32: A32 `B`, +/-32 MiB, or T32 `B.W`,
        /// +/-16 MiB, 4 bytes, clobbering nothing.
        rel32,
        /// x64: `FF 25` absolute jump, 14 bytes; the trampoline may lie anywhere. ARM64:
        /// `LDR x16, #8; BR x16; .quad`, 16 bytes, only with options::allow_scratch_clobber
        /// (errc::ip_relative_out_of_range otherwise); the trampoline may lie anywhere. RV64:
        /// `AUIPC t1, 0; LD t1, off(t1); JALR x0, 0(t1); pad; .quad`, 20 to 26 bytes by the
        /// target's alignment, clobbering t1 or options::scratch_register like rel32; the
        /// trampoline may lie anywhere. It steals at most 8 instructions, so a prologue of
        /// mostly compressed (2-byte) ones often fails with errc::not_enough_space; rel32 needs
        /// only 8 bytes. ARM32: A32 `LDR pc, [pc, #-4]; .word`, 8 bytes, or T32
        /// `LDR.W pc, [pc, #0]; .word`, 8 bytes at a 4-aligned target and 10 (after a 16-bit
        /// `NOP` that word-aligns the literal) at a 2-mod-4 one; it clobbers nothing, interworks,
        /// and lets the trampoline lie anywhere. Not on x86.
        abs_indirect,
        /// x86/x64 only: `EB F9` at the target and `E9 rel32` in the 5 bytes of CC or 90 padding
        /// before it.
        hot_patch,
    };

    namespace patch {
        /// A patch policy lists the jump forms it may try, in order.
        template<class P>
        concept patch_policy = requires {
            { P::forms } -> std::convertible_to<std::span<const jump_form>>;
        };

        /// rel32, then (x64) the absolute form when no memory is in rel32 reach. The default. On
        /// ARM64 only rel32, since the absolute form clobbers x16 and needs an explicit opt-in.
        /// On RV64 only rel32, whose +/-2 GiB alloc::nearby and alloc::pool nearly always find. On
        /// ARM32 both forms are clobber-free, so the absolute form is the fallback as on x64.
        struct prefer_rel32 {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM32)
            static constexpr std::array forms {jump_form::rel32, jump_form::abs_indirect};
#else
            static constexpr std::array forms {jump_form::rel32};
#endif
        };

        struct rel32_only {
            static constexpr std::array forms {jump_form::rel32};
        };

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
        /// The absolute form only. On ARM64 it needs options::allow_scratch_clobber.
        struct abs_only {
            static constexpr std::array forms {jump_form::abs_indirect};
        };
#endif

        /// hot_patch where the target has padding before it, otherwise as prefer_rel32. ARM64
        /// and RV64 have no hot patch, so there it is rel32 alone; ARM32 has none either, so
        /// there it is prefer_rel32's rel32 then abs_indirect.
        struct hot_patch_first {
#ifdef SHNG_ARCH_X64
            static constexpr std::array forms {
                jump_form::hot_patch,
                jump_form::rel32,
                jump_form::abs_indirect,
            };
#elifdef SHNG_ARCH_X86
            static constexpr std::array forms {jump_form::hot_patch, jump_form::rel32};
#elifdef SHNG_ARCH_ARM64
            static constexpr std::array forms {jump_form::rel32};
#elifdef SHNG_ARCH_RV64
            static constexpr std::array forms {jump_form::rel32};
#elifdef SHNG_ARCH_ARM32
            static constexpr std::array forms {jump_form::rel32, jump_form::abs_indirect};
#else
#    error "safetyhook-ng: no hot_patch_first forms for this architecture"
#endif
        };

        static_assert(patch_policy<prefer_rel32>);
        static_assert(patch_policy<rel32_only>);
        static_assert(patch_policy<hot_patch_first>);
    } // namespace patch
} // namespace shng
