// Linux ARM32: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext is the kernel's struct sigcontext: trap_no, error_code, oldmask, then arm_r0 ..
// arm_r10, arm_fp, arm_ip, arm_sp, arm_lr, arm_pc and arm_cpsr, which setup_sigframe copies
// from the trapped registers and restore_sigframe copies back (glibc and musl name them the
// same). arm_pc is the plain address of the instruction in either state; the state is the T
// bit of arm_cpsr, and sigreturn keeps a written T bit (valid_user_regs only forces user mode
// and clears A, I and F), so the callback can resume in the other state.
//
// The VFP state is not in mcontext but in uc_regspace, as tagged blocks ({u32 magic, u32 size},
// ended by a zero magic) whose order is not ABI: an iWMMXt block (or a dummy one of the same
// size) may come first. The vfp_sigframe block (VFP_MAGIC 0x56465001) holds fpregs[32] as
// 64-bit values from offset 8 and fpscr at 264; the kernel writes it at every signal, all 32
// registers even on a D16 CPU, and sigreturn copies fpregs and fpscr back. d16-d31 are
// converted only on a CPU with 32 D registers (HWCAP_VFPD32), as the mid-hook stub does;
// otherwise they read as zero and are not written. A frame without the block (a kernel without
// VFP) reads every D register and fpscr as zero and is not written.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <ucontext.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"
#include "engine/mid_engine.hpp"
#include "os/posix/breakpoint_signal.hpp"

namespace shng::detail::bp {
    namespace {
        constexpr std::uint32_t k_vfp_magic   = 0x5646'5001U;
        constexpr std::size_t   k_header_size = 8;
        constexpr std::size_t   k_fpregs_at   = 8;
        constexpr std::size_t   k_fpscr_at    = k_fpregs_at + (32 * sizeof(std::uint64_t));
        /// The part of vfp_sigframe this reads and writes.
        constexpr std::size_t k_vfp_used = k_fpscr_at + sizeof(std::uint32_t);

        /// The T bit of cpsr: Thumb state.
        constexpr std::uint32_t k_t_bit = 0x20;
        /// N, Z, C, V, Q and GE, as MRS APSR reads them.
        constexpr std::uint32_t k_apsr_flags = 0xF80F'0000U;

        static_assert(offsetof(context, d15) - offsetof(context, d0) ==
                      15 * sizeof(shng::arm32::dreg));
        static_assert(offsetof(context, d31) - offsetof(context, d16) ==
                      15 * sizeof(shng::arm32::dreg));

        using saved_reg = decltype(mcontext_t::arm_r0);
        static_assert(sizeof(saved_reg) == sizeof(std::uint32_t));

        /// r0-r12 in the context and in the saved state, in the same order.
        constexpr std::array<std::uint32_t context::*, 13> k_ctx_gprs {&context::r0,
                                                                       &context::r1,
                                                                       &context::r2,
                                                                       &context::r3,
                                                                       &context::r4,
                                                                       &context::r5,
                                                                       &context::r6,
                                                                       &context::r7,
                                                                       &context::r8,
                                                                       &context::r9,
                                                                       &context::r10,
                                                                       &context::r11,
                                                                       &context::r12};
        constexpr std::array<saved_reg mcontext_t::*, 13>  k_saved_gprs {&mcontext_t::arm_r0,
                                                                         &mcontext_t::arm_r1,
                                                                         &mcontext_t::arm_r2,
                                                                         &mcontext_t::arm_r3,
                                                                         &mcontext_t::arm_r4,
                                                                         &mcontext_t::arm_r5,
                                                                         &mcontext_t::arm_r6,
                                                                         &mcontext_t::arm_r7,
                                                                         &mcontext_t::arm_r8,
                                                                         &mcontext_t::arm_r9,
                                                                         &mcontext_t::arm_r10,
                                                                         &mcontext_t::arm_fp,
                                                                         &mcontext_t::arm_ip};

        /// Where the vfp_sigframe block is in uc_regspace, if there is a whole one.
        struct vfp_at {
            bool        found {};
            std::size_t offset {};
        };

        auto find_vfp(const ucontext_t &uc) -> vfp_at {
            const auto       *base  = reinterpret_cast<const std::uint8_t *>(&uc.uc_regspace);
            const std::size_t total = sizeof(uc.uc_regspace);
            std::size_t       off   = 0;
            while (off + k_header_size <= total) {
                std::uint32_t magic = 0;
                std::uint32_t size  = 0;
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                std::memcpy(&magic, base + off, sizeof(magic));
                std::memcpy(&size, base + off + 4, sizeof(size));
                // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                if (magic == k_vfp_magic) {
                    return {.found  = size >= k_vfp_used && off + k_vfp_used <= total,
                            .offset = off};
                }
                if (magic == 0 || size < k_header_size) {
                    return {};
                }
                off += size;
            }
            return {};
        }

        /// The bytes of `ctx` from d0 on.
        auto d_regs(context &ctx) -> std::uint8_t * {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return reinterpret_cast<std::uint8_t *>(&ctx) + offsetof(context, d0);
        }

        auto d_regs(const context &ctx) -> const std::uint8_t * {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return reinterpret_cast<const std::uint8_t *>(&ctx) + offsetof(context, d0);
        }

        /// The D registers converted: all 32 on a D32 CPU, else d0-d15.
        auto d_bytes() -> std::size_t {
            return (arm32::saves_d32() ? 32 : 16) * sizeof(std::uint64_t);
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // An unclaimed undefined instruction is sent as SIGILL with ILL_ILLOPC and the saved pc
        // on it (do_undefinstr). Bit 0 carries the state it was taken in, which decides how the
        // instruction there is read.
        if (info.si_signo != SIGILL || info.si_code != ILL_ILLOPC) {
            return 0;
        }
        const auto pc = static_cast<std::uintptr_t>(uc.uc_mcontext.arm_pc);
        return pc | ((uc.uc_mcontext.arm_cpsr & k_t_bit) != 0 ? 1U : 0U);
    }

    void resume_at_slot(ucontext_t &uc, std::uintptr_t slot_entry) {
        auto &m    = uc.uc_mcontext;
        m.arm_pc   = slot_entry & ~std::uintptr_t {1};
        m.arm_cpsr = (static_cast<std::uint32_t>(m.arm_cpsr) & ~k_t_bit) |
                     ((slot_entry & 1U) != 0 ? k_t_bit : 0U);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &m = native.uc_mcontext;
        for (std::size_t n = 0; n < k_ctx_gprs.size(); ++n) {
            ctx.*k_ctx_gprs.at(n) = static_cast<std::uint32_t>(m.*k_saved_gprs.at(n));
        }
        ctx.sp = static_cast<std::uint32_t>(m.arm_sp);
        ctx.lr = static_cast<std::uint32_t>(m.arm_lr);
        // The slot runs in the target's state, which bit 0 of its entry names.
        ctx.pc   = static_cast<std::uint32_t>(slot_entry & ~std::uintptr_t {1});
        ctx.cpsr = (static_cast<std::uint32_t>(m.arm_cpsr) & k_apsr_flags) |
                   ((slot_entry & 1U) != 0 ? k_t_bit : 0U);
        if (const vfp_at v = find_vfp(native); v.found) {
            const auto *vfp = reinterpret_cast<const std::uint8_t *>(&native.uc_regspace);
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            std::memcpy(d_regs(ctx), vfp + v.offset + k_fpregs_at, d_bytes());
            std::memcpy(&ctx.fpscr, vfp + v.offset + k_fpscr_at, sizeof(ctx.fpscr));
            // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }
    }

    void store(const context &ctx, native_context &native) {
        auto &m = native.uc_mcontext;
        for (std::size_t n = 0; n < k_ctx_gprs.size(); ++n) {
            m.*k_saved_gprs.at(n) = ctx.*k_ctx_gprs.at(n);
        }
        m.arm_lr = ctx.lr;
        // As the mid-hook stub resumes: pc without bit 0, in the state of the T bit.
        m.arm_pc                     = ctx.pc & ~std::uint32_t {1};
        constexpr std::uint32_t ours = k_apsr_flags | k_t_bit;
        m.arm_cpsr = (static_cast<std::uint32_t>(m.arm_cpsr) & ~ours) | (ctx.cpsr & ours);
        if (const vfp_at v = find_vfp(native); v.found) {
            auto *vfp = reinterpret_cast<std::uint8_t *>(&native.uc_regspace);
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            std::memcpy(vfp + v.offset + k_fpregs_at, d_regs(ctx), d_bytes());
            std::memcpy(vfp + v.offset + k_fpscr_at, &ctx.fpscr, sizeof(ctx.fpscr));
            // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.arm_sp = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.uc_mcontext.arm_sp;
    }
} // namespace shng::detail::bp
