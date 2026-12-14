// FreeBSD ARM64: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext (sys/arm64/include/ucontext.h, releng/15.1) holds mc_gpregs {gp_x[30] (x0-x29),
// gp_lr (x30), gp_sp, gp_elr (pc), gp_spsr} and mc_fpregs {fp_q[32], fp_sr, fp_cr}, the latter
// valid while mc_flags has _MC_FP_VALID. get_mcontext and get_fpcontext fill them at every signal
// (a kernel with options VFP, as GENERIC is, always sets _MC_FP_VALID), and sigreturn copies them
// back: set_mcontext restores x0-x29, lr, sp, elr and spsr, refusing an spsr whose mode, register
// width or DAIF bits differ, and set_fpcontext the FP registers when _MC_FP_VALID is set
// (sys/arm64/arm64/exec_machdep.c). An SVE context that mc_ptr points to does not override them:
// sys_sigreturn then takes the low 128 bits of each Z register from fp_q (vfp_to_sve_sync), so
// unlike on Linux nothing has to be written there. A frame without _MC_FP_VALID reads q0-q31, fpsr
// and fpcr as zero and is not written.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ucontext.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/posix/breakpoint_signal.hpp"

namespace shng::detail::bp {
    namespace {
        /// PSTATE.{N,Z,C,V}, as MRS NZCV reads them.
        constexpr std::uint64_t k_nzcv = 0xF000'0000U;
        /// PSTATE.BTYPE.
        constexpr std::uint64_t k_btype = 0x3U << 10U;

        constexpr std::size_t k_x_bytes = 30 * sizeof(std::uint64_t);
        constexpr std::size_t k_q_bytes = 32 * sizeof(arm64::qreg);
        static_assert(offsetof(context, x0) == 0);
        static_assert(offsetof(context, x30) == 30 * sizeof(std::uint64_t));
        static_assert(offsetof(context, q31) - offsetof(context, q0) == 31 * sizeof(arm64::qreg));
        static_assert(sizeof(mcontext_t {}.mc_gpregs.gp_x) == k_x_bytes);
        static_assert(sizeof(mcontext_t {}.mc_fpregs.fp_q) == k_q_bytes);

        auto fp_valid(const ucontext_t &uc) -> bool {
            return (uc.uc_mcontext.mc_flags & _MC_FP_VALID) != 0;
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // An EL0 BRK (EXCP_BRK) is sent as SIGTRAP with TRAP_BRKPT and elr on the BRK; the kernel
        // claims no immediate (do_el0_sync in sys/arm64/arm64/trap.c). Watchpoints are
        // TRAP_TRACE, and a process cannot queue any code but SI_QUEUE.
        if (info.si_signo != SIGTRAP || info.si_code != TRAP_BRKPT) {
            return 0;
        }
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_elr);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &g = native.uc_mcontext.mc_gpregs;
        std::memcpy(&ctx.x0, &g.gp_x[0], k_x_bytes);
        ctx.x30  = static_cast<std::uint64_t>(g.gp_lr);
        ctx.sp   = static_cast<std::uint64_t>(g.gp_sp);
        ctx.pc   = slot_entry;
        ctx.nzcv = static_cast<std::uint64_t>(g.gp_spsr) & k_nzcv;
        if (fp_valid(native)) {
            const auto &f = native.uc_mcontext.mc_fpregs;
            ctx.fpsr      = f.fp_sr;
            ctx.fpcr      = f.fp_cr;
            std::memcpy(&ctx.q0, &f.fp_q[0], k_q_bytes);
        } else {
            ctx.fpsr = 0;
            ctx.fpcr = 0;
            std::memset(&ctx.q0, 0, k_q_bytes);
        }
    }

    void store(const context &ctx, native_context &native) {
        auto &g = native.uc_mcontext.mc_gpregs;
        std::memcpy(&g.gp_x[0], &ctx.x0, k_x_bytes);
        g.gp_lr  = static_cast<__register_t>(ctx.x30);
        g.gp_elr = static_cast<__register_t>(ctx.pc);
        // The flags, and BTYPE cleared, as on Linux: the thread resumes where the handler says,
        // not through a branch. set_mcontext checks only the mode, width and DAIF bits.
        const auto spsr = static_cast<std::uint64_t>(g.gp_spsr);
        g.gp_spsr = static_cast<__register_t>((spsr & ~(k_nzcv | k_btype)) | (ctx.nzcv & k_nzcv));
        if (fp_valid(native)) {
            auto &f = native.uc_mcontext.mc_fpregs;
            f.fp_sr = static_cast<std::uint32_t>(ctx.fpsr);
            f.fp_cr = static_cast<std::uint32_t>(ctx.fpcr);
            std::memcpy(&f.fp_q[0], &ctx.q0, k_q_bytes);
        }
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.mc_gpregs.gp_sp = static_cast<__register_t>(sp);
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(native.uc_mcontext.mc_gpregs.gp_sp);
    }
} // namespace shng::detail::bp
