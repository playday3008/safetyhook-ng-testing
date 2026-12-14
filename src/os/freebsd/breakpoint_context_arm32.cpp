// FreeBSD ARM32: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext (sys/arm/include/ucontext.h, releng/15.1) holds __gregs[17]: r0-r15 by _REG_R0 ..
// _REG_PC, then _REG_CPSR; the state is the T bit of cpsr and pc is the plain address. The VFP
// state is not in mcontext: mc_vfp_ptr points at an mcontext_vfp_t {mcv_reg[32], mcv_fpscr} in
// the signal frame when mc_vfp_size is its size, and sigreturn reloads it from there under the
// same condition. Both kernels that run this code fill it at every signal, all 32 D registers:
// a native arm kernel (sendsig and set_mcontext in sys/arm/arm/exec_machdep.c) and an arm64
// kernel's freebsd32 layer (freebsd32_sendsig, get_fpcontext32, set_mcontext32 and
// set_fpcontext32 in sys/arm64/arm64/freebsd32_machdep.c). d16-d31 are converted only on a CPU
// with 32 D registers (HWCAP_VFPD32), as on Linux; a frame without the VFP block reads every D
// register and fpscr as zero and is not written. Under freebsd32 the block of a thread whose VFP
// has not started is zeroed (get_fpcontext32), so such a thread's D registers and fpscr also read
// as zero; what the callback writes goes to the PCB, which the thread's first VFP instruction
// loads (vfp_restore_state_common in sys/arm64/arm64/vfp.c).
//
// Where the two kernels differ:
// - A native kernel restores cpsr as written, its T bit included (set_mcontext refuses only a
//   mode other than user or I/F set). freebsd32's set_mcontext32 refuses, and its sigreturn then
//   exits the process with status 0, a cpsr that differs anywhere but N, Z, C and V from the live
//   one at the sigreturn call, which the handler runs with: freebsd32_sendsig only sets T for a
//   Thumb handler, so the live Q and GE are the trapped ones as changed by whatever the handler
//   ran (a callback that saturates or adds bytes changes them). The T bit is taken care of by
//   freeze::prepare_return(); Q and GE by sync_live_registers(), which the handlers call last and
//   which sets the live APSR flags to the frame's. Between it and the sigreturn call only the
//   handler's epilogue and libthr's handle_signal and thr_sighandler run (lib/libthr/thread/
//   thr_sig.c), which set no Q or GE bit.
// - freebsd32 converts fpscr wrongly in both directions: get_fpcontext32 reports FPCR alone
//   (VFP_FPSCR_FROM_SRCR called with its arguments swapped), so where fpscr has N, Z, C, V, QC
//   and the cumulative exception flags the callback sees FPCR's bits instead, and
//   set_fpcontext32 writes fpscr without AHP, DN, FZ and RMode to both FPSR and FPCR, so those
//   come back clear. On a CPU with FEAT_AFP, the IOC, DZC and OFC bits it writes into FPCR land
//   on FIZ, AH and NEP, which AArch32 code does not see but the next signal reports back in
//   those positions. The handler cannot repair
//   either: the values the thread had are not in the frame. A breakpoint hook under freebsd32
//   therefore resets the rounding mode and flush-to-zero, and one between a VCMP and the VMRS
//   that reads its flags changes the result.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <string_view>
#include <sys/types.h>
// sys/types.h first: sys/sysctl.h needs its types.
#include <sys/sysctl.h>
#include <ucontext.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"
#include "engine/mid_engine.hpp"
#include "os/posix/breakpoint_signal.hpp"

namespace shng::detail::bp {
    namespace {
        /// The T bit of cpsr: Thumb state.
        constexpr std::uint32_t k_t_bit = 0x20;
        /// N, Z, C, V, Q and GE, as MRS APSR reads them.
        constexpr std::uint32_t k_apsr_flags = 0xF80F'0000U;

        /// under_freebsd32() once read: 0 not yet, 1 for a native kernel, 2 for freebsd32.
        constinit std::atomic<std::uint8_t> g_freebsd32 {0};
        static_assert(std::atomic<std::uint8_t>::is_always_lock_free);

        /// r0-r12 in the context, in the order of __gregs.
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
        static_assert(_REG_R12 == 12);

        static_assert(offsetof(context, d15) - offsetof(context, d0) ==
                      15 * sizeof(shng::arm32::dreg));
        static_assert(offsetof(context, d31) - offsetof(context, d16) ==
                      15 * sizeof(shng::arm32::dreg));
        static_assert(sizeof(mcontext_vfp_t {}.mcv_reg) == 32 * sizeof(std::uint64_t));

        /// The frame's VFP block, or null if it has none.
        auto vfp(const ucontext_t &uc) -> mcontext_vfp_t * {
            const mcontext_t &m = uc.uc_mcontext;
            if (m.mc_vfp_size != sizeof(mcontext_vfp_t) || m.mc_vfp_ptr == nullptr) {
                return nullptr;
            }
            return static_cast<mcontext_vfp_t *>(m.mc_vfp_ptr);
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

    auto under_freebsd32() -> bool {
        std::uint8_t v = g_freebsd32.load(std::memory_order_relaxed);
        if (v == 0) {
            // An arm64 kernel lists aarch64 among the architectures it runs; a 32-bit kernel
            // only its own (sysctl_kern_supported_archs in sys/kern/kern_mib.c).
            std::array<char, 64> archs {};
            std::size_t          len = archs.size() - 1;
            const bool           arm64 =
                sysctlbyname("kern.supported_archs", archs.data(), &len, nullptr, 0) == 0 &&
                std::string_view {archs.data()}.contains("aarch64");
            v = arm64 ? 2 : 1;
            g_freebsd32.store(v, std::memory_order_relaxed);
        }
        return v == 2;
    }

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // An unclaimed undefined instruction is sent as SIGILL with the saved pc on it: with
        // ILL_ILLOPC by a native kernel (undefinedinstruction in sys/arm/arm/undefined.c), with
        // ILL_ILLTRP and an unreliable si_addr by freebsd32 (do_el0_sync and undef_insn in
        // sys/arm64/arm64/trap.c and undefined.c). Bit 0 carries the state it was taken in, which
        // decides how the instruction there is read.
        if (info.si_signo != SIGILL || (info.si_code != ILL_ILLOPC && info.si_code != ILL_ILLTRP)) {
            return 0;
        }
        const auto &gr = uc.uc_mcontext.__gregs;
        const auto  pc = static_cast<std::uintptr_t>(gr[_REG_PC]);
        return pc | ((gr[_REG_CPSR] & k_t_bit) != 0 ? 1U : 0U);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &gr = native.uc_mcontext.__gregs;
        for (std::size_t n = 0; n < k_ctx_gprs.size(); ++n) {
            // Index bounded by the loop; __gregs is the system's C array.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            ctx.*k_ctx_gprs.at(n) = gr[n];
        }
        ctx.sp = gr[_REG_SP];
        ctx.lr = gr[_REG_LR];
        // The slot runs in the target's state, which bit 0 of its entry names.
        ctx.pc   = static_cast<std::uint32_t>(slot_entry & ~std::uintptr_t {1});
        ctx.cpsr = (gr[_REG_CPSR] & k_apsr_flags) | ((slot_entry & 1U) != 0 ? k_t_bit : 0U);
        if (const mcontext_vfp_t *v = vfp(native); v != nullptr) {
            std::memcpy(d_regs(ctx), &v->mcv_reg[0], d_bytes());
            ctx.fpscr = v->mcv_fpscr;
        }
    }

    void store(const context &ctx, native_context &native) {
        auto &gr = native.uc_mcontext.__gregs;
        for (std::size_t n = 0; n < k_ctx_gprs.size(); ++n) {
            // As above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            gr[n] = ctx.*k_ctx_gprs.at(n);
        }
        gr[_REG_LR] = ctx.lr;
        // As the mid-hook stub resumes: pc without bit 0, in the state of the T bit.
        gr[_REG_PC]                  = ctx.pc & ~std::uint32_t {1};
        constexpr std::uint32_t ours = k_apsr_flags | k_t_bit;
        gr[_REG_CPSR]                = (gr[_REG_CPSR] & ~ours) | (ctx.cpsr & ours);
        if (mcontext_vfp_t *v = vfp(native); v != nullptr) {
            std::memcpy(&v->mcv_reg[0], d_regs(ctx), d_bytes());
            v->mcv_fpscr = ctx.fpscr;
        }
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.__gregs[_REG_SP] = static_cast<__greg_t>(sp);
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(native.uc_mcontext.__gregs[_REG_SP]);
    }

    void sync_live_registers(const ucontext_t &uc) {
        if (!under_freebsd32()) {
            return;
        }
        // Allowed at EL0; leaves everything but N, Z, C, V, Q and GE alone.
        const auto flags = static_cast<std::uint32_t>(uc.uc_mcontext.__gregs[_REG_CPSR]);
        __asm__ volatile("msr APSR_nzcvqg, %0" : : "r"(flags) : "cc", "memory");
    }
} // namespace shng::detail::bp
