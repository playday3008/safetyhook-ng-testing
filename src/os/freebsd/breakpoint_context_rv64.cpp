// FreeBSD RV64: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext (sys/riscv/include/ucontext.h, releng/15.1) holds mc_gpregs {gp_ra, gp_sp, gp_gp,
// gp_tp, gp_t[7], gp_s[12], gp_a[8], gp_sepc, gp_sstatus}, the arrays in ABI-name order (t0-t6,
// s0-s11, a0-a7; sys/riscv/riscv/exception.S), and mc_fpregs {fp_x[32][2], fp_fcsr}, with the D
// value of fn in fp_x[n][0], valid while mc_flags has _MC_FP_VALID. get_mcontext fills them at
// every signal, but get_fpcontext only for a thread that has used the FPU (PCB_FP_STARTED).
// sigreturn (set_mcontext in sys/riscv/riscv/exec_machdep.c) restores ra, sp, gp, sepc, t, s and
// a, but not tp, and refuses an sstatus changed outside a few user bits, so gp_sstatus is left
// as it is. A frame without _MC_FP_VALID reads f0-f31 and fcsr as zero.
//
// store() always writes the FP registers and marks them valid, with fp_flags PCB_FP_STARTED
// for a frame that had none. Otherwise a callback that computes in FP registers on a thread whose
// FPU never started would leave it unusable: the callback's first FP instruction starts the FPU
// (PCB_FP_STARTED, in do_trap_user in sys/riscv/riscv/trap.c), set_fpcontext then turns FS off
// for a frame without _MC_FP_VALID but keeps the flag, and the thread's next FP instruction is
// sent SIGILL. Marked started, it resumes with the callback's values (zero unless written).
//
// The FP registers do not come back from the frame on their own. set_fpcontext copies the frame
// into the PCB and marks the FPU state clean, but the registers are loaded from the PCB only
// when the thread is switched in (cpu_switch and cpu_throw in sys/riscv/riscv/swtch.S), and
// sendsig leaves the thread's FPU state live in the handler. So unless the thread happens to be
// switched out on its way back, it resumes with whatever is in the registers when sigreturn
// runs: a callback's writes would be lost, and a callback (or any handler) that computes in FP
// registers would hand them to the thread. sync_live_registers(), which the handlers call last,
// therefore loads f0-f31 and fcsr from a valid frame itself: nothing after it on the way to
// sigreturn uses an FP register (the handler's epilogue, and libthr's handle_signal and
// thr_sighandler, are integer code), and a switch in between saves and restores what it loaded.
// The PCB then holds the same values.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <sys/types.h>
// sys/types.h first: machine/pcb.h needs its types.
#include <machine/pcb.h>
#include <ucontext.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/posix/breakpoint_signal.hpp"

// Loads f0-f31 from a0 laid out as fpregs.fp_x (16 bytes per register, the value in the first 8)
// and fcsr from a1. A leaf that touches no other register,
// so no compiler-generated save or restore can undo the load of the callee-saved fs0-fs11.
extern "C" void shng_freebsd_rv64_load_fp(const void *f, std::uint64_t fcsr);
__asm__(".pushsection .text.shng_freebsd_rv64_load_fp,\"ax\",@progbits\n"
        ".p2align 2\n"
        ".globl shng_freebsd_rv64_load_fp\n"
        ".hidden shng_freebsd_rv64_load_fp\n"
        ".type shng_freebsd_rv64_load_fp, @function\n"
        "shng_freebsd_rv64_load_fp:\n"
        "fld f0, 0(a0)\n"
        "fld f1, 16(a0)\n"
        "fld f2, 32(a0)\n"
        "fld f3, 48(a0)\n"
        "fld f4, 64(a0)\n"
        "fld f5, 80(a0)\n"
        "fld f6, 96(a0)\n"
        "fld f7, 112(a0)\n"
        "fld f8, 128(a0)\n"
        "fld f9, 144(a0)\n"
        "fld f10, 160(a0)\n"
        "fld f11, 176(a0)\n"
        "fld f12, 192(a0)\n"
        "fld f13, 208(a0)\n"
        "fld f14, 224(a0)\n"
        "fld f15, 240(a0)\n"
        "fld f16, 256(a0)\n"
        "fld f17, 272(a0)\n"
        "fld f18, 288(a0)\n"
        "fld f19, 304(a0)\n"
        "fld f20, 320(a0)\n"
        "fld f21, 336(a0)\n"
        "fld f22, 352(a0)\n"
        "fld f23, 368(a0)\n"
        "fld f24, 384(a0)\n"
        "fld f25, 400(a0)\n"
        "fld f26, 416(a0)\n"
        "fld f27, 432(a0)\n"
        "fld f28, 448(a0)\n"
        "fld f29, 464(a0)\n"
        "fld f30, 480(a0)\n"
        "fld f31, 496(a0)\n"
        "fscsr a1\n"
        "ret\n"
        ".size shng_freebsd_rv64_load_fp, . - shng_freebsd_rv64_load_fp\n"
        ".popsection");

namespace shng::detail::bp {
    namespace {
        static_assert(offsetof(context, x31) == 31 * sizeof(std::uint64_t));
        static_assert(offsetof(context, f31) - offsetof(context, f0) == 31 * sizeof(std::uint64_t));
        static_assert(sizeof(mcontext_t {}.mc_gpregs.gp_t) == 7 * sizeof(__register_t));
        static_assert(sizeof(mcontext_t {}.mc_gpregs.gp_s) == 12 * sizeof(__register_t));
        static_assert(sizeof(mcontext_t {}.mc_gpregs.gp_a) == 8 * sizeof(__register_t));

        /// Where register `n` of the consecutive 64-bit fields from `first` (x0 or f0) is.
        auto field(context &ctx, std::size_t first, std::size_t n) -> std::uint8_t * {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return reinterpret_cast<std::uint8_t *>(&ctx) + first + (n * sizeof(std::uint64_t));
        }

        auto field(const context &ctx, std::size_t first, std::size_t n) -> const std::uint8_t * {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return reinterpret_cast<const std::uint8_t *>(&ctx) + first +
                   (n * sizeof(std::uint64_t));
        }

        void put(context &ctx, std::size_t first, std::size_t n, std::uint64_t value) {
            std::memcpy(field(ctx, first, n), &value, sizeof(value));
        }

        auto get(const context &ctx, std::size_t first, std::size_t n) -> std::uint64_t {
            std::uint64_t value = 0;
            std::memcpy(&value, field(ctx, first, n), sizeof(value));
            return value;
        }

        constexpr std::size_t k_x = offsetof(context, x0);
        constexpr std::size_t k_f = offsetof(context, f0);

        /// Where xn (n >= 1) is in the saved registers.
        auto saved(gpregs &g, std::size_t n) -> __register_t & {
            // Indices bounded by the ranges each branch covers.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index)
            if (n >= 28) {
                return g.gp_t[n - 25]; // t3-t6
            }
            if (n >= 18) {
                return g.gp_s[n - 16]; // s2-s11
            }
            if (n >= 10) {
                return g.gp_a[n - 10]; // a0-a7
            }
            if (n >= 8) {
                return g.gp_s[n - 8]; // s0-s1
            }
            if (n >= 5) {
                return g.gp_t[n - 5]; // t0-t2
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index)
            switch (n) {
                case 1:
                    return g.gp_ra;
                case 2:
                    return g.gp_sp;
                case 3:
                    return g.gp_gp;
                default:
                    return g.gp_tp;
            }
        }

        auto saved(const gpregs &g, std::size_t n) -> __register_t {
            // Read-only use of the overload above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
            return saved(const_cast<gpregs &>(g), n);
        }

        constexpr std::size_t k_sp = 2;

        auto fp_valid(const ucontext_t &uc) -> bool {
            return (uc.uc_mcontext.mc_flags & _MC_FP_VALID) != 0;
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // A user EBREAK or C.EBREAK (SCAUSE_BREAKPOINT) is sent as SIGTRAP with TRAP_BRKPT and
        // sepc on the trap, with no probe filtering (do_trap_user in sys/riscv/riscv/trap.c). A
        // process cannot queue any code but SI_QUEUE.
        if (info.si_signo != SIGTRAP || info.si_code != TRAP_BRKPT) {
            return 0;
        }
        return static_cast<std::uintptr_t>(uc.uc_mcontext.mc_gpregs.gp_sepc);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &m = native.uc_mcontext;
        ctx.x0        = 0;
        for (std::size_t n = 1; n < 32; ++n) {
            put(ctx, k_x, n, static_cast<std::uint64_t>(saved(m.mc_gpregs, n)));
        }
        ctx.pc = slot_entry;
        for (std::size_t n = 0; n < 32; ++n) {
            // Index bounded by the loop.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            put(ctx, k_f, n, fp_valid(native) ? m.mc_fpregs.fp_x[n][0] : 0);
        }
        ctx.fcsr = fp_valid(native) ? m.mc_fpregs.fp_fcsr : 0;
    }

    void store(const context &ctx, native_context &native) {
        auto &m = native.uc_mcontext;
        for (std::size_t n = 1; n < 32; ++n) {
            // tp is written too, though sigreturn does not restore it.
            if (n != k_sp) {
                saved(m.mc_gpregs, n) = static_cast<__register_t>(get(ctx, k_x, n));
            }
        }
        m.mc_gpregs.gp_sepc = static_cast<__register_t>(ctx.pc);
        if (!fp_valid(native)) {
            m.mc_flags |= _MC_FP_VALID;
            m.mc_fpregs.fp_flags = PCB_FP_STARTED;
        }
        for (std::size_t n = 0; n < 32; ++n) {
            // Index bounded by the loop.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            m.mc_fpregs.fp_x[n][0] = get(ctx, k_f, n);
        }
        m.mc_fpregs.fp_fcsr = ctx.fcsr;
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.mc_gpregs.gp_sp = static_cast<__register_t>(sp);
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(native.uc_mcontext.mc_gpregs.gp_sp);
    }

    void sync_live_registers(const ucontext_t &uc) {
        if (fp_valid(uc)) {
            shng_freebsd_rv64_load_fp(&uc.uc_mcontext.mc_fpregs.fp_x[0][0],
                                      uc.uc_mcontext.mc_fpregs.fp_fcsr);
        }
    }
} // namespace shng::detail::bp
