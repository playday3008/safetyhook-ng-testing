// FreeBSD x86 and x64: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext is the trap frame (sys/x86/include/ucontext.h, releng/15.1): mc_rdi .. mc_r15,
// mc_rip, mc_rflags and mc_rsp on amd64, mc_edi .. mc_eax, mc_eip, mc_eflags and mc_esp on i386
// (a 32-bit process under an amd64 kernel gets the same layout from ia32_get_mcontext in
// sys/amd64/ia32/ia32_signal.c). sigreturn copies them back, except that it refuses a context
// whose flags differ from the trapped ones outside PSL_USERCHANGE (EFL_SECURE), so only those
// bits of the callback's flags are written.
//
// mc_fpstate is the FXSAVE image whenever mc_fpformat is _MC_FPFMT_XMM, which an amd64 kernel
// always reports (fpuformat()), with xmm0-xmm15 (i386: xmm0-xmm7) at byte 160. sendsig fills it
// for every signal and sigreturn reloads the registers from it unless mc_ownedfp is
// _MC_FPOWNED_NONE (set_fpcontext in sys/amd64/amd64/exec_machdep.c, ia32_set_fpcontext). With
// XSAVE the header that follows the image says which components to restore; fpugetregs fills
// every component the frame lacks and sets its bit (sys/amd64/amd64/fpu.c), so the SSE bit is
// always set and the legacy image is what the XMM registers come back from. A frame without the
// image (_MC_FPFMT_NODEV or _MC_FPFMT_387 on an i386 kernel, or _MC_FPOWNED_NONE) reads every
// xmm register as zero and is not written.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <machine/psl.h>
#include <ucontext.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"
#include "os/posix/breakpoint_signal.hpp"
#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::bp {
    namespace {
        /// `INT3` is one byte, and the kernel reports the address after it.
        constexpr std::uintptr_t k_trap_size = 1;
        /// Where the XMM registers start in the FXSAVE image.
        constexpr std::size_t k_xmm_at = 160;

        static_assert(offsetof(context, xmm0) == 0);
#ifdef SHNG_ARCH_X64
        constexpr std::size_t k_xmm_bytes = 16 * sizeof(x86::xmm);
        static_assert(offsetof(context, rflags) == k_xmm_bytes);
#else
        constexpr std::size_t k_xmm_bytes = 8 * sizeof(x86::xmm);
        static_assert(offsetof(context, eflags) == k_xmm_bytes);
#endif
        static_assert(k_xmm_at + k_xmm_bytes <= sizeof(mcontext_t {}.mc_fpstate));

        /// The XMM registers in the frame's FXSAVE image, or null if sigreturn would not
        /// restore them from there.
        auto xmm_area(const ucontext_t &uc) -> void * {
            const mcontext_t &m = uc.uc_mcontext;
            if (m.mc_fpformat != _MC_FPFMT_XMM || m.mc_ownedfp == _MC_FPOWNED_NONE) {
                return nullptr;
            }
            // The image is written by the kernel and read back by sigreturn in place.
            // NOLINTBEGIN(cppcoreguidelines-pro-type-const-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
            auto *fp =
                const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(&m.mc_fpstate));
            return fp + k_xmm_at;
            // NOLINTEND(cppcoreguidelines-pro-type-const-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }

        /// `saved` with the bits sigreturn lets a handler change taken from `wanted`.
        auto user_flags(std::uintptr_t saved, std::uintptr_t wanted) -> std::uintptr_t {
            constexpr std::uintptr_t k_user = PSL_USERCHANGE;
            return (saved & ~k_user) | (wanted & k_user);
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // A user-mode INT3 (T_BPTFLT) is sent as SIGTRAP with TRAP_BRKPT and the address after
        // it, which the kernel does not rewind (trap() in sys/amd64/amd64/trap.c and
        // sys/i386/i386/trap.c). A #DB is TRAP_TRACE, and a process cannot queue any code but
        // SI_QUEUE, so TRAP_BRKPT comes from the kernel.
        if (info.si_signo != SIGTRAP || info.si_code != TRAP_BRKPT) {
            return 0;
        }
        return freeze::ip(uc) - k_trap_size;
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        if (const void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(&ctx.xmm0, xmm, k_xmm_bytes);
        } else {
            std::memset(&ctx.xmm0, 0, k_xmm_bytes);
        }
        const mcontext_t &m = native.uc_mcontext;
#ifdef SHNG_ARCH_X64
        ctx.rflags         = static_cast<std::uintptr_t>(m.mc_rflags);
        ctx.r15            = static_cast<std::uintptr_t>(m.mc_r15);
        ctx.r14            = static_cast<std::uintptr_t>(m.mc_r14);
        ctx.r13            = static_cast<std::uintptr_t>(m.mc_r13);
        ctx.r12            = static_cast<std::uintptr_t>(m.mc_r12);
        ctx.r11            = static_cast<std::uintptr_t>(m.mc_r11);
        ctx.r10            = static_cast<std::uintptr_t>(m.mc_r10);
        ctx.r9             = static_cast<std::uintptr_t>(m.mc_r9);
        ctx.r8             = static_cast<std::uintptr_t>(m.mc_r8);
        ctx.rdi            = static_cast<std::uintptr_t>(m.mc_rdi);
        ctx.rsi            = static_cast<std::uintptr_t>(m.mc_rsi);
        ctx.rdx            = static_cast<std::uintptr_t>(m.mc_rdx);
        ctx.rcx            = static_cast<std::uintptr_t>(m.mc_rcx);
        ctx.rbx            = static_cast<std::uintptr_t>(m.mc_rbx);
        ctx.rax            = static_cast<std::uintptr_t>(m.mc_rax);
        ctx.rbp            = static_cast<std::uintptr_t>(m.mc_rbp);
        ctx.rsp            = static_cast<std::uintptr_t>(m.mc_rsp);
        ctx.trampoline_rsp = reinterpret_cast<std::uintptr_t>(&ctx.rip);
        ctx.rip            = slot_entry;
#else
        ctx.eflags = static_cast<std::uintptr_t>(m.mc_eflags);
        ctx.edi    = static_cast<std::uintptr_t>(m.mc_edi);
        ctx.esi    = static_cast<std::uintptr_t>(m.mc_esi);
        ctx.edx    = static_cast<std::uintptr_t>(m.mc_edx);
        ctx.ecx    = static_cast<std::uintptr_t>(m.mc_ecx);
        ctx.ebx    = static_cast<std::uintptr_t>(m.mc_ebx);
        ctx.eax    = static_cast<std::uintptr_t>(m.mc_eax);
        ctx.ebp    = static_cast<std::uintptr_t>(m.mc_ebp);
        // sigreturn restores esp from this one; mc_isp is the kernel's own.
        ctx.esp            = static_cast<std::uintptr_t>(m.mc_esp);
        ctx.trampoline_esp = reinterpret_cast<std::uintptr_t>(&ctx.eip);
        ctx.eip            = slot_entry;
#endif
    }

    void store(const context &ctx, native_context &native) {
        if (void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(xmm, &ctx.xmm0, k_xmm_bytes);
        }
        mcontext_t &m = native.uc_mcontext;
#ifdef SHNG_ARCH_X64
        m.mc_rflags = static_cast<__register_t>(
            user_flags(static_cast<std::uintptr_t>(m.mc_rflags), ctx.rflags));
        m.mc_r15 = static_cast<__register_t>(ctx.r15);
        m.mc_r14 = static_cast<__register_t>(ctx.r14);
        m.mc_r13 = static_cast<__register_t>(ctx.r13);
        m.mc_r12 = static_cast<__register_t>(ctx.r12);
        m.mc_r11 = static_cast<__register_t>(ctx.r11);
        m.mc_r10 = static_cast<__register_t>(ctx.r10);
        m.mc_r9  = static_cast<__register_t>(ctx.r9);
        m.mc_r8  = static_cast<__register_t>(ctx.r8);
        m.mc_rdi = static_cast<__register_t>(ctx.rdi);
        m.mc_rsi = static_cast<__register_t>(ctx.rsi);
        m.mc_rdx = static_cast<__register_t>(ctx.rdx);
        m.mc_rcx = static_cast<__register_t>(ctx.rcx);
        m.mc_rbx = static_cast<__register_t>(ctx.rbx);
        m.mc_rax = static_cast<__register_t>(ctx.rax);
        m.mc_rbp = static_cast<__register_t>(ctx.rbp);
        m.mc_rip = static_cast<__register_t>(ctx.rip);
#else
        m.mc_eflags = static_cast<__register_t>(
            user_flags(static_cast<std::uintptr_t>(m.mc_eflags), ctx.eflags));
        m.mc_edi = static_cast<__register_t>(ctx.edi);
        m.mc_esi = static_cast<__register_t>(ctx.esi);
        m.mc_edx = static_cast<__register_t>(ctx.edx);
        m.mc_ecx = static_cast<__register_t>(ctx.ecx);
        m.mc_ebx = static_cast<__register_t>(ctx.ebx);
        m.mc_eax = static_cast<__register_t>(ctx.eax);
        m.mc_ebp = static_cast<__register_t>(ctx.ebp);
        m.mc_eip = static_cast<__register_t>(ctx.eip);
#endif
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
#ifdef SHNG_ARCH_X64
        native.uc_mcontext.mc_rsp = static_cast<__register_t>(sp);
#else
        native.uc_mcontext.mc_esp = static_cast<__register_t>(sp);
#endif
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
#ifdef SHNG_ARCH_X64
        return static_cast<std::uintptr_t>(native.uc_mcontext.mc_rsp);
#else
        return static_cast<std::uintptr_t>(native.uc_mcontext.mc_esp);
#endif
    }
} // namespace shng::detail::bp
