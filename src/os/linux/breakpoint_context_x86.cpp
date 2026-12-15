// Linux x86 and x64: the saved register state of a trapped thread <-> shng::context.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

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

        auto reg(const ucontext_t &uc, int index) -> std::uintptr_t {
            // Index is a REG_ constant.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[index]);
        }

        void set_reg(ucontext_t &uc, int index, std::uintptr_t value) {
            // Index is a REG_ constant.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            uc.uc_mcontext.gregs[index] = static_cast<greg_t>(value);
        }

#ifdef SHNG_ARCH_X64
        /// xmm0-xmm15 are the first 256 bytes of the context, in order.
        constexpr std::size_t k_xmm_bytes = 16 * sizeof(x86::xmm);
        static_assert(offsetof(context, xmm0) == 0);
        static_assert(offsetof(context, rflags) == k_xmm_bytes);

        /// xmm0-xmm15 in the FXSAVE image the kernel saved, or null. The kernel always points
        /// fpregs at one for a signal it delivers; sigreturn reloads the registers from it.
        auto xmm_area(const ucontext_t &uc) -> void * {
            auto *fp = uc.uc_mcontext.fpregs;
            if (fp == nullptr) {
                return nullptr;
            }
            static_assert(sizeof(fp->_xmm) == k_xmm_bytes);
            return &fp->_xmm;
        }
#else
        /// xmm0-xmm7 are the first 128 bytes of the context, in order.
        constexpr std::size_t k_xmm_bytes = 8 * sizeof(x86::xmm);
        static_assert(offsetof(context, xmm0) == 0);
        static_assert(offsetof(context, eflags) == k_xmm_bytes);

        // The i386 frame's FPU state is the 112-byte FSAVE-format header, whose last two
        // bytes are a magic that says whether the FXSAVE image follows it. glibc and musl
        // declare only the header (with status and magic folded into one 32-bit `status`), so
        // the image is reached by offset, as in the kernel's struct _fpstate_32.
        constexpr std::size_t   k_fpstate_magic = 110;
        constexpr std::size_t   k_fpstate_xmm   = 272;
        constexpr std::uint16_t k_magic_no_fxsr = 0xFFFF;
        static_assert(sizeof(*fpregset_t {}) == 112);

        /// xmm0-xmm7 in the FXSAVE image after the FSAVE header, or null if the frame has none
        /// (a CPU without FXSR).
        auto xmm_area(const ucontext_t &uc) -> void * {
            auto *fp = reinterpret_cast<std::uint8_t *>(uc.uc_mcontext.fpregs);
            if (fp == nullptr) {
                return nullptr;
            }
            std::uint16_t magic {};
            std::memcpy(&magic, fp + k_fpstate_magic, sizeof(magic));
            if (magic == k_magic_no_fxsr) {
                return nullptr;
            }
            return fp + k_fpstate_xmm;
        }
#endif
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // A user-mode INT3 goes through force_sig(SIGTRAP), which reports SI_KERNEL (not
        // TRAP_BRKPT, which here means a #DB with nothing in DR6) and no si_addr. The saved ip
        // is the only locator.
        if (info.si_signo != SIGTRAP || info.si_code != SI_KERNEL) {
            return 0;
        }
        return freeze::ip(uc) - k_trap_size;
    }

    void resume_at_slot(ucontext_t &uc, std::uintptr_t slot_entry) {
        freeze::set_ip(uc, slot_entry);
    }

#ifdef SHNG_ARCH_X64
    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        if (const void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(&ctx.xmm0, xmm, k_xmm_bytes);
        } else {
            std::memset(&ctx.xmm0, 0, k_xmm_bytes);
        }
        ctx.rflags         = reg(native, REG_EFL);
        ctx.r15            = reg(native, REG_R15);
        ctx.r14            = reg(native, REG_R14);
        ctx.r13            = reg(native, REG_R13);
        ctx.r12            = reg(native, REG_R12);
        ctx.r11            = reg(native, REG_R11);
        ctx.r10            = reg(native, REG_R10);
        ctx.r9             = reg(native, REG_R9);
        ctx.r8             = reg(native, REG_R8);
        ctx.rdi            = reg(native, REG_RDI);
        ctx.rsi            = reg(native, REG_RSI);
        ctx.rdx            = reg(native, REG_RDX);
        ctx.rcx            = reg(native, REG_RCX);
        ctx.rbx            = reg(native, REG_RBX);
        ctx.rax            = reg(native, REG_RAX);
        ctx.rbp            = reg(native, REG_RBP);
        ctx.rsp            = reg(native, REG_RSP);
        ctx.trampoline_rsp = reinterpret_cast<std::uintptr_t>(&ctx.rip);
        ctx.rip            = slot_entry;
    }

    void store(const context &ctx, native_context &native) {
        if (void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(xmm, &ctx.xmm0, k_xmm_bytes);
        }
        // sigreturn takes only the user-settable flag bits from this.
        set_reg(native, REG_EFL, ctx.rflags);
        set_reg(native, REG_R15, ctx.r15);
        set_reg(native, REG_R14, ctx.r14);
        set_reg(native, REG_R13, ctx.r13);
        set_reg(native, REG_R12, ctx.r12);
        set_reg(native, REG_R11, ctx.r11);
        set_reg(native, REG_R10, ctx.r10);
        set_reg(native, REG_R9, ctx.r9);
        set_reg(native, REG_R8, ctx.r8);
        set_reg(native, REG_RDI, ctx.rdi);
        set_reg(native, REG_RSI, ctx.rsi);
        set_reg(native, REG_RDX, ctx.rdx);
        set_reg(native, REG_RCX, ctx.rcx);
        set_reg(native, REG_RBX, ctx.rbx);
        set_reg(native, REG_RAX, ctx.rax);
        set_reg(native, REG_RBP, ctx.rbp);
        set_reg(native, REG_RIP, ctx.rip);
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        set_reg(native, REG_RSP, sp);
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return reg(native, REG_RSP);
    }
#else
    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        if (const void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(&ctx.xmm0, xmm, k_xmm_bytes);
        } else {
            std::memset(&ctx.xmm0, 0, k_xmm_bytes);
        }
        ctx.eflags = reg(native, REG_EFL);
        ctx.edi    = reg(native, REG_EDI);
        ctx.esi    = reg(native, REG_ESI);
        ctx.edx    = reg(native, REG_EDX);
        ctx.ecx    = reg(native, REG_ECX);
        ctx.ebx    = reg(native, REG_EBX);
        ctx.eax    = reg(native, REG_EAX);
        ctx.ebp    = reg(native, REG_EBP);
        // sigreturn restores esp from this one; REG_UESP is only a copy.
        ctx.esp            = reg(native, REG_ESP);
        ctx.trampoline_esp = reinterpret_cast<std::uintptr_t>(&ctx.eip);
        ctx.eip            = slot_entry;
    }

    void store(const context &ctx, native_context &native) {
        if (void *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(xmm, &ctx.xmm0, k_xmm_bytes);
        }
        // sigreturn takes only the user-settable flag bits from this.
        set_reg(native, REG_EFL, ctx.eflags);
        set_reg(native, REG_EDI, ctx.edi);
        set_reg(native, REG_ESI, ctx.esi);
        set_reg(native, REG_EDX, ctx.edx);
        set_reg(native, REG_ECX, ctx.ecx);
        set_reg(native, REG_EBX, ctx.ebx);
        set_reg(native, REG_EAX, ctx.eax);
        set_reg(native, REG_EBP, ctx.ebp);
        set_reg(native, REG_EIP, ctx.eip);
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        set_reg(native, REG_ESP, sp);
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return reg(native, REG_ESP);
    }
#endif
} // namespace shng::detail::bp
