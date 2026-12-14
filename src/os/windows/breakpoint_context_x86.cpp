// Windows x86 and x64: the CONTEXT of a trapped thread <-> shng::context.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <windows.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"

namespace shng::detail::bp {
    namespace {
#ifdef SHNG_ARCH_X64
        /// xmm0-xmm15 are the first 256 bytes of the context, in order.
        constexpr std::size_t k_xmm_bytes = 16 * sizeof(x86::xmm);
        static_assert(offsetof(context, xmm0) == 0);
        static_assert(offsetof(context, rflags) == k_xmm_bytes);
        // Xmm0-Xmm15 name the XMM part of the FXSAVE image in FltSave, in order.
        static_assert(sizeof(M128A) == sizeof(x86::xmm));
        static_assert(offsetof(CONTEXT, Xmm15) - offsetof(CONTEXT, Xmm0) == 15 * sizeof(M128A));
        static_assert(offsetof(CONTEXT, Xmm0) == offsetof(CONTEXT, FltSave.XmmRegisters));

        /// xmm0-xmm15 in `native`, or null if it does not carry them. The context of an
        /// exception does.
        template<class Context>
        auto xmm_area(Context &native) -> decltype(&native.Xmm0) {
            if ((native.ContextFlags & CONTEXT_FLOATING_POINT) != CONTEXT_FLOATING_POINT) {
                return nullptr;
            }
            return &native.Xmm0;
        }
#else
        /// xmm0-xmm7 are the first 128 bytes of the context, in order.
        constexpr std::size_t k_xmm_bytes = 8 * sizeof(x86::xmm);
        static_assert(offsetof(context, xmm0) == 0);
        static_assert(offsetof(context, eflags) == k_xmm_bytes);
        /// ExtendedRegisters is an FXSAVE image; its XMM registers start here.
        constexpr std::size_t k_fxsave_xmm = 160;
        static_assert(sizeof(CONTEXT {}.ExtendedRegisters) >= k_fxsave_xmm + k_xmm_bytes);

        /// xmm0-xmm7 in `native`, or null if it does not carry them (a CPU or system without
        /// FXSR).
        template<class Context>
        auto xmm_area(Context &native) -> decltype(&native.ExtendedRegisters[0]) {
            if ((native.ContextFlags & CONTEXT_EXTENDED_REGISTERS) != CONTEXT_EXTENDED_REGISTERS) {
                return nullptr;
            }
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            return &native.ExtendedRegisters[k_fxsave_xmm];
        }
#endif
    } // namespace

#ifdef SHNG_ARCH_X64
    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        if (const auto *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(&ctx.xmm0, xmm, k_xmm_bytes);
        } else {
            std::memset(&ctx.xmm0, 0, k_xmm_bytes);
        }
        ctx.rflags         = native.EFlags;
        ctx.r15            = native.R15;
        ctx.r14            = native.R14;
        ctx.r13            = native.R13;
        ctx.r12            = native.R12;
        ctx.r11            = native.R11;
        ctx.r10            = native.R10;
        ctx.r9             = native.R9;
        ctx.r8             = native.R8;
        ctx.rdi            = native.Rdi;
        ctx.rsi            = native.Rsi;
        ctx.rdx            = native.Rdx;
        ctx.rcx            = native.Rcx;
        ctx.rbx            = native.Rbx;
        ctx.rax            = native.Rax;
        ctx.rbp            = native.Rbp;
        ctx.rsp            = native.Rsp;
        ctx.trampoline_rsp = reinterpret_cast<std::uintptr_t>(&ctx.rip);
        ctx.rip            = slot_entry;
    }

    void store(const context &ctx, native_context &native) {
        if (auto *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(xmm, &ctx.xmm0, k_xmm_bytes);
        }
        // EFlags is 32 bits wide; the system takes only the user-settable bits from it.
        native.EFlags = static_cast<DWORD>(ctx.rflags);
        native.R15    = ctx.r15;
        native.R14    = ctx.r14;
        native.R13    = ctx.r13;
        native.R12    = ctx.r12;
        native.R11    = ctx.r11;
        native.R10    = ctx.r10;
        native.R9     = ctx.r9;
        native.R8     = ctx.r8;
        native.Rdi    = ctx.rdi;
        native.Rsi    = ctx.rsi;
        native.Rdx    = ctx.rdx;
        native.Rcx    = ctx.rcx;
        native.Rbx    = ctx.rbx;
        native.Rax    = ctx.rax;
        native.Rbp    = ctx.rbp;
        native.Rip    = ctx.rip;
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.Rsp = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.Rsp;
    }
#else
    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        if (const auto *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(&ctx.xmm0, xmm, k_xmm_bytes);
        } else {
            std::memset(&ctx.xmm0, 0, k_xmm_bytes);
        }
        ctx.eflags         = native.EFlags;
        ctx.edi            = native.Edi;
        ctx.esi            = native.Esi;
        ctx.edx            = native.Edx;
        ctx.ecx            = native.Ecx;
        ctx.ebx            = native.Ebx;
        ctx.eax            = native.Eax;
        ctx.ebp            = native.Ebp;
        ctx.esp            = native.Esp;
        ctx.trampoline_esp = reinterpret_cast<std::uintptr_t>(&ctx.eip);
        ctx.eip            = slot_entry;
    }

    void store(const context &ctx, native_context &native) {
        if (auto *xmm = xmm_area(native); xmm != nullptr) {
            std::memcpy(xmm, &ctx.xmm0, k_xmm_bytes);
        }
        // The system takes only the user-settable flag bits from this.
        native.EFlags = ctx.eflags;
        native.Edi    = ctx.edi;
        native.Esi    = ctx.esi;
        native.Edx    = ctx.edx;
        native.Ecx    = ctx.ecx;
        native.Ebx    = ctx.ebx;
        native.Eax    = ctx.eax;
        native.Ebp    = ctx.ebp;
        native.Eip    = ctx.eip;
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.Esp = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.Esp;
    }
#endif
} // namespace shng::detail::bp
