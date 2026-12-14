// Windows ARM64: the CONTEXT of a trapped thread <-> shng::context.
//
// CONTEXT is ARM64_NT_CONTEXT (winnt.h): Cpsr, X0-X28, Fp, Lr as X[31], Sp, Pc, V[32] (16
// bytes each), Fpcr, Fpsr. Fpcr comes before Fpsr, the other way round from Linux. X18 holds
// the TEB; it is passed through like any other register.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <windows.h>

#include <shng/config.hpp>
#include <shng/context.hpp>

#include "engine/breakpoint_registry.hpp"

namespace shng::detail::bp {
    namespace {
        /// PSTATE.{N,Z,C,V}, as MRS NZCV reads them.
        constexpr std::uint64_t k_nzcv = 0xF000'0000U;
        /// PSTATE.BTYPE.
        constexpr std::uint64_t k_btype = 0x3U << 10U;

        constexpr std::size_t k_gpr_bytes = 31 * sizeof(std::uint64_t);
        constexpr std::size_t k_q_bytes   = 32 * sizeof(arm64::qreg);
        static_assert(offsetof(context, x0) == 0);
        static_assert(offsetof(context, x30) == 30 * sizeof(std::uint64_t));
        static_assert(offsetof(context, q31) - offsetof(context, q0) == 31 * sizeof(arm64::qreg));
        static_assert(sizeof(CONTEXT::X) == k_gpr_bytes);
        static_assert(sizeof(CONTEXT::V) == k_q_bytes);

        /// Whether `native` carries V0-V31, Fpcr and Fpsr. The context of an exception does.
        auto has_fp(const CONTEXT &native) -> bool {
            return (native.ContextFlags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
        }
    } // namespace

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        std::memcpy(&ctx.x0, &native.X[0], k_gpr_bytes);
        ctx.sp   = native.Sp;
        ctx.pc   = slot_entry;
        ctx.nzcv = native.Cpsr & k_nzcv;
        if (has_fp(native)) {
            ctx.fpsr = native.Fpsr;
            ctx.fpcr = native.Fpcr;
            std::memcpy(&ctx.q0, &native.V[0], k_q_bytes);
        } else {
            ctx.fpsr = 0;
            ctx.fpcr = 0;
            std::memset(&ctx.q0, 0, k_q_bytes);
        }
    }

    void store(const context &ctx, native_context &native) {
        std::memcpy(&native.X[0], &ctx.x0, k_gpr_bytes);
        native.Pc = ctx.pc;
        // The flags, and BTYPE cleared, as on Linux: the thread resumes where the handler
        // says, not through a branch.
        native.Cpsr = static_cast<DWORD>((native.Cpsr & ~(k_nzcv | k_btype)) | (ctx.nzcv & k_nzcv));
        if (has_fp(native)) {
            native.Fpsr = static_cast<DWORD>(ctx.fpsr);
            native.Fpcr = static_cast<DWORD>(ctx.fpcr);
            std::memcpy(&native.V[0], &ctx.q0, k_q_bytes);
        }
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.Sp = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.Sp;
    }
} // namespace shng::detail::bp
