// Linux RV64: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext is the kernel's struct sigcontext: sc_regs (user_regs_struct, 32 unsigned longs:
// pc at index 0, then x1-x31, so index n is xn for n >= 1), then the FP union, whose D layout
// is f[32] as 64-bit values followed by a 32-bit fcsr. glibc and musl both name these
// __gregs and __fpregs.__d.{__f, __fcsr} and place them at the kernel's offsets. The kernel
// writes the FP area in the D layout whenever the CPU has F or D, which this library requires
// (config.hpp), and rt_sigreturn reads it back from there; nothing past __fcsr is touched,
// since sigreturn checks the extension header that follows it. There is no status register in
// the frame, and the vector state lives beyond mcontext and is left alone.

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
        constexpr std::size_t k_pc = 0;
        constexpr std::size_t k_sp = 2;

        static_assert(sizeof(mcontext_t {}.__gregs) == 32 * sizeof(std::uint64_t));
        static_assert(sizeof(mcontext_t {}.__fpregs.__d.__f) == 32 * sizeof(std::uint64_t));
        static_assert(offsetof(context, x31) == 31 * sizeof(std::uint64_t));
        static_assert(offsetof(context, f31) - offsetof(context, f0) == 31 * sizeof(std::uint64_t));

        /// x0-x31 of `ctx`, by number.
        auto x(context &ctx, std::size_t n) -> std::uint64_t & {
            // x0-x31 are consecutive fields.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return (&ctx.x0)[n];
        }

        auto x(const context &ctx, std::size_t n) -> std::uint64_t {
            // As above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return (&ctx.x0)[n];
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // A user EBREAK goes to do_trap_break, which sends SIGTRAP with TRAP_BRKPT; while the
        // process has uprobes, handle_swbp sends it with SI_KERNEL instead (and no address).
        // Either way the saved pc is on the EBREAK itself.
        if (info.si_signo != SIGTRAP || (info.si_code != TRAP_BRKPT && info.si_code != SI_KERNEL)) {
            return 0;
        }
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[k_pc]);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &m = native.uc_mcontext;
        ctx.x0        = 0;
        for (std::size_t n = 1; n < 32; ++n) {
            // Index bounded by the loop.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
            x(ctx, n) = m.__gregs[n];
        }
        ctx.pc = slot_entry;
        std::memcpy(&ctx.f0, &m.__fpregs.__d.__f[0], sizeof(m.__fpregs.__d.__f));
        ctx.fcsr = m.__fpregs.__d.__fcsr;
    }

    void store(const context &ctx, native_context &native) {
        auto &m = native.uc_mcontext;
        for (std::size_t n = 1; n < 32; ++n) {
            if (n != k_sp) {
                // Index bounded by the loop.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
                m.__gregs[n] = x(ctx, n);
            }
        }
        m.__gregs[k_pc] = ctx.pc;
        std::memcpy(&m.__fpregs.__d.__f[0], &ctx.f0, sizeof(m.__fpregs.__d.__f));
        m.__fpregs.__d.__fcsr = static_cast<std::uint32_t>(ctx.fcsr);
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.__gregs[k_sp] = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.uc_mcontext.__gregs[k_sp];
    }
} // namespace shng::detail::bp
