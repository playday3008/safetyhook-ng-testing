// Linux ARM64: the saved register state of a trapped thread <-> shng::context.
//
// uc_mcontext is the kernel's struct sigcontext (glibc's and musl's mcontext_t mirror it):
// fault_address, regs[31] (x0-x30), sp, pc, pstate, then __reserved, which holds tagged
// records ({u32 magic, u32 size} headers, ended by a zero header). The FP/SIMD state is the
// fpsimd_context record: header, u32 fpsr, u32 fpcr, then the 32 128-bit V registers from
// offset 16 (FPSIMD_MAGIC 0x46508001, size 0x210). It is laid out here by offset rather than
// through <asm/sigcontext.h>, whose declarations the C libraries expose differently (musl's
// own fpregset_t puts the registers first, which is not the record's layout).
//
// The kernel writes that record whenever the CPU has FP/SIMD, and sigreturn loads the
// registers from it. With an SVE record present as well, Linux's sigreturn still takes the low
// 128 bits of each Z register from the fpsimd record (restore_sve_fpsimd_context, then
// fpsimd_update_current_state); qemu-user's takes the whole Z register from the SVE record.
// So q0-q31 are written to both, and the bits above 128 come back from the SVE record
// unchanged either way. A frame without the fpsimd record (a CPU without FP/SIMD) reads
// q0-q31, fpsr and fpcr as zero and is not written.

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
        constexpr std::uint32_t k_fpsimd_magic = 0x4650'8001U;
        constexpr std::uint32_t k_fpsimd_size  = 0x210;
        constexpr std::size_t   k_fpsr_at      = 8;
        constexpr std::size_t   k_fpcr_at      = 12;
        constexpr std::size_t   k_vregs_at     = 16;
        constexpr std::size_t   k_header_size  = 8;

        /// PSTATE.{N,Z,C,V}, as MRS NZCV reads them.
        constexpr std::uint64_t k_nzcv = 0xF000'0000U;
        /// PSTATE.BTYPE.
        constexpr std::uint64_t k_btype = 0x3U << 10U;

        constexpr std::size_t k_gpr_bytes = 31 * sizeof(std::uint64_t);
        constexpr std::size_t k_q_bytes   = 32 * sizeof(arm64::qreg);
        static_assert(offsetof(context, x0) == 0);
        static_assert(offsetof(context, x30) == 30 * sizeof(std::uint64_t));
        static_assert(offsetof(context, q31) - offsetof(context, q0) == 31 * sizeof(arm64::qreg));
        static_assert(sizeof(mcontext_t {}.regs) == k_gpr_bytes);

        /// A record in the frame: its first byte and its size from the header.
        struct record_at {
            std::uint8_t *at {};
            std::size_t   size {};
        };

        /// Walks the records in [base, base + total) for `magic`, following an extra_context
        /// record (EXTRA_MAGIC 0x45585401: u64 datap at 8, u32 size at 16) into the block it
        /// points to, where the kernel puts records that do not fit in __reserved.
        auto find_record(std::uint8_t *base, std::size_t total, std::uint32_t magic) -> record_at {
            constexpr std::uint32_t k_extra_magic = 0x4558'5401U;
            constexpr std::size_t   k_extra_size  = 32;
            std::size_t             off           = 0;
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            while (off + k_header_size <= total) {
                std::uint32_t m    = 0;
                std::uint32_t size = 0;
                std::memcpy(&m, base + off, sizeof(m));
                std::memcpy(&size, base + off + sizeof(m), sizeof(size));
                if (size < k_header_size || size > total - off) {
                    // The terminator (0, 0), or something this code does not understand.
                    return {};
                }
                if (m == magic) {
                    return {.at = base + off, .size = size};
                }
                if (m == k_extra_magic && size >= k_extra_size) {
                    std::uint64_t datap = 0;
                    std::uint32_t bytes = 0;
                    std::memcpy(&datap, base + off + 8, sizeof(datap));
                    std::memcpy(&bytes, base + off + 16, sizeof(bytes));
                    // The extra block holds the remaining records, ended by a terminator.
                    base  = reinterpret_cast<std::uint8_t *>(static_cast<std::uintptr_t>(datap));
                    total = bytes;
                    off   = 0;
                    continue;
                }
                off += size;
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return {};
        }

        auto find_record(const ucontext_t &uc, std::uint32_t magic) -> record_at {
            // The records are written by the kernel and read back by sigreturn in place.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
            auto *base = const_cast<std::uint8_t *>(
                reinterpret_cast<const std::uint8_t *>(&uc.uc_mcontext.__reserved));
            return find_record(base, sizeof(uc.uc_mcontext.__reserved), magic);
        }

        /// The fpsimd_context record in the frame, or null if it has none.
        auto fpsimd(const ucontext_t &uc) -> std::uint8_t * {
            const record_at r = find_record(uc, k_fpsimd_magic);
            return r.size >= k_fpsimd_size ? r.at : nullptr;
        }

        /// Writes q0-q31 into the low 128 bits of each Z register of the frame's SVE record,
        /// if it has one with register contents (SVE_MAGIC 0x53564501: u16 vl at 8; the Z
        /// registers from offset 16, vl bytes each, little-endian as STR Zn stores them).
        /// Linux takes those bits from the fpsimd record anyway; qemu-user's sigreturn takes
        /// them from here, so both agree only if both are written.
        void store_sve_low(const ucontext_t &uc, const context &ctx) {
            constexpr std::uint32_t k_sve_magic = 0x5356'4501U;
            constexpr std::size_t   k_sve_regs  = 16;
            const record_at         r           = find_record(uc, k_sve_magic);
            if (r.size <= k_sve_regs) {
                // No record, or only the header (the thread had no live SVE state).
                return;
            }
            std::uint16_t vl = 0;
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            std::memcpy(&vl, r.at + 8, sizeof(vl));
            if (vl < sizeof(arm64::qreg) || k_sve_regs + (32 * std::size_t {vl}) > r.size) {
                return;
            }
            const auto *q = reinterpret_cast<const std::uint8_t *>(&ctx.q0);
            for (std::size_t n = 0; n < 32; ++n) {
                std::memcpy(r.at + k_sve_regs + (n * vl),
                            q + (n * sizeof(arm64::qreg)),
                            sizeof(arm64::qreg));
            }
            // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }
    } // namespace

    auto trap_address(const siginfo_t &info, const ucontext_t &uc) -> std::uintptr_t {
        // A user BRK goes through brk_handler, which sends SIGTRAP with TRAP_BRKPT; the
        // saved pc is on the BRK itself.
        if (info.si_signo != SIGTRAP || info.si_code != TRAP_BRKPT) {
            return 0;
        }
        return static_cast<std::uintptr_t>(uc.uc_mcontext.pc);
    }

    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry) {
        const auto &m = native.uc_mcontext;
        std::memcpy(&ctx.x0, &m.regs[0], k_gpr_bytes);
        ctx.sp   = m.sp;
        ctx.pc   = slot_entry;
        ctx.nzcv = m.pstate & k_nzcv;
        // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        if (const std::uint8_t *fp = fpsimd(native); fp != nullptr) {
            std::uint32_t fpsr = 0;
            std::uint32_t fpcr = 0;
            std::memcpy(&fpsr, fp + k_fpsr_at, sizeof(fpsr));
            std::memcpy(&fpcr, fp + k_fpcr_at, sizeof(fpcr));
            ctx.fpsr = fpsr;
            ctx.fpcr = fpcr;
            std::memcpy(&ctx.q0, fp + k_vregs_at, k_q_bytes);
        } else {
            ctx.fpsr = 0;
            ctx.fpcr = 0;
            std::memset(&ctx.q0, 0, k_q_bytes);
        }
        // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    }

    void store(const context &ctx, native_context &native) {
        auto &m = native.uc_mcontext;
        std::memcpy(&m.regs[0], &ctx.x0, k_gpr_bytes);
        m.pc = ctx.pc;
        // The flags, and BTYPE cleared: the thread resumes where the handler says, not
        // through a branch, so no landing pad is due there (the slot is not a guarded page,
        // and a new pc needs none either). sigreturn rejects nothing else in these bits.
        m.pstate = (m.pstate & ~(k_nzcv | k_btype)) | (ctx.nzcv & k_nzcv);
        // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        if (std::uint8_t *fp = fpsimd(native); fp != nullptr) {
            const auto fpsr = static_cast<std::uint32_t>(ctx.fpsr);
            const auto fpcr = static_cast<std::uint32_t>(ctx.fpcr);
            std::memcpy(fp + k_fpsr_at, &fpsr, sizeof(fpsr));
            std::memcpy(fp + k_fpcr_at, &fpcr, sizeof(fpcr));
            std::memcpy(fp + k_vregs_at, &ctx.q0, k_q_bytes);
            store_sve_low(native, ctx);
        }
        // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    }

    void set_sp(native_context &native, std::uintptr_t sp) {
        native.uc_mcontext.sp = sp;
    }

    auto get_sp(const native_context &native) -> std::uintptr_t {
        return native.uc_mcontext.sp;
    }
} // namespace shng::detail::bp
