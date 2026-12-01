#pragma once

#include <cstdint>

namespace shng::arm32 {
    /// One 64-bit VFP register (Dn), viewable as a double, as its two single-precision halves
    /// (`f32[0]` is S2n, `f32[1]` is S2n+1) or as raw bits. The lanes are C arrays, as in
    /// shng::x86::xmm.
    union dreg {
        double f64;
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
        float         f32[2];
        std::uint64_t u64;
    };

    /// Registers captured by a mid hook on ARM32 (EABI hard-float, Linux and FreeBSD), as passed
    /// to its callback.
    ///
    /// Each core register is a field under its number (`r13`) and, where it has one, its AAPCS
    /// alias (`sp`), which share storage. Every field except `sp` is written back when the
    /// callback returns. `sp` holds the stack pointer at the hooked instruction; writing it has
    /// no effect.
    ///
    /// `pc` holds the code address the hook resumes at, with bit 0 clear; the state it resumes
    /// in is the T bit (bit 5) of `cpsr`, set for Thumb. It starts as the relocated original
    /// instructions, in the target's state. `cpsr` holds N, Z, C, V, Q and the GE bits as
    /// `MRS APSR` reads them, plus that T bit; every other bit reads as zero and is ignored.
    /// Redirecting to code in the other state means setting `pc` and flipping bit 5 together.
    ///
    /// d16-d31 exist only on a CPU with 32 D registers (VFPv3-D32 or NEON, `HWCAP_VFPD32`). On
    /// a D16 CPU they read as zero and writing them has no effect.
    ///
    /// Resume rules: every register is restored from the context and the stub loads pc from
    /// memory, so nothing is clobbered, whether or not `pc` was changed.
    struct context {
        std::uint32_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11;
        union {
            std::uint32_t r12;
            /// Intra-procedure-call scratch register, the same register as r12.
            std::uint32_t ip;
        };
        union {
            std::uint32_t r13;
            /// Stack pointer, the same register as r13.
            std::uint32_t sp;
        };
        union {
            std::uint32_t r14;
            /// Link register, the same register as r14.
            std::uint32_t lr;
        };
        union {
            std::uint32_t r15;
            /// Program counter, the same register as r15.
            std::uint32_t pc;
        };
        std::uint32_t cpsr;
        std::uint32_t fpscr;

        dreg d0, d1, d2, d3, d4, d5, d6, d7;
        dreg d8, d9, d10, d11, d12, d13, d14, d15;
        dreg d16, d17, d18, d19, d20, d21, d22, d23;
        dreg d24, d25, d26, d27, d28, d29, d30, d31;
    };
} // namespace shng::arm32
