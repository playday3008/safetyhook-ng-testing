#pragma once

#include <cstdint>

namespace shng::arm64 {
    /// One 128-bit SIMD and floating-point register (Vn, accessed as Qn), viewable as any lane
    /// type. The lanes are C arrays, as in shng::x86::xmm.
    union qreg {
        // NOLINTBEGIN(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
        std::uint8_t  u8[16];
        std::uint16_t u16[8];
        std::uint32_t u32[4];
        std::uint64_t u64[2];
        float         f32[4];
        double        f64[2];
        // NOLINTEND(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
    };

    /// Registers captured by a mid hook on ARM64 (Linux and Windows), as passed to its callback.
    ///
    /// Every field except `sp` is written back when the callback returns. `sp` holds the stack
    /// pointer at the hooked instruction; writing it has no effect. `x18` is passed through like
    /// any other register; the stub never changes it, and on Windows it holds the TEB pointer.
    /// `nzcv` holds the condition flags in bits 31:28, as `MRS Xt, NZCV` reads them.
    ///
    /// Resume rules:
    /// - `pc` left unchanged: execution continues at the relocated original instructions with
    ///   every register, x16 and x17 included, as the context holds them. `pc` starts as the
    ///   trampoline entry: its `BTI jc`, then those instructions.
    /// - `pc` changed: execution continues at `pc` through `BR x16`, so x16 holds `pc` there
    ///   and the value in `x16` is lost. If `pc` lies in a page mapped with PROT_BTI, it needs a
    ///   landing pad that accepts BR x16 (`BTI j`, `BTI jc` or `BTI c`).
    struct context {
        std::uint64_t x0, x1, x2, x3, x4, x5, x6, x7;
        std::uint64_t x8, x9, x10, x11, x12, x13, x14, x15;
        std::uint64_t x16, x17, x18, x19, x20, x21, x22, x23;
        std::uint64_t x24, x25, x26, x27, x28;
        union {
            std::uint64_t x29;
            /// Frame pointer, the same register as x29.
            std::uint64_t fp;
        };
        union {
            std::uint64_t x30;
            /// Link register, the same register as x30.
            std::uint64_t lr;
        };
        std::uint64_t sp;
        std::uint64_t pc;
        std::uint64_t nzcv;
        std::uint64_t fpsr;
        std::uint64_t fpcr;

        qreg q0, q1, q2, q3, q4, q5, q6, q7;
        qreg q8, q9, q10, q11, q12, q13, q14, q15;
        qreg q16, q17, q18, q19, q20, q21, q22, q23;
        qreg q24, q25, q26, q27, q28, q29, q30, q31;
    };
} // namespace shng::arm64
