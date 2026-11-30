#pragma once

#include <cstdint>

namespace shng::rv64 {
    /// One floating-point register (D extension), viewable as a double, as the single-precision
    /// value in its low half (where the hardware keeps it, NaN-boxed), or as raw bits.
    union freg {
        double        f64;
        float         f32;
        std::uint64_t u64;
    };

    /// Registers captured by a mid hook on RV64 (LP64D), as passed to its callback.
    ///
    /// Each register is a field under its architectural name (`x10`, `f10`) and its psABI name
    /// (`a0`, `fa0`), which share storage; `fp` is the same register as `s0` and `x8`. Every field
    /// except `x0` and `x2` is written back when the callback returns: `x0` (`zero`) reads as 0,
    /// and `x2` (`sp`) holds the stack pointer at the hooked instruction, so writing either has no
    /// effect. `gp` and `tp` are passed through like any other register; the stub never changes
    /// them. `fcsr` holds the frm and fflags fields as `frcsr` reads them. The vector (RVV) state
    /// is not saved, so a callback that changes it changes it for the hooked code too.
    ///
    /// Resume rules:
    /// - `pc` left unchanged: execution continues at the relocated original instructions with
    ///   every register, t1 included, as the context holds them. `pc` starts as that address.
    /// - `pc` changed: execution continues at `pc` through `JALR x0, 0(t1)`, so t1 holds `pc`
    ///   there and the value in `t1` is lost.
    struct context {
        union {
            std::uint64_t x0;
            std::uint64_t zero;
        };
        union {
            std::uint64_t x1;
            std::uint64_t ra;
        };
        union {
            std::uint64_t x2;
            std::uint64_t sp;
        };
        union {
            std::uint64_t x3;
            std::uint64_t gp;
        };
        union {
            std::uint64_t x4;
            std::uint64_t tp;
        };
        union {
            std::uint64_t x5;
            std::uint64_t t0;
        };
        union {
            std::uint64_t x6;
            std::uint64_t t1;
        };
        union {
            std::uint64_t x7;
            std::uint64_t t2;
        };
        union {
            std::uint64_t x8;
            std::uint64_t s0;
            std::uint64_t fp;
        };
        union {
            std::uint64_t x9;
            std::uint64_t s1;
        };
        union {
            std::uint64_t x10;
            std::uint64_t a0;
        };
        union {
            std::uint64_t x11;
            std::uint64_t a1;
        };
        union {
            std::uint64_t x12;
            std::uint64_t a2;
        };
        union {
            std::uint64_t x13;
            std::uint64_t a3;
        };
        union {
            std::uint64_t x14;
            std::uint64_t a4;
        };
        union {
            std::uint64_t x15;
            std::uint64_t a5;
        };
        union {
            std::uint64_t x16;
            std::uint64_t a6;
        };
        union {
            std::uint64_t x17;
            std::uint64_t a7;
        };
        union {
            std::uint64_t x18;
            std::uint64_t s2;
        };
        union {
            std::uint64_t x19;
            std::uint64_t s3;
        };
        union {
            std::uint64_t x20;
            std::uint64_t s4;
        };
        union {
            std::uint64_t x21;
            std::uint64_t s5;
        };
        union {
            std::uint64_t x22;
            std::uint64_t s6;
        };
        union {
            std::uint64_t x23;
            std::uint64_t s7;
        };
        union {
            std::uint64_t x24;
            std::uint64_t s8;
        };
        union {
            std::uint64_t x25;
            std::uint64_t s9;
        };
        union {
            std::uint64_t x26;
            std::uint64_t s10;
        };
        union {
            std::uint64_t x27;
            std::uint64_t s11;
        };
        union {
            std::uint64_t x28;
            std::uint64_t t3;
        };
        union {
            std::uint64_t x29;
            std::uint64_t t4;
        };
        union {
            std::uint64_t x30;
            std::uint64_t t5;
        };
        union {
            std::uint64_t x31;
            std::uint64_t t6;
        };
        std::uint64_t pc;
        union {
            freg f0;
            freg ft0;
        };
        union {
            freg f1;
            freg ft1;
        };
        union {
            freg f2;
            freg ft2;
        };
        union {
            freg f3;
            freg ft3;
        };
        union {
            freg f4;
            freg ft4;
        };
        union {
            freg f5;
            freg ft5;
        };
        union {
            freg f6;
            freg ft6;
        };
        union {
            freg f7;
            freg ft7;
        };
        union {
            freg f8;
            freg fs0;
        };
        union {
            freg f9;
            freg fs1;
        };
        union {
            freg f10;
            freg fa0;
        };
        union {
            freg f11;
            freg fa1;
        };
        union {
            freg f12;
            freg fa2;
        };
        union {
            freg f13;
            freg fa3;
        };
        union {
            freg f14;
            freg fa4;
        };
        union {
            freg f15;
            freg fa5;
        };
        union {
            freg f16;
            freg fa6;
        };
        union {
            freg f17;
            freg fa7;
        };
        union {
            freg f18;
            freg fs2;
        };
        union {
            freg f19;
            freg fs3;
        };
        union {
            freg f20;
            freg fs4;
        };
        union {
            freg f21;
            freg fs5;
        };
        union {
            freg f22;
            freg fs6;
        };
        union {
            freg f23;
            freg fs7;
        };
        union {
            freg f24;
            freg fs8;
        };
        union {
            freg f25;
            freg fs9;
        };
        union {
            freg f26;
            freg fs10;
        };
        union {
            freg f27;
            freg fs11;
        };
        union {
            freg f28;
            freg ft8;
        };
        union {
            freg f29;
            freg ft9;
        };
        union {
            freg f30;
            freg ft10;
        };
        union {
            freg f31;
            freg ft11;
        };
        std::uint64_t fcsr;
    };
} // namespace shng::rv64
