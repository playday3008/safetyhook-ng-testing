#pragma once

#include <cstdint>

#include <array>

#include <safetyhook-ng/config.hpp>

namespace shng::x86 {
    /// One 128-bit SSE register, viewable as any lane type.
    union xmm {
        std::array<std::uint8_t, 16> u8;
        std::array<std::uint16_t, 8> u16;
        std::array<std::uint32_t, 4> u32;
        std::array<std::uint64_t, 2> u64;
        std::array<float, 4>         f32;
        std::array<double, 2>        f64;
    };

#ifdef SHNG_ARCH_X64
    /// Registers captured by a mid hook on x64, as passed to its callback.
    ///
    /// Every field except `rsp` is written back when the callback returns. `rsp` holds the
    /// stack pointer at the hooked instruction and is never restored from.
    ///
    /// Resume rules:
    /// - `trampoline_rsp` left unchanged: execution continues at `rip` with the entry `rsp`.
    ///   `rip` starts as the address of the relocated original instructions, and
    ///   `trampoline_rsp` points at `rip`, so assigning `rip` or writing through
    ///   `trampoline_rsp` both redirect (they are the same slot).
    /// - `trampoline_rsp` set to the address S of some other slot: the stub loads `rsp = S`
    ///   and executes `ret`, so execution continues at `*S` with `rsp = S + 8`, and `rip` is
    ///   ignored. Setting `trampoline_rsp = rsp` at a function entry therefore returns to the
    ///   caller.
    struct context64 {
        xmm xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7;
        xmm xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15;

        std::uintptr_t rflags;
        std::uintptr_t r15, r14, r13, r12, r11, r10, r9, r8;
        std::uintptr_t rdi, rsi, rdx, rcx, rbx, rax, rbp;
        std::uintptr_t rsp;
        std::uintptr_t trampoline_rsp;
        std::uintptr_t rip;
    };
#elifdef SHNG_ARCH_X86
// The stub builds this at the entry esp minus its size, which is only 4-aligned; packing keeps
// the 8-byte xmm lanes from raising the alignment (and the size) under the MSVC layout.
#    pragma pack(push, 4)
    /// Registers captured by a mid hook on x86, as passed to its callback.
    ///
    /// Every field except `esp` is written back when the callback returns. `esp` holds the
    /// stack pointer at the hooked instruction and is never restored from.
    ///
    /// Resume rules:
    /// - `trampoline_esp` left unchanged: execution continues at `eip` with the entry `esp`.
    ///   `eip` starts as the address of the relocated original instructions, and
    ///   `trampoline_esp` points at `eip`, so assigning `eip` or writing through
    ///   `trampoline_esp` both redirect (they are the same slot).
    /// - `trampoline_esp` set to the address S of some other slot: the stub loads `esp = S`
    ///   and executes `ret`, so execution continues at `*S` with `esp = S + 4`, and `eip` is
    ///   ignored. Setting `trampoline_esp = esp` at a function entry therefore returns to the
    ///   caller.
    struct context32 {
        xmm xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7;

        std::uintptr_t eflags;
        std::uintptr_t edi, esi, edx, ecx, ebx, eax, ebp;
        std::uintptr_t esp;
        std::uintptr_t trampoline_esp;
        std::uintptr_t eip;
    };
#    pragma pack(pop)
#endif
} // namespace shng::x86
