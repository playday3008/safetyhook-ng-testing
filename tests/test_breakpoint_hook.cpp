#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <format>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <shng/breakpoint_hook.hpp>
#include <shng/call_site_hook.hpp>
#include <shng/config.hpp>
#include <shng/context.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/mid_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/observer.hpp>

#ifdef SHNG_OS_WINDOWS
#    include <windows.h>
#else
#    include <dirent.h>
#    include <pthread.h>
#    include <sys/resource.h>
#    include <sys/utsname.h>
#    include <sys/wait.h>
#    include <ucontext.h>
#    include <unistd.h>
#endif
#ifdef SHNG_OS_LINUX
#    include <dlfcn.h>
#    include <linux/hw_breakpoint.h>
#    include <linux/perf_event.h>
#    include <sys/ioctl.h>
#    include <sys/syscall.h>
#endif
#ifdef SHNG_OS_FREEBSD
#    include <sys/auxv.h>
#    include <sys/sysctl.h>
#endif

#if defined(SHNG_ARCH_ARM32) && defined(SHNG_TEST_INTERNALS)
#    include "arch/arm32/jumps.hpp"
#endif
#include "support/arm32_harness.hpp"
#include "support/code_buffer.hpp"
#include "support/counting_heap.hpp"
#include "support/describe.hpp"
#ifndef SHNG_OS_WINDOWS
#    include "support/signal_stop_support.hpp"
#endif
#include "support/time_scale.hpp"

// GCC can otherwise see through a noinline function and drop the call.
#if defined(_MSC_VER)
#    define SHNG_TEST_NOINLINE __declspec(noinline)
#elif defined(__clang__)
#    define SHNG_TEST_NOINLINE [[gnu::noinline]]
#else
#    define SHNG_TEST_NOINLINE [[gnu::noipa]]
#endif

namespace {
    using namespace shng;

    using none_policies = with_threads<default_policies, threads::none>;

    // ---- Architecture-specific part: code buffers and register access. ----

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
    /// 32-bit instruction words as the bytes the CPU fetches.
    template<std::size_t N>
    constexpr auto words(const std::array<std::uint32_t, N> &w) -> std::array<std::uint8_t, 4 * N> {
        std::array<std::uint8_t, 4 * N> out {};
        for (std::size_t i = 0; i < 4 * N; ++i) {
            out.at(i) = static_cast<std::uint8_t>(w.at(i / 4) >> (8 * (i % 4)));
        }
        return out;
    }
#endif

#if defined(SHNG_ARCH_X64)
#    ifdef SHNG_OS_WINDOWS
    /// mov eax, ecx; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xC8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    /// lea eax, [rcx + rdx]; ret
    constexpr std::array<std::uint8_t, 4> k_sum {0x8D, 0x04, 0x11, 0xC3};
    /// What k_call_out reserves: the callee's shadow space, and the stack kept aligned.
    constexpr std::uint8_t k_call_frame = 0x28;
#    else
    /// mov eax, edi; add eax, 1; ret
    constexpr std::array<std::uint8_t, 8> k_plus1 {0x89, 0xF8, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    /// lea eax, [rdi + rsi]; ret
    constexpr std::array<std::uint8_t, 4> k_sum {0x8D, 0x04, 0x37, 0xC3};
    /// What k_call_out reserves: the stack kept aligned.
    constexpr std::uint8_t k_call_frame = 0x08;
#    endif
    constexpr std::size_t k_add_at = 2;
    /// movss xmm0, xmm1; nop5; ret
    constexpr std::array<std::uint8_t, 10> k_float {
        0xF3, 0x0F, 0x10, 0xC1, 0x0F, 0x1F, 0x44, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
    /// mov eax, [rip + 1]; ret; .long 0x12345678
    constexpr std::array<std::uint8_t, 11> k_pc_relative_load {
        0x8B, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x78, 0x56, 0x34, 0x12};

    /// sub rsp, k_call_frame; call helper; add eax, 1; add rsp, k_call_frame; ret; helper:
    /// mov rax, imm64; jmp rax. The imm64 at k_call_out_imm is the function the helper
    /// tail-calls; the call is at k_call_out_at.
    constexpr std::array<std::uint8_t, 29> k_call_out {0x48, 0x83, 0xEC, k_call_frame, 0xE8, 0x08,
                                                       0x00, 0x00, 0x00, 0x83,         0xC0, 0x01,
                                                       0x48, 0x83, 0xC4, k_call_frame, 0xC3, 0x48,
                                                       0xB8, 0x00, 0x00, 0x00,         0x00, 0x00,
                                                       0x00, 0x00, 0x00, 0xFF,         0xE0};
    constexpr std::size_t                  k_call_out_at  = 4;
    constexpr std::size_t                  k_call_out_imm = 19;

    /// Everything the breakpoint context carries, as the round-trip harness loads and stores
    /// it. `sp` is only stored.
    struct register_image {
        std::uint64_t                rax, rbx, rcx, rdx, rsi, rdi, rbp;
        std::uint64_t                r8, r9, r10, r11, r12, r13, r14, r15;
        std::uint64_t                sp;
        std::uint64_t                flags;
        std::array<std::uint8_t, 16> xmm[16]; // NOLINT(*-avoid-c-arrays)
    };
    constexpr std::size_t k_xmm_count = 16;
    constexpr std::size_t k_xmm_bytes = 16;

#    ifdef SHNG_OS_WINDOWS
    auto arg0(const context &ctx) -> std::uintptr_t {
        return ctx.rcx;
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return ctx.rdx;
    }
#    else
    auto arg0(const context &ctx) -> std::uintptr_t {
        return ctx.rdi;
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return ctx.rsi;
    }
#    endif
    void set_result(context &ctx, std::uintptr_t value) {
        ctx.rax = value;
    }
    void set_pc(context &ctx, std::uintptr_t pc) {
        ctx.rip = pc;
    }
    void return_to_caller(context &ctx) {
        ctx.trampoline_rsp = ctx.rsp;
    }
    void double_float(context &ctx) {
        ctx.xmm0.f32[0] *= 2.0F;
    }
    auto first_float(const context &ctx) -> float {
        return ctx.xmm0.f32[0];
    }
    auto call_float(const test::code_buffer &code, float value) -> float {
        return code.as<float_fn>()(-1.0F, value);
    }
#elif defined(SHNG_ARCH_X86)
    /// mov eax, [esp + 4]; add eax, 1; ret
    constexpr std::array<std::uint8_t, 10> k_plus1 {
        0x8B, 0x44, 0x24, 0x04, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    constexpr std::size_t k_add_at = 4;
    /// mov eax, [esp + 4]; add eax, [esp + 8]; ret
    constexpr std::array<std::uint8_t, 9> k_sum {
        0x8B, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xC3};
    /// movss xmm0, [esp + 4]; nop5; movss [esp + 4], xmm0; fld dword [esp + 4]; ret
    constexpr std::array<std::uint8_t, 22> k_float {0xF3, 0x0F, 0x10, 0x44, 0x24, 0x04, 0x0F, 0x1F,
                                                    0x44, 0x00, 0x00, 0xF3, 0x0F, 0x11, 0x44, 0x24,
                                                    0x04, 0xD9, 0x44, 0x24, 0x04, 0xC3};
    constexpr std::size_t                  k_float_hook_at = 6;
    using float_fn                                         = float(float);

    /// sub esp, 12; call helper; add eax, 1; add esp, 12; ret; helper: mov eax, imm32; jmp eax.
    /// The imm32 at k_call_out_imm is the function the helper tail-calls; the call is at
    /// k_call_out_at.
    constexpr std::array<std::uint8_t, 22> k_call_out {0x83, 0xEC, 0x0C, 0xE8, 0x07, 0x00,
                                                       0x00, 0x00, 0x83, 0xC0, 0x01, 0x83,
                                                       0xC4, 0x0C, 0xC3, 0xB8, 0x00, 0x00,
                                                       0x00, 0x00, 0xFF, 0xE0};
    constexpr std::size_t                  k_call_out_at  = 3;
    constexpr std::size_t                  k_call_out_imm = 16;

    /// Everything the breakpoint context carries, as the round-trip harness loads and stores
    /// it. `sp` is only stored.
    struct register_image {
        std::uint32_t                eax, ebx, ecx, edx, esi, edi, ebp;
        std::uint32_t                sp;
        std::uint32_t                flags;
        std::array<std::uint8_t, 16> xmm[8]; // NOLINT(*-avoid-c-arrays)
    };
    constexpr std::size_t k_xmm_count = 8;
    constexpr std::size_t k_xmm_bytes = 16;

    auto stack_word(const context &ctx, std::size_t index) -> std::uintptr_t {
        std::uintptr_t value {};
        std::memcpy(&value,
                    reinterpret_cast<const void *>(ctx.esp + (index * sizeof(value))),
                    sizeof(value));
        return value;
    }
    /// Valid at a function entry, where [esp] is the return address.
    auto arg0(const context &ctx) -> std::uintptr_t {
        return stack_word(ctx, 1);
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return stack_word(ctx, 2);
    }
    void set_result(context &ctx, std::uintptr_t value) {
        ctx.eax = value;
    }
    void set_pc(context &ctx, std::uintptr_t pc) {
        ctx.eip = pc;
    }
    void return_to_caller(context &ctx) {
        ctx.trampoline_esp = ctx.esp;
    }
    void double_float(context &ctx) {
        ctx.xmm0.f32[0] *= 2.0F;
    }
    auto first_float(const context &ctx) -> float {
        return ctx.xmm0.f32[0];
    }
    auto call_float(const test::code_buffer &code, float value) -> float {
        return code.as<float_fn>()(value);
    }
#elif defined(SHNG_ARCH_ARM64)
    constexpr std::uint32_t k_ret_word = 0xD65F'03C0U;
    constexpr std::uint32_t k_nop_word = 0xD503'201FU;

    /// nop; add w0, w0, #1; ret
    constexpr auto        k_plus1  = words<3>({k_nop_word, 0x1100'0400U, k_ret_word});
    constexpr std::size_t k_add_at = 4;
    /// add w0, w0, w1; ret
    constexpr auto k_sum = words<2>({0x0B01'0000U, k_ret_word});
    /// fmov s0, s1; nop; ret
    constexpr auto        k_float         = words<3>({0x1E20'4020U, k_nop_word, k_ret_word});
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
    /// ldr w0, #8; ret; .word 0x12345678
    constexpr auto k_pc_relative_load = words<3>({0x1800'0040U, k_ret_word, 0x1234'5678U});

    /// stp x29, x30, [sp, #-16]!; bl helper; add w0, w0, #1; ldp x29, x30, [sp], #16; ret;
    /// helper: ldr x16, #8; br x16; .quad imm. The imm at k_call_out_imm is the function the
    /// helper tail-calls; the call is at k_call_out_at.
    constexpr auto        k_call_out     = words<10>({0xA9BF'7BFDU,
                                                      0x9400'0004U,
                                                      0x1100'0400U,
                                                      0xA8C1'7BFDU,
                                                      k_ret_word,
                                                      0x5800'0050U,
                                                      0xD61F'0200U,
                                                      0,
                                                      0,
                                                      0});
    constexpr std::size_t k_call_out_at  = 4;
    constexpr std::size_t k_call_out_imm = 28;

    /// Everything the breakpoint context carries, as the round-trip harness loads and stores
    /// it. `sp` is only stored; `flags` is NZCV.
    struct register_image {
        std::uint64_t                x[31];
        std::uint64_t                sp;
        std::uint64_t                flags;
        std::uint64_t                fpsr;
        std::uint64_t                fpcr;
        std::uint64_t                pad;
        std::array<std::uint8_t, 16> xmm[32]; // NOLINT(*-avoid-c-arrays)
    };
    constexpr std::size_t k_xmm_count = 32;
    constexpr std::size_t k_xmm_bytes = 16;

    auto arg0(const context &ctx) -> std::uintptr_t {
        return ctx.x0;
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return ctx.x1;
    }
    void set_result(context &ctx, std::uintptr_t value) {
        ctx.x0 = value;
    }
    void set_pc(context &ctx, std::uintptr_t pc) {
        ctx.pc = pc;
    }
    void return_to_caller(context &ctx) {
        ctx.pc = ctx.lr;
    }
    void double_float(context &ctx) {
        ctx.q0.f32[0] *= 2.0F;
    }
    auto first_float(const context &ctx) -> float {
        return ctx.q0.f32[0];
    }
    auto call_float(const test::code_buffer &code, float value) -> float {
        return code.as<float_fn>()(-1.0F, value);
    }
#elif defined(SHNG_ARCH_RV64)
    constexpr std::uint32_t k_ret_word = 0x0000'8067U;
    constexpr std::uint32_t k_nop_word = 0x0000'0013U;

    /// nop; addiw a0, a0, 1; ret
    constexpr auto        k_plus1  = words<3>({k_nop_word, 0x0015'051BU, k_ret_word});
    constexpr std::size_t k_add_at = 4;
    /// addw a0, a0, a1; ret
    constexpr auto k_sum = words<2>({0x00B5'053BU, k_ret_word});
    /// fmv.s fa0, fa1; nop; ret
    constexpr auto        k_float         = words<3>({0x20B5'8553U, k_nop_word, k_ret_word});
    constexpr std::size_t k_float_hook_at = 4;
    using float_fn                        = float(float, float);
    /// auipc a0, 0; lw a0, 12(a0); ret; .word 0x12345678
    constexpr auto k_pc_relative_load =
        words<4>({0x0000'0517U, 0x00C5'2503U, k_ret_word, 0x1234'5678U});

    /// addi sp, sp, -16; sd ra, 8(sp); jal ra, helper; addiw a0, a0, 1; ld ra, 8(sp);
    /// addi sp, sp, 16; ret; helper: auipc t0, 0; ld t0, 12(t0); jr t0; .quad imm. The imm at
    /// k_call_out_imm is the function the helper tail-calls; the call is at k_call_out_at.
    constexpr auto        k_call_out     = words<12>({0xFF01'0113U,
                                                      0x0011'3423U,
                                                      0x0140'00EFU,
                                                      0x0015'051BU,
                                                      0x0081'3083U,
                                                      0x0101'0113U,
                                                      k_ret_word,
                                                      0x0000'0297U,
                                                      0x00C2'B283U,
                                                      0x0002'8067U,
                                                      0,
                                                      0});
    constexpr std::size_t k_call_out_at  = 8;
    constexpr std::size_t k_call_out_imm = 40;

    /// Everything the breakpoint context carries, as the round-trip harness loads and stores
    /// it. `x[n]` is xn; x[0] and x[2] are not used, `sp` is only stored. `flags` is fcsr.
    struct register_image {
        std::uint64_t               x[32]; // NOLINT(*-avoid-c-arrays)
        std::uint64_t               sp;
        std::uint64_t               flags;
        std::array<std::uint8_t, 8> xmm[32]; // NOLINT(*-avoid-c-arrays)
    };
    constexpr std::size_t k_xmm_count = 32;
    constexpr std::size_t k_xmm_bytes = 8;

    auto arg0(const context &ctx) -> std::uintptr_t {
        return ctx.a0;
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return ctx.a1;
    }
    void set_result(context &ctx, std::uintptr_t value) {
        ctx.a0 = value;
    }
    void set_pc(context &ctx, std::uintptr_t pc) {
        ctx.pc = pc;
    }
    void return_to_caller(context &ctx) {
        ctx.pc = ctx.ra;
    }
    void double_float(context &ctx) {
        ctx.fa0.f32 *= 2.0F;
    }
    auto first_float(const context &ctx) -> float {
        return ctx.fa0.f32;
    }
    auto call_float(const test::code_buffer &code, float value) -> float {
        return code.as<float_fn>()(-1.0F, value);
    }
#elif defined(SHNG_ARCH_ARM32)
    using test::arm32_harness::le;

    /// Whether this run hooks Thumb code: with SHNG_TEST_BREAKPOINT_THUMB=1 (ctest's
    /// breakpoint.hooks.thumb) every code buffer below is T32, otherwise A32.
    const bool g_thumb = [] {
        // Read before main, before any thread exists.
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        const char *v = std::getenv("SHNG_TEST_BREAKPOINT_THUMB");
        return v != nullptr && v[0] == '1';
    }();

    using code_bytes = std::vector<std::uint8_t>;

    /// The A32 or the T32 variant, by g_thumb.
    auto pick(code_bytes a32, code_bytes t32) -> code_bytes {
        return g_thumb ? std::move(t32) : std::move(a32);
    }

    /// nop; add r0, r0, #1; bx lr. T32: nop; add.w r0, r0, #1 at 2 mod 4, under a 16-bit trap
    /// over its first halfword; bx lr.
    const code_bytes  k_plus1  = pick(le({0xE320'F000, 0xE280'0001, 0xE12F'FF1E}, false),
                                      le({0xBF00, 0xF100, 0x0001, 0x4770}, true));
    const std::size_t k_add_at = g_thumb ? 2 : 4;
    /// add r0, r0, r1; bx lr (T32: adds)
    const code_bytes k_sum =
        pick(le({0xE080'0001, 0xE12F'FF1E}, false), le({0x1840, 0x4770}, true));
    /// vmov.f32 s0, s1; nop; bx lr
    const code_bytes  k_float         = pick(le({0xEEB0'0A60, 0xE320'F000, 0xE12F'FF1E}, false),
                                             le({0xEEB0, 0x0A60, 0xBF00, 0x4770}, true));
    const std::size_t k_float_hook_at = 4;
    using float_fn                    = float(float, float);
    /// ldr r0, [pc]; bx lr; .word 0x12345678 (T32: ldr r0, [pc, #0], a 16-bit literal load)
    const code_bytes k_pc_relative_load = pick(le({0xE59F'0000, 0xE12F'FF1E, 0x1234'5678}, false),
                                               le({0x4800, 0x4770, 0x5678, 0x1234}, true));

    /// push {r4, lr}; bl helper; add r0, r0, #1; pop {r4, pc}; helper: ldr pc, [pc, #-4];
    /// .word imm. T32: the bl at 2 mod 4, and helper: nop; ldr.w pc, [pc, #0]; .word imm. The
    /// imm at k_call_out_imm is the function the helper tail-calls; the call is at
    /// k_call_out_at.
    const code_bytes k_call_out =
        pick(le({0xE92D'4010, 0xEB00'0001, 0xE280'0001, 0xE8BD'8010, 0xE51F'F004, 0}, false),
             le({0xB510, 0xF000, 0xF803, 0x3001, 0xBD10, 0xBF00, 0xF8DF, 0xF000, 0, 0}, true));
    const std::size_t k_call_out_at  = g_thumb ? 2 : 4;
    const std::size_t k_call_out_imm = g_thumb ? 16 : 20;

    auto arg0(const context &ctx) -> std::uintptr_t {
        return ctx.r0;
    }
    auto arg1(const context &ctx) -> std::uintptr_t {
        return ctx.r1;
    }
    void set_result(context &ctx, std::uintptr_t value) {
        ctx.r0 = static_cast<std::uint32_t>(value);
    }
    /// To `pc` in the state the target runs in, which cpsr already holds.
    void set_pc(context &ctx, std::uintptr_t pc) {
        ctx.pc = static_cast<std::uint32_t>(pc);
    }
    /// To lr, in the state its bit 0 names.
    void return_to_caller(context &ctx) {
        ctx.pc   = ctx.lr & ~std::uint32_t {1};
        ctx.cpsr = (ctx.cpsr & ~test::arm32_harness::k_t_bit) |
                   ((ctx.lr & 1U) != 0 ? test::arm32_harness::k_t_bit : 0U);
    }
    void double_float(context &ctx) {
        ctx.d0.f32[0] *= 2.0F;
    }
    auto first_float(const context &ctx) -> float {
        return ctx.d0.f32[0];
    }
#endif

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    /// ret. Redirect target that keeps whatever the callback left in the result register.
    constexpr std::array<std::uint8_t, 1> k_ret {0xC3};
    /// call helper; add eax, 1; ret; nop; nop; helper: mov eax, 41; ret
    constexpr std::array<std::uint8_t, 17> k_relative_call {0xE8,
                                                            0x06,
                                                            0x00,
                                                            0x00,
                                                            0x00,
                                                            0x83,
                                                            0xC0,
                                                            0x01,
                                                            0xC3,
                                                            0x90,
                                                            0x90,
                                                            0xB8,
                                                            0x29,
                                                            0x00,
                                                            0x00,
                                                            0x00,
                                                            0xC3};
    /// int3; mov eax, 7; ret. A trap that belongs to nobody.
    constexpr std::array<std::uint8_t, 7> k_foreign_trap {0xCC, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
    /// int 3 (the two-byte form); mov eax, 7; ret. Raises the same signal as int3.
    constexpr std::array<std::uint8_t, 8> k_two_byte_trap {
        0xCD, 0x03, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
    /// The trap a software breakpoint writes.
    constexpr std::array<std::uint8_t, 1> k_trap {0xCC};
    /// The bytes a trap occupies: the instruction pointer the kernel reports is this far past
    /// the trap's address.
    [[maybe_unused]] constexpr std::size_t k_trap_ip_offset = 1;
    /// Where in k_relative_call the call is.
    constexpr std::size_t k_relative_call_at = 0;
    /// One-byte instruction a row of breakpoints is placed on.
    constexpr std::array<std::uint8_t, 1> k_nop {0x90};
    /// mov eax, 5; ret. Ends the row of nops.
    constexpr std::array<std::uint8_t, 6> k_ret5 {0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3};
#elif defined(SHNG_ARCH_ARM64)
    /// ret.
    constexpr auto k_ret = words<1>({k_ret_word});
    /// stp x29, x30, [sp, #-16]!; bl helper; add w0, w0, #1; ldp x29, x30, [sp], #16; ret;
    /// helper: mov w0, #41; ret
    constexpr auto        k_relative_call    = words<7>({0xA9BF'7BFDU,
                                                         0x9400'0004U,
                                                         0x1100'0400U,
                                                         0xA8C1'7BFDU,
                                                         k_ret_word,
                                                         0x5280'0520U,
                                                         k_ret_word});
    constexpr std::size_t k_relative_call_at = 4;
    /// brk #0; mov w0, #7; ret. A trap that belongs to nobody.
    constexpr auto k_foreign_trap = words<3>({0xD420'0000U, 0x5280'00E0U, k_ret_word});
    /// The trap a software breakpoint writes: brk #0x5348.
    constexpr auto k_trap = words<1>({0xD42A'6900U});
    /// The trap's own address is the pc the kernel reports.
    [[maybe_unused]] constexpr std::size_t k_trap_ip_offset = 0;
    /// The instruction a row of breakpoints is placed on.
    constexpr auto k_nop = words<1>({k_nop_word});
    /// mov w0, #5; ret. Ends the row of nops.
    constexpr auto k_ret5 = words<2>({0x5280'00A0U, k_ret_word});
#elif defined(SHNG_ARCH_RV64)
    /// ret.
    constexpr auto k_ret = words<1>({k_ret_word});
    /// addi sp, sp, -16; sd ra, 8(sp); jal ra, helper; addiw a0, a0, 1; ld ra, 8(sp);
    /// addi sp, sp, 16; ret; helper: li a0, 41; ret
    constexpr auto        k_relative_call    = words<9>({0xFF01'0113U,
                                                         0x0011'3423U,
                                                         0x0140'00EFU,
                                                         0x0015'051BU,
                                                         0x0081'3083U,
                                                         0x0101'0113U,
                                                         k_ret_word,
                                                         0x0290'0513U,
                                                         k_ret_word});
    constexpr std::size_t k_relative_call_at = 8;
    /// ebreak; li a0, 7; ret. A trap that belongs to nobody.
    constexpr auto k_foreign_trap = words<3>({0x0010'0073U, 0x0070'0513U, k_ret_word});
    /// The trap a software breakpoint writes over a 32-bit instruction: ebreak.
    constexpr auto k_trap = words<1>({0x0010'0073U});
    /// The trap's own address is the pc the kernel reports.
    [[maybe_unused]] constexpr std::size_t k_trap_ip_offset = 0;
    /// The instruction a row of breakpoints is placed on.
    constexpr auto k_nop = words<1>({k_nop_word});
    /// li a0, 5; ret. Ends the row of nops.
    constexpr auto k_ret5 = words<2>({0x0050'0513U, k_ret_word});
#elif defined(SHNG_ARCH_ARM32)
    /// bx lr.
    const code_bytes k_ret = pick(le({0xE12F'FF1E}, false), le({0x4770}, true));
    /// push {r4, lr}; bl helper; add r0, r0, #1; pop {r4, pc}; helper: mov r0, #41; bx lr. T32:
    /// the bl at 2 mod 4.
    const code_bytes k_relative_call = pick(
        le({0xE92D'4010, 0xEB00'0001, 0xE280'0001, 0xE8BD'8010, 0xE3A0'0029, 0xE12F'FF1E}, false),
        le({0xB510, 0xF000, 0xF802, 0x3001, 0xBD10, 0x2029, 0x4770}, true));
    const std::size_t k_relative_call_at = g_thumb ? 2 : 4;
    /// udf #0 (GCC's __builtin_trap); mov r0, #7; bx lr. A trap that belongs to nobody.
    const code_bytes k_foreign_trap = pick(le({0xE7F0'00F0, 0xE3A0'0007, 0xE12F'FF1E}, false),
                                           le({0xDE00, 0x2007, 0x4770}, true));
    /// The trap a software breakpoint writes: udf #0x5348, or T16 udf #0x53.
    const code_bytes k_trap = pick(le({0xE7F5'34F8}, false), le({0xDE53}, true));
    /// The trap's own address is the pc the kernel reports.
    [[maybe_unused]] constexpr std::size_t k_trap_ip_offset = 0;
    /// The instruction a row of breakpoints is placed on.
    const code_bytes k_nop = pick(le({0xE320'F000}, false), le({0xBF00}, true));
    /// mov r0, #5; bx lr. Ends the row of nops.
    const code_bytes k_ret5 =
        pick(le({0xE3A0'0005, 0xE12F'FF1E}, false), le({0x2005, 0x4770}, true));
#endif

    // ---- Architecture-neutral part. ----

    using int_fn  = int(int);
    using int2_fn = int(int, int);
    using void_fn = int();

    /// Bit 0 of a code address in the code buffers: on ARM32 set for Thumb.
    auto state_bit() -> std::uintptr_t {
#ifdef SHNG_ARCH_ARM32
        return g_thumb ? 1U : 0U;
#else
        return 0;
#endif
    }

    /// The instruction at `offset` in `code` as a hook target (on ARM32 with the state bit).
    auto at(const test::code_buffer &code, std::size_t offset = 0) -> void * {
        return reinterpret_cast<void *>((code.address() + offset) | state_bit());
    }

    /// The bytes at `offset` in `code`.
    auto code_at(const test::code_buffer &code, std::size_t offset = 0) -> const void * {
        return reinterpret_cast<const void *>(code.address() + offset);
    }

    /// `code` as a function of type `Fn` (on ARM32 entered in the state of the run).
    template<class Fn>
    auto entry(const test::code_buffer &code) -> Fn * {
        return reinterpret_cast<Fn *>(code.address() | state_bit());
    }

#ifdef SHNG_ARCH_ARM32
    auto call_float(const test::code_buffer &code, float value) -> float {
        return entry<float_fn>(code)(-1.0F, value);
    }
#endif

    /// Writes the first k_trap.size() bytes of `bytes` (little-endian) over `address`, as one
    /// store, and makes them visible to instruction fetch.
    void put_code(std::uintptr_t address, std::uint32_t bytes) {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        *reinterpret_cast<volatile std::uint8_t *>(address) = static_cast<std::uint8_t>(bytes);
#else
        if (k_trap.size() == 2) {
            *reinterpret_cast<volatile std::uint16_t *>(address) =
                static_cast<std::uint16_t>(bytes);
        } else {
            *reinterpret_cast<volatile std::uint32_t *>(address) = bytes;
        }
        // Not __builtin___clear_cache: compiler-rt's __clear_cache aborts on FreeBSD RV64.
        os::flush_icache(address, k_trap.size());
#endif
    }

    /// The first k_trap.size() bytes of `bytes`, little-endian, as put_code() takes them.
    auto code_word(std::span<const std::uint8_t> bytes, std::size_t at = 0) -> std::uint32_t {
        std::uint32_t w = 0;
        for (std::size_t i = 0; i < k_trap.size(); ++i) {
            w |= static_cast<std::uint32_t>(bytes.subspan(at + i).front()) << (8 * i);
        }
        return w;
    }

#ifdef SHNG_ARCH_ARM64
    auto is_brk_at(std::uintptr_t address) -> bool {
        std::uint32_t w = 0;
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return (w & 0xFFE0'001FU) == 0xD420'0000U;
    }
#elifdef SHNG_ARCH_RV64
    /// The length of the EBREAK (4) or C.EBREAK (2) at `address`, 0 if it holds neither.
    auto ebreak_length(std::uintptr_t address) -> std::size_t {
        std::uint16_t h = 0;
        std::memcpy(&h, reinterpret_cast<const void *>(address), sizeof(h));
        if (h == 0x9002U) {
            return 2;
        }
        std::uint32_t w = 0;
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return w == 0x0010'0073U ? 4 : 0;
    }
#elifdef SHNG_ARCH_ARM32
    /// `cdp p7, #0, c0, c0, c0, #0`: undefined (no coprocessor 7) without being a UDF. A32
    /// word; in T32 the halfwords EE00, 0700.
    constexpr std::uint32_t k_cdp_p7 = 0xEE00'0700U;

    /// The length of the UDF, or of k_cdp_p7, at `address` in the given state, 0 if it holds
    /// neither.
    auto udf_length(std::uintptr_t address, bool thumb) -> std::size_t {
        if (!thumb) {
            const std::uint32_t w = test::arm32_harness::u32_at(address);
            return (w & 0x0FF0'00F0U) == 0x07F0'00F0U || w == k_cdp_p7 ? 4 : 0;
        }
        const std::uint16_t h = test::arm32_harness::u16_at(address);
        if ((h & 0xFF00U) == 0xDE00U) {
            return 2;
        }
        if (h == (k_cdp_p7 >> 16) && test::arm32_harness::u16_at(address + 2) == 0x0700U) {
            return 4;
        }
        const std::uint16_t h2 = test::arm32_harness::u16_at(address + 2);
        return (h & 0xFFF0U) == 0xF7F0U && (h2 & 0xF000U) == 0xA000U ? 4 : 0;
    }
#endif

    /// The signal a breakpoint trap arrives as.
#ifdef SHNG_ARCH_ARM32
    constexpr int k_trap_signal = SIGILL;
#elifndef SHNG_OS_WINDOWS
    constexpr int k_trap_signal = SIGTRAP;
#endif

#ifdef SHNG_OS_WINDOWS
    /// The trap instruction a breakpoint exception was raised by, if any: `INT3`, or the
    /// two-byte `INT 3`, whose exception address is its second byte.
    auto trap_instruction_at(std::uintptr_t address) -> bool {
        const auto *bytes = reinterpret_cast<const std::uint8_t *>(address);
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        return bytes[0] == 0xCC || (bytes[0] == 0x03 && bytes[-1] == 0xCD);
    }

    auto ip_of(CONTEXT &ctx) -> auto & {
#    ifdef SHNG_ARCH_X64
        return ctx.Rip;
#    else
        return ctx.Eip;
#    endif
    }

    /// A vectored handler after the library's, which every breakpoint exception that is not a
    /// breakpoint hook's must reach. Registered before main, at the end of the list, so the
    /// library's (registered first in the list, later) runs before it.
    namespace previous {
        std::atomic<int> calls {0};
        /// Where a test planted an int3 that this handler removes when it is handed it, and
        /// the byte it puts back; 0 if none.
        std::atomic<std::uintptr_t> planted_at {0};
        std::atomic<std::uint32_t>  planted_over {0};
        /// Whether the handler only counts the exception and leaves it to the handlers after
        /// it.
        std::atomic<bool> pass_on {false};
        /// The exception address of the last breakpoint exception the handler was handed.
        std::atomic<std::uintptr_t> last_address {0};
        /// Access violations the handler was handed, which it always passes on.
        std::atomic<int> faults {0};
        /// Single-step exceptions the handler was handed, and the Dr6 of the last one. It
        /// continues each: a trap flag step needs nothing more, and the debug registers that
        /// fired (Dr6 B0-B3) are disabled in the context, as a debugger done with them would.
        std::atomic<int>           single_steps {0};
        std::atomic<std::uint32_t> last_dr6 {0};
        /// Dr0-Dr3 and Dr7 of the last single-step exception, as the handler was handed them.
        std::array<std::atomic<std::uintptr_t>, 4> last_dr {};
        std::atomic<std::uintptr_t>                last_dr7 {0};
        /// The exception address of the last single-step exception.
        std::atomic<std::uintptr_t> last_step_address {0};
        std::atomic<std::uint32_t>  last_step_flags {0};
        /// While set, a single-step exception waits in the handler, with `held` set, until it
        /// is cleared again.
        std::atomic<bool> hold {false};
        std::atomic<bool> held {false};

        auto CALLBACK on_exception(EXCEPTION_POINTERS *ep) -> LONG {
            if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
                faults.fetch_add(1);
            }
            if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {
                CONTEXT   &ctx = *ep->ContextRecord;
                const auto dr6 = static_cast<std::uint32_t>(ctx.Dr6);
                single_steps.fetch_add(1);
                last_dr6.store(dr6);
                last_step_address.store(
                    reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress));
                last_step_flags.store(ctx.ContextFlags);
                last_dr[0].store(ctx.Dr0);
                last_dr[1].store(ctx.Dr1);
                last_dr[2].store(ctx.Dr2);
                last_dr[3].store(ctx.Dr3);
                last_dr7.store(ctx.Dr7);
                while (hold.load()) {
                    held.store(true);
                    std::this_thread::yield();
                }
                for (unsigned n = 0; n < 4; ++n) {
                    if ((dr6 & (1U << n)) != 0) {
                        ctx.Dr7 &= ~static_cast<decltype(ctx.Dr7)>(3U << (2 * n));
                    }
                }
                ctx.Dr6 = 0;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            calls.fetch_add(1);
            last_address.store(
                reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress));
            if (pass_on.load()) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            const auto address =
                reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
            auto &ip      = ip_of(*ep->ContextRecord);
            using ip_type = std::remove_reference_t<decltype(ip)>;
            if (const auto planted = planted_at.load(); planted != 0 && address == planted) {
                // As a debugger would: the instruction back, and the thread onto it.
                put_code(planted, planted_over.load());
                ip = static_cast<ip_type>(planted);
            } else if (trap_instruction_at(address)) {
                // The exception address is the trap's last byte: go on after it.
                ip = static_cast<ip_type>(address + 1);
            } else {
                // Raised by software: the address is where the raising call returns to. The
                // context's ip is that, or one less, as the system pleases.
                ip = static_cast<ip_type>(address);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        const bool installed = AddVectoredExceptionHandler(0, &on_exception) != nullptr;
    } // namespace previous

    /// A breakpoint trap that no trap instruction raised.
    void raise_software_trap() {
        RaiseException(EXCEPTION_BREAKPOINT, 0, 0, nullptr);
    }
#else
    /// The SIGTRAP action in place before the library installs its own, which every trap that
    /// is not a breakpoint hook's must reach. Installed before main so it precedes the first
    /// hook whatever order the tests run in.
#    ifdef SHNG_OS_LINUX
    /// TRAP_PERF, which neither musl nor glibc before 2.43 defines.
    constexpr int k_trap_perf = 6;
#    endif

    namespace previous {
        std::atomic<int> calls {0};
        std::atomic<int> last_code {0};
#    ifdef SHNG_OS_LINUX
        /// A perf watchpoint of a test's own whose SIGTRAP this handler is handed; -1 if none.
        std::atomic<int> watchpoint_fd {-1};
#    endif
        /// Where a test planted a trap that this handler removes when it is handed it, and
        /// the bytes it puts back (the first k_trap.size() of them); 0 if none.
        std::atomic<std::uintptr_t> planted_at {0};
        std::atomic<std::uint32_t>  planted_over {0};

#    if defined(SHNG_OS_FREEBSD) && defined(SHNG_ARCH_X64)
        auto ip_of(ucontext_t &uc) -> __register_t & {
            return uc.uc_mcontext.mc_rip;
        }
#    elif defined(SHNG_OS_FREEBSD) && defined(SHNG_ARCH_X86)
        auto ip_of(ucontext_t &uc) -> __register_t & {
            return uc.uc_mcontext.mc_eip;
        }
#    elif defined(SHNG_OS_FREEBSD) && (defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64))
        auto ip_of(ucontext_t &uc) -> __register_t & {
#        ifdef SHNG_ARCH_ARM64
            return uc.uc_mcontext.mc_gpregs.gp_elr;
#        else
            return uc.uc_mcontext.mc_gpregs.gp_sepc;
#        endif
        }
#    elif defined(SHNG_OS_FREEBSD) && defined(SHNG_ARCH_ARM32)
        auto ip_of(ucontext_t &uc) -> __greg_t & {
            return uc.uc_mcontext.__gregs[_REG_PC];
        }
#    elifdef SHNG_ARCH_X64
        auto ip_of(ucontext_t &uc) -> greg_t & {
            return uc.uc_mcontext.gregs[REG_RIP];
        }
#    elifdef SHNG_ARCH_X86
        auto ip_of(ucontext_t &uc) -> greg_t & {
            return uc.uc_mcontext.gregs[REG_EIP];
        }
#    elifdef SHNG_ARCH_RV64
        auto ip_of(ucontext_t &uc) -> decltype((uc.uc_mcontext.__gregs[0])) {
            return uc.uc_mcontext.__gregs[0];
        }
#    elifdef SHNG_ARCH_ARM32
        auto ip_of(ucontext_t &uc) -> decltype((uc.uc_mcontext.arm_pc)) {
            return uc.uc_mcontext.arm_pc;
        }
#    else
        auto ip_of(ucontext_t &uc) -> decltype((uc.uc_mcontext.pc)) {
            return uc.uc_mcontext.pc;
        }
#    endif

#    ifdef SHNG_ARCH_ARM32
        /// Whether the context was interrupted in Thumb state.
        auto thumb_of(const ucontext_t &uc) -> bool {
#        ifdef SHNG_OS_FREEBSD
            return (uc.uc_mcontext.__gregs[_REG_CPSR] & 0x20U) != 0;
#        else
            return (uc.uc_mcontext.arm_cpsr & 0x20U) != 0;
#        endif
        }
#    endif

        /// Whether si_code `code` says the kernel raised the signal for an instruction the
        /// thread executed, rather than a process sending it. FreeBSD numbers the sender codes
        /// from SI_USER (0x10001) up and the fault codes from 1.
        auto from_kernel(int code) -> bool {
#    ifdef SHNG_OS_FREEBSD
            return code > 0 && code < SI_USER;
#    else
            return code > 0;
#    endif
        }

        void on_trap(int /*sig*/, siginfo_t *info, void *context) {
            last_code.store(info->si_code);
#    ifdef SHNG_OS_LINUX
            // On ARM a watchpoint reports before the access, and the kernel steps over it only
            // up to the first instruction of this handler, so returning to the access with the
            // watchpoint armed takes it again. Like any application with such a watchpoint,
            // this disarms it; on x86 the access is done already.
            if (const int fd = watchpoint_fd.load(); info->si_code == k_trap_perf && fd >= 0) {
                ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
            }
#    endif
            auto      &ip = ip_of(*static_cast<ucontext_t *>(context));
            const auto at = static_cast<std::uintptr_t>(ip) - k_trap_ip_offset;
            if (const auto planted = planted_at.load(); planted != 0 && at == planted) {
                // As a debugger would: the instruction back, and the thread onto it.
                put_code(planted, planted_over.load());
                ip = static_cast<std::remove_reference_t<decltype(ip)>>(planted);
            }
#    ifdef SHNG_ARCH_ARM64
            else if (from_kernel(info->si_code) && is_brk_at(at)) {
                // The pc is on the BRK; go on after it, as after an int3.
                ip += 4;
            }
#    elifdef SHNG_ARCH_RV64
            else if (const std::size_t n = ebreak_length(at);
                     from_kernel(info->si_code) && n != 0) {
                // The pc is on the EBREAK; go on after it, as after an int3.
                ip += n;
            }
#    elifdef SHNG_ARCH_ARM32
            else if (const std::size_t n =
                         udf_length(at, thumb_of(*static_cast<ucontext_t *>(context)));
                     from_kernel(info->si_code) && n != 0) {
                // The pc is on the UDF; go on after it, as after an int3.
                ip += n;
            }
#    endif
            calls.fetch_add(1);
        }

        /// Set in a child process that wants another action in place of on_trap: "default"
        /// or "ignore".
        constexpr const char *k_action_variable = "SHNG_TEST_BREAKPOINT_PREVIOUS";

        auto install() -> bool {
            struct sigaction sa {};
            sigemptyset(&sa.sa_mask);
            // Runs before main and before any thread exists.
            // NOLINTNEXTLINE(concurrency-mt-unsafe)
            const char *action = std::getenv(k_action_variable);
            if (action != nullptr && std::strcmp(action, "default") == 0) {
                sa.sa_handler = SIG_DFL;
            } else if (action != nullptr && std::strcmp(action, "ignore") == 0) {
                sa.sa_handler = SIG_IGN;
            } else {
                sa.sa_sigaction = &on_trap;
                sa.sa_flags     = SA_SIGINFO;
            }
            // On ARM32 a trap is SIGILL, and the library takes SIGTRAP as well.
            return sigaction(SIGTRAP, &sa, nullptr) == 0 &&
                   sigaction(k_trap_signal, &sa, nullptr) == 0;
        }

        const bool installed = install();
    } // namespace previous

    /// A breakpoint trap that no trap instruction raised.
    void raise_software_trap() {
        REQUIRE(raise(k_trap_signal) == 0);
    }
#endif

    std::atomic<int> g_hits {0};

    void count_hit(context & /*ctx*/) {
        g_hits.fetch_add(1);
    }

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
    /// Skips the running test unless this process can arm a hardware breakpoint, or fails it when
    /// the environment variable SHNG_TEST_REQUIRE_HARDWARE is exactly "1". Linux refuses
    /// one with the errno of perf_event_open (a kernel before 5.13, perf_event_paranoid, a CPU
    /// or an emulator without perf execute breakpoints); Windows x86/x64 with the error of
    /// Get/SetThreadContext, or ERROR_NOT_SUPPORTED if the debug registers it set did not
    /// stick.
    void require_hardware() {
        auto code = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at),
                                                        &count_hit,
                                                        {},
                                                        breakpoint_kind::hardware);
        if (h.has_value()) {
            return;
        }
        REQUIRE(h.error().code == errc::not_supported);
        REQUIRE(h.error().os_code != 0);
#    ifdef SHNG_OS_WINDOWS
        char       required[2] = {};
        const auto length      = GetEnvironmentVariableA("SHNG_TEST_REQUIRE_HARDWARE", required, 2);
        const bool must_run    = length == 1 && required[0] == '1';
        if (must_run) {
            FAIL("the debug registers could not be set: error " << h.error().os_code);
        }
        SKIP("the debug registers could not be set: error " << h.error().os_code);
#    else
        const char *required = std::getenv("SHNG_TEST_REQUIRE_HARDWARE");
        const bool  must_run = required != nullptr && std::string_view(required) == "1";
        const auto  refused =
            std::format("perf_event_open refused the hardware breakpoint: errno {} ({})",
                        h.error().os_code,
                        std::strerror(static_cast<int>(h.error().os_code)));
        if (must_run) {
            FAIL(refused);
        }
        SKIP(refused);
#    endif
    }
#endif

#ifdef SHNG_OS_WINDOWS
    /// Whether the process runs under Wine, whose ntdll exports wine_get_version.
    auto under_wine() -> bool {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll != nullptr && GetProcAddress(ntdll, "wine_get_version") != nullptr;
    }

    /// Measured under Wine 11.22 (x64 and new WoW64): a thread that Get/SetThreadContext is
    /// called on while it is suspended in the middle of Wine's handling of a debug register
    /// hit never answers, and neither does one created by a thread that was suspended while
    /// creating it. Either hangs every freeze, the one enabling and disabling a hardware hook
    /// included. Native Windows handles both in the kernel.
    void skip_hits_during_freeze_under_wine() {
        if (under_wine()) {
            SKIP("Wine: a freeze hangs on a thread suspended inside Wine's handling of a debug "
                 "register hit");
        }
    }

    void skip_thread_creation_during_freeze_under_wine() {
        if (under_wine()) {
            SKIP("Wine: a freeze hangs on a thread whose creator was suspended while creating "
                 "it");
        }
    }
#endif

#ifdef SHNG_ARCH_ARM32
    // Compiled in each state, whatever the compiler defaults to.
    [[gnu::target("arm")]] SHNG_TEST_NOINLINE auto compiled_target_a32(int a, int b) -> int {
        volatile int x = a;
        volatile int y = b;
        return (x * 3) + y;
    }

    [[gnu::target("thumb")]] SHNG_TEST_NOINLINE auto compiled_target_t32(int a, int b) -> int {
        volatile int x = a;
        volatile int y = b;
        return (x * 3) + y;
    }

    /// The compiled function in the state of the run.
    auto compiled_target() -> int (*)(int, int) {
        // Not through a template: GCC gives each target attribute its own function type.
        return reinterpret_cast<int (*)(int, int)>(
            g_thumb ? reinterpret_cast<std::uintptr_t>(&compiled_target_t32)
                    : reinterpret_cast<std::uintptr_t>(&compiled_target_a32));
    }
#else
    SHNG_TEST_NOINLINE auto compiled_target_fn(int a, int b) -> int {
        volatile int x = a;
        volatile int y = b;
        return (x * 3) + y;
    }

    auto compiled_target() -> int (*)(int, int) {
        return &compiled_target_fn;
    }
#endif

    struct recording_observer {
        static inline int                       patches   = 0;
        static inline int                       unpatches = 0;
        static inline std::uintptr_t            address   = 0;
        static inline std::vector<std::uint8_t> original;
        static inline std::vector<std::uint8_t> replacement;
        static inline std::vector<std::uint8_t> restored;
        static inline patch_kind                patch {};
        static inline patch_kind                unpatch {};

        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> o,
                             std::span<const std::uint8_t> r,
                             patch_kind                    kind) {
            ++patches;
            address = a;
            original.assign(o.begin(), o.end());
            replacement.assign(r.begin(), r.end());
            patch = kind;
        }
        static void
            on_unpatch(std::uintptr_t /*a*/, std::span<const std::uint8_t> r, patch_kind kind) {
            ++unpatches;
            restored.assign(r.begin(), r.end());
            unpatch = kind;
        }
    };

    /// alloc::nearby, counting what is outstanding.
    struct counting_alloc {
        static inline std::atomic<int>            outstanding {0};
        static inline std::atomic<std::uintptr_t> last {0};

        static auto allocate(std::size_t n, alloc::near_range r, const options &o)
            -> std::expected<alloc::allocation, error> {
            auto a = alloc::nearby::allocate(n, r, o);
            if (a) {
                last.store(a->exec);
                outstanding.fetch_add(1);
            }
            return a;
        }
        static void free(const alloc::allocation &a) {
            outstanding.fetch_sub(1);
            alloc::nearby::free(a);
        }
    };
#ifdef SHNG_ARCH_ARM64
    /// The flags the round trip sets and reads: N, Z, C and V.
    constexpr std::uintptr_t k_flag_mask = 0xF000'0000U;
#elifdef SHNG_ARCH_RV64
    /// The fcsr bits the round trip sets and reads: frm and fflags.
    constexpr std::uintptr_t k_flag_mask = 0xFF;
#elifdef SHNG_ARCH_ARM32
    // The ARM32 round trip is a test of its own, with the harness the mid-hook tests use.
#else
    /// The flags the round trip sets and reads: CF, PF, AF, ZF, SF and OF.
    constexpr std::uintptr_t k_flag_mask = 0x8D5;
#endif

#ifndef SHNG_OS_WINDOWS
    /// Runs this test binary again with only `test_name` selected and `previous_action` in
    /// place of the SIGTRAP handler; returns its wait status.
    auto run_child(const char *test_name, const char *previous_action) -> int {
#    ifdef SHNG_OS_FREEBSD
        // procfs is not mounted by default; the kernel passes the path in the auxiliary vector.
        std::array<char, 1024> exe {};
        REQUIRE(elf_aux_info(AT_EXECPATH, exe.data(), static_cast<int>(exe.size())) == 0);
#    else
        const std::array<char, 15> exe {"/proc/self/exe"};
#    endif
        const pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            // No core file for the deaths these children are meant to die.
            const rlimit none {};
            setrlimit(RLIMIT_CORE, &none);
            setenv(previous::k_action_variable, previous_action, 1);
            execl(exe.data(), "safetyhook-ng.tests", test_name, static_cast<char *>(nullptr));
            _exit(127);
        }
        int status = 0;
        REQUIRE(waitpid(pid, &status, 0) == pid);
        return status;
    }
#endif

    std::atomic<bool> g_callee_entered {false};
    std::atomic<bool> g_callee_release {false};

    /// Called from k_call_out's helper; returns to the instruction after the hooked call.
    auto blocking_callee() -> int {
        g_callee_entered.store(true);
        while (!g_callee_release.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        return 41;
    }
} // namespace

// The ARM32 round trip, in either state, is with the ARM32 cases at the end.
#if !defined(SHNG_ARCH_ARM32) && (!defined(_MSC_VER) || defined(__clang__))
extern "C" {
/// Loads every register from `in`, runs the one-byte nop at shng_test_bp_roundtrip_site,
/// then stores every register to `out`.
void shng_test_bp_roundtrip(const void *in, void *out);
// An address label, not an object.
// NOLINTNEXTLINE(*-avoid-c-arrays)
extern const char shng_test_bp_roundtrip_site[];
#    ifdef SHNG_ARCH_RV64
// NOLINTNEXTLINE(*-avoid-c-arrays)
extern const char shng_test_bp_roundtrip_end[];
#    endif
}

// The harness has to hold every register at once, which only assembly can do. The object
// formats differ in how a function is declared and, on 32-bit Windows, in the symbol's name.
// NOLINTBEGIN(cppcoreguidelines-macro-usage)
#    ifdef SHNG_OS_WINDOWS
#        ifdef SHNG_ARCH_X86
#            define SHNG_TEST_SYMBOL(name) "_" name
#        else
#            define SHNG_TEST_SYMBOL(name) name
#        endif
// clang-cl assembles file-scope assembly as Intel syntax unless told otherwise.
#        define SHNG_TEST_FUNCTION(name)                    \
            ".att_syntax\n.text\n.globl " SHNG_TEST_SYMBOL( \
                name) "\n"                                  \
                      ".globl " SHNG_TEST_SYMBOL(name "_site") "\n" SHNG_TEST_SYMBOL(name) ":\n"
#        define SHNG_TEST_FUNCTION_END(name) ".intel_syntax noprefix\n"
#    else
#        define SHNG_TEST_SYMBOL(name) name
#        define SHNG_TEST_FUNCTION(name)                                             \
            ".pushsection .text\n.globl " name "\n.globl " name "_site\n.type " name \
            ", @function\n" name ":\n"
#        define SHNG_TEST_FUNCTION_END(name) ".size " name ", . - " name "\n.popsection\n"
#    endif
#    define SHNG_TEST_SITE(name) SHNG_TEST_SYMBOL(name "_site") ":\n"
// NOLINTEND(cppcoreguidelines-macro-usage)

#    if defined(SHNG_ARCH_X64)
// The image pointer is in rdi and `out` on the stack from here on. Offsets are those of
// register_image.
__asm__(SHNG_TEST_FUNCTION("shng_test_bp_roundtrip")
#        ifdef SHNG_OS_WINDOWS
        // rcx = in, rdx = out; rdi, rsi and xmm6-xmm15 are the caller's as well.
        R"(
    push %rbx
    push %rbp
    push %rdi
    push %rsi
    push %r12
    push %r13
    push %r14
    push %r15
    sub $168, %rsp
    movups %xmm6, 0(%rsp)
    movups %xmm7, 16(%rsp)
    movups %xmm8, 32(%rsp)
    movups %xmm9, 48(%rsp)
    movups %xmm10, 64(%rsp)
    movups %xmm11, 80(%rsp)
    movups %xmm12, 96(%rsp)
    movups %xmm13, 112(%rsp)
    movups %xmm14, 128(%rsp)
    movups %xmm15, 144(%rsp)
    push %rdx
    mov %rcx, %rdi
)"
#        else
        // rdi = in, rsi = out.
        R"(
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    push %rsi
)"
#        endif
        R"(
    pushq 128(%rdi)
    popfq
    movups 136(%rdi), %xmm0
    movups 152(%rdi), %xmm1
    movups 168(%rdi), %xmm2
    movups 184(%rdi), %xmm3
    movups 200(%rdi), %xmm4
    movups 216(%rdi), %xmm5
    movups 232(%rdi), %xmm6
    movups 248(%rdi), %xmm7
    movups 264(%rdi), %xmm8
    movups 280(%rdi), %xmm9
    movups 296(%rdi), %xmm10
    movups 312(%rdi), %xmm11
    movups 328(%rdi), %xmm12
    movups 344(%rdi), %xmm13
    movups 360(%rdi), %xmm14
    movups 376(%rdi), %xmm15
    mov 0(%rdi), %rax
    mov 8(%rdi), %rbx
    mov 16(%rdi), %rcx
    mov 24(%rdi), %rdx
    mov 32(%rdi), %rsi
    mov 48(%rdi), %rbp
    mov 56(%rdi), %r8
    mov 64(%rdi), %r9
    mov 72(%rdi), %r10
    mov 80(%rdi), %r11
    mov 88(%rdi), %r12
    mov 96(%rdi), %r13
    mov 104(%rdi), %r14
    mov 112(%rdi), %r15
    mov 40(%rdi), %rdi
)" SHNG_TEST_SITE("shng_test_bp_roundtrip") R"(
    nop
    xchg %rax, (%rsp)
    mov %rbx, 8(%rax)
    mov %rcx, 16(%rax)
    mov %rdx, 24(%rax)
    mov %rsi, 32(%rax)
    mov %rdi, 40(%rax)
    mov %rbp, 48(%rax)
    mov %r8, 56(%rax)
    mov %r9, 64(%rax)
    mov %r10, 72(%rax)
    mov %r11, 80(%rax)
    mov %r12, 88(%rax)
    mov %r13, 96(%rax)
    mov %r14, 104(%rax)
    mov %r15, 112(%rax)
    mov %rsp, 120(%rax)
    pushfq
    popq 128(%rax)
    movups %xmm0, 136(%rax)
    movups %xmm1, 152(%rax)
    movups %xmm2, 168(%rax)
    movups %xmm3, 184(%rax)
    movups %xmm4, 200(%rax)
    movups %xmm5, 216(%rax)
    movups %xmm6, 232(%rax)
    movups %xmm7, 248(%rax)
    movups %xmm8, 264(%rax)
    movups %xmm9, 280(%rax)
    movups %xmm10, 296(%rax)
    movups %xmm11, 312(%rax)
    movups %xmm12, 328(%rax)
    movups %xmm13, 344(%rax)
    movups %xmm14, 360(%rax)
    movups %xmm15, 376(%rax)
    pop %rcx
    mov %rcx, 0(%rax)
)"
#        ifdef SHNG_OS_WINDOWS
                                            R"(
    movups 0(%rsp), %xmm6
    movups 16(%rsp), %xmm7
    movups 32(%rsp), %xmm8
    movups 48(%rsp), %xmm9
    movups 64(%rsp), %xmm10
    movups 80(%rsp), %xmm11
    movups 96(%rsp), %xmm12
    movups 112(%rsp), %xmm13
    movups 128(%rsp), %xmm14
    movups 144(%rsp), %xmm15
    add $168, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rsi
    pop %rdi
    pop %rbp
    pop %rbx
    ret
)"
#        else
                                            R"(
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
)"
#        endif
        SHNG_TEST_FUNCTION_END("shng_test_bp_roundtrip"));
#    elif defined(SHNG_ARCH_X86)
// cdecl: in at 4(%esp), out at 8(%esp). Offsets are those of register_image.
__asm__(SHNG_TEST_FUNCTION("shng_test_bp_roundtrip") R"(
    push %ebx
    push %ebp
    push %esi
    push %edi
    mov 20(%esp), %eax
    pushl 24(%esp)
    pushl 32(%eax)
    popfl
    movups 36(%eax), %xmm0
    movups 52(%eax), %xmm1
    movups 68(%eax), %xmm2
    movups 84(%eax), %xmm3
    movups 100(%eax), %xmm4
    movups 116(%eax), %xmm5
    movups 132(%eax), %xmm6
    movups 148(%eax), %xmm7
    mov 4(%eax), %ebx
    mov 8(%eax), %ecx
    mov 12(%eax), %edx
    mov 16(%eax), %esi
    mov 20(%eax), %edi
    mov 24(%eax), %ebp
    mov 0(%eax), %eax
)" SHNG_TEST_SITE("shng_test_bp_roundtrip") R"(
    nop
    xchg %eax, (%esp)
    mov %ebx, 4(%eax)
    mov %ecx, 8(%eax)
    mov %edx, 12(%eax)
    mov %esi, 16(%eax)
    mov %edi, 20(%eax)
    mov %ebp, 24(%eax)
    mov %esp, 28(%eax)
    pushfl
    popl 32(%eax)
    movups %xmm0, 36(%eax)
    movups %xmm1, 52(%eax)
    movups %xmm2, 68(%eax)
    movups %xmm3, 84(%eax)
    movups %xmm4, 100(%eax)
    movups %xmm5, 116(%eax)
    movups %xmm6, 132(%eax)
    movups %xmm7, 148(%eax)
    pop %ecx
    mov %ecx, 0(%eax)
    pop %edi
    pop %esi
    pop %ebp
    pop %ebx
    ret
)" SHNG_TEST_FUNCTION_END("shng_test_bp_roundtrip"));
#    elif defined(SHNG_ARCH_ARM64)
// x0 = in, x1 = out. Offsets are those of register_image: x at 0, sp 248, nzcv 256, fpsr 264,
// fpcr 272, q at 288. The frame keeps x19-x30, d8-d15, `out` and the caller's FPCR.
__asm__(SHNG_TEST_FUNCTION("shng_test_bp_roundtrip") R"(
    stp x29, x30, [sp, #-192]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    mrs x2, fpcr
    stp x1, x2, [sp, #160]
    ldr x2, [x0, #256]
    msr nzcv, x2
    ldr x2, [x0, #264]
    msr fpsr, x2
    ldr x2, [x0, #272]
    msr fpcr, x2
    add x2, x0, #288
    ldp q0, q1, [x2, #0]
    ldp q2, q3, [x2, #32]
    ldp q4, q5, [x2, #64]
    ldp q6, q7, [x2, #96]
    ldp q8, q9, [x2, #128]
    ldp q10, q11, [x2, #160]
    ldp q12, q13, [x2, #192]
    ldp q14, q15, [x2, #224]
    ldp q16, q17, [x2, #256]
    ldp q18, q19, [x2, #288]
    ldp q20, q21, [x2, #320]
    ldp q22, q23, [x2, #352]
    ldp q24, q25, [x2, #384]
    ldp q26, q27, [x2, #416]
    ldp q28, q29, [x2, #448]
    ldp q30, q31, [x2, #480]
    ldp x1, x2, [x0, #8]
    ldp x3, x4, [x0, #24]
    ldp x5, x6, [x0, #40]
    ldp x7, x8, [x0, #56]
    ldp x9, x10, [x0, #72]
    ldp x11, x12, [x0, #88]
    ldp x13, x14, [x0, #104]
    ldp x15, x16, [x0, #120]
    ldp x17, x18, [x0, #136]
    ldp x19, x20, [x0, #152]
    ldp x21, x22, [x0, #168]
    ldp x23, x24, [x0, #184]
    ldp x25, x26, [x0, #200]
    ldp x27, x28, [x0, #216]
    ldp x29, x30, [x0, #232]
    ldr x0, [x0, #0]
)" SHNG_TEST_SITE("shng_test_bp_roundtrip") R"(
    nop
    stp x0, x1, [sp, #-16]!
    ldr x0, [sp, #176]
    str x2, [x0, #16]
    stp x3, x4, [x0, #24]
    stp x5, x6, [x0, #40]
    stp x7, x8, [x0, #56]
    stp x9, x10, [x0, #72]
    stp x11, x12, [x0, #88]
    stp x13, x14, [x0, #104]
    stp x15, x16, [x0, #120]
    stp x17, x18, [x0, #136]
    stp x19, x20, [x0, #152]
    stp x21, x22, [x0, #168]
    stp x23, x24, [x0, #184]
    stp x25, x26, [x0, #200]
    stp x27, x28, [x0, #216]
    stp x29, x30, [x0, #232]
    mrs x2, nzcv
    str x2, [x0, #256]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x0, #0]
    mov x2, sp
    str x2, [x0, #248]
    mrs x2, fpsr
    str x2, [x0, #264]
    mrs x2, fpcr
    str x2, [x0, #272]
    add x2, x0, #288
    stp q0, q1, [x2, #0]
    stp q2, q3, [x2, #32]
    stp q4, q5, [x2, #64]
    stp q6, q7, [x2, #96]
    stp q8, q9, [x2, #128]
    stp q10, q11, [x2, #160]
    stp q12, q13, [x2, #192]
    stp q14, q15, [x2, #224]
    stp q16, q17, [x2, #256]
    stp q18, q19, [x2, #288]
    stp q20, q21, [x2, #320]
    stp q22, q23, [x2, #352]
    stp q24, q25, [x2, #384]
    stp q26, q27, [x2, #416]
    stp q28, q29, [x2, #448]
    stp q30, q31, [x2, #480]
    ldr x2, [sp, #168]
    msr fpcr, x2
    ldp d14, d15, [sp, #144]
    ldp d12, d13, [sp, #128]
    ldp d10, d11, [sp, #112]
    ldp d8, d9, [sp, #96]
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #192
    ret
)" SHNG_TEST_FUNCTION_END("shng_test_bp_roundtrip"));
#    elif defined(SHNG_ARCH_RV64)
// a0 = in, a1 = out. Offsets are those of register_image: x[n] at 8 * n, sp 256, fcsr 264, f at
// 272. The frame keeps ra, gp, tp, s0-s11, fs0-fs11, `out` and the caller's fcsr. Between the
// loads and the restores at the end gp and tp hold the image's values, so nothing that uses
// them (the C library, TLS) may run on this thread then but the breakpoint handler, which
// runs with the `in` values and resumes with the ones the callback wrote. Position-independent:
// the test runs a copy of it (up to shng_test_bp_roundtrip_end) from a code buffer.
__asm__(SHNG_TEST_FUNCTION("shng_test_bp_roundtrip") R"(
    addi sp, sp, -240
    sd ra, 0(sp)
    sd gp, 8(sp)
    sd tp, 16(sp)
    sd s0, 24(sp)
    sd s1, 32(sp)
    sd s2, 40(sp)
    sd s3, 48(sp)
    sd s4, 56(sp)
    sd s5, 64(sp)
    sd s6, 72(sp)
    sd s7, 80(sp)
    sd s8, 88(sp)
    sd s9, 96(sp)
    sd s10, 104(sp)
    sd s11, 112(sp)
    fsd fs0, 120(sp)
    fsd fs1, 128(sp)
    fsd fs2, 136(sp)
    fsd fs3, 144(sp)
    fsd fs4, 152(sp)
    fsd fs5, 160(sp)
    fsd fs6, 168(sp)
    fsd fs7, 176(sp)
    fsd fs8, 184(sp)
    fsd fs9, 192(sp)
    fsd fs10, 200(sp)
    fsd fs11, 208(sp)
    sd a1, 216(sp)
    frcsr t0
    sd t0, 224(sp)
    ld t0, 264(a0)
    fscsr t0
    fld f0, 272(a0)
    fld f1, 280(a0)
    fld f2, 288(a0)
    fld f3, 296(a0)
    fld f4, 304(a0)
    fld f5, 312(a0)
    fld f6, 320(a0)
    fld f7, 328(a0)
    fld f8, 336(a0)
    fld f9, 344(a0)
    fld f10, 352(a0)
    fld f11, 360(a0)
    fld f12, 368(a0)
    fld f13, 376(a0)
    fld f14, 384(a0)
    fld f15, 392(a0)
    fld f16, 400(a0)
    fld f17, 408(a0)
    fld f18, 416(a0)
    fld f19, 424(a0)
    fld f20, 432(a0)
    fld f21, 440(a0)
    fld f22, 448(a0)
    fld f23, 456(a0)
    fld f24, 464(a0)
    fld f25, 472(a0)
    fld f26, 480(a0)
    fld f27, 488(a0)
    fld f28, 496(a0)
    fld f29, 504(a0)
    fld f30, 512(a0)
    fld f31, 520(a0)
    ld x1, 8(a0)
    ld x3, 24(a0)
    ld x4, 32(a0)
    ld x5, 40(a0)
    ld x6, 48(a0)
    ld x7, 56(a0)
    ld x8, 64(a0)
    ld x9, 72(a0)
    ld x11, 88(a0)
    ld x12, 96(a0)
    ld x13, 104(a0)
    ld x14, 112(a0)
    ld x15, 120(a0)
    ld x16, 128(a0)
    ld x17, 136(a0)
    ld x18, 144(a0)
    ld x19, 152(a0)
    ld x20, 160(a0)
    ld x21, 168(a0)
    ld x22, 176(a0)
    ld x23, 184(a0)
    ld x24, 192(a0)
    ld x25, 200(a0)
    ld x26, 208(a0)
    ld x27, 216(a0)
    ld x28, 224(a0)
    ld x29, 232(a0)
    ld x30, 240(a0)
    ld x31, 248(a0)
    ld x10, 80(a0)
)" SHNG_TEST_SITE("shng_test_bp_roundtrip") R"(
    .4byte 0x00000013
    addi sp, sp, -16
    sd a0, 0(sp)
    ld a0, 232(sp)
    sd x1, 8(a0)
    sd x3, 24(a0)
    sd x4, 32(a0)
    sd x5, 40(a0)
    sd x6, 48(a0)
    sd x7, 56(a0)
    sd x8, 64(a0)
    sd x9, 72(a0)
    sd x11, 88(a0)
    sd x12, 96(a0)
    sd x13, 104(a0)
    sd x14, 112(a0)
    sd x15, 120(a0)
    sd x16, 128(a0)
    sd x17, 136(a0)
    sd x18, 144(a0)
    sd x19, 152(a0)
    sd x20, 160(a0)
    sd x21, 168(a0)
    sd x22, 176(a0)
    sd x23, 184(a0)
    sd x24, 192(a0)
    sd x25, 200(a0)
    sd x26, 208(a0)
    sd x27, 216(a0)
    sd x28, 224(a0)
    sd x29, 232(a0)
    sd x30, 240(a0)
    sd x31, 248(a0)
    ld t0, 0(sp)
    sd t0, 80(a0)
    addi t0, sp, 16
    sd t0, 256(a0)
    frcsr t0
    sd t0, 264(a0)
    fsd f0, 272(a0)
    fsd f1, 280(a0)
    fsd f2, 288(a0)
    fsd f3, 296(a0)
    fsd f4, 304(a0)
    fsd f5, 312(a0)
    fsd f6, 320(a0)
    fsd f7, 328(a0)
    fsd f8, 336(a0)
    fsd f9, 344(a0)
    fsd f10, 352(a0)
    fsd f11, 360(a0)
    fsd f12, 368(a0)
    fsd f13, 376(a0)
    fsd f14, 384(a0)
    fsd f15, 392(a0)
    fsd f16, 400(a0)
    fsd f17, 408(a0)
    fsd f18, 416(a0)
    fsd f19, 424(a0)
    fsd f20, 432(a0)
    fsd f21, 440(a0)
    fsd f22, 448(a0)
    fsd f23, 456(a0)
    fsd f24, 464(a0)
    fsd f25, 472(a0)
    fsd f26, 480(a0)
    fsd f27, 488(a0)
    fsd f28, 496(a0)
    fsd f29, 504(a0)
    fsd f30, 512(a0)
    fsd f31, 520(a0)
    addi sp, sp, 16
    ld t0, 224(sp)
    fscsr t0
    fld fs0, 120(sp)
    fld fs1, 128(sp)
    fld fs2, 136(sp)
    fld fs3, 144(sp)
    fld fs4, 152(sp)
    fld fs5, 160(sp)
    fld fs6, 168(sp)
    fld fs7, 176(sp)
    fld fs8, 184(sp)
    fld fs9, 192(sp)
    fld fs10, 200(sp)
    fld fs11, 208(sp)
    ld s0, 24(sp)
    ld s1, 32(sp)
    ld s2, 40(sp)
    ld s3, 48(sp)
    ld s4, 56(sp)
    ld s5, 64(sp)
    ld s6, 72(sp)
    ld s7, 80(sp)
    ld s8, 88(sp)
    ld s9, 96(sp)
    ld s10, 104(sp)
    ld s11, 112(sp)
    ld tp, 16(sp)
    ld gp, 8(sp)
    ld ra, 0(sp)
    addi sp, sp, 240
    ret
.globl shng_test_bp_roundtrip_end
shng_test_bp_roundtrip_end:
)" SHNG_TEST_FUNCTION_END("shng_test_bp_roundtrip"));
#    endif

namespace {
#    if defined(SHNG_ARCH_ARM64)
    static_assert(offsetof(register_image, sp) == 248);
    static_assert(offsetof(register_image, flags) == 256);
    static_assert(offsetof(register_image, fpsr) == 264);
    static_assert(offsetof(register_image, fpcr) == 272);
    static_assert(offsetof(register_image, xmm) == 288);

    /// x0-x30 of `ctx`, in order.
    auto gprs(context &ctx) -> std::array<std::uint64_t *, 31> {
        std::array<std::uint64_t *, 31> out {};
        static_assert(offsetof(context, x30) == 30 * sizeof(std::uint64_t));
        for (std::size_t i = 0; i < out.size(); ++i) {
            // x0-x30 are consecutive fields.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            out.at(i) = &ctx.x0 + i;
        }
        return out;
    }
    auto gprs(register_image &image) -> std::array<std::uint64_t *, 31> {
        std::array<std::uint64_t *, 31> out {};
        for (std::size_t i = 0; i < out.size(); ++i) {
            out.at(i) = &image.x[i];
        }
        return out;
    }
    auto flags_of(context &ctx) -> std::uint64_t & {
        return ctx.nzcv;
    }
    auto sp_of(context &ctx) -> std::uint64_t & {
        return ctx.sp;
    }
    auto xmms(context &ctx) -> std::array<arm64::qreg *, k_xmm_count> {
        std::array<arm64::qreg *, k_xmm_count> out {};
        static_assert(offsetof(context, q31) - offsetof(context, q0) == 31 * sizeof(arm64::qreg));
        for (std::size_t i = 0; i < out.size(); ++i) {
            // q0-q31 are consecutive fields.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            out.at(i) = &ctx.q0 + i;
        }
        return out;
    }
#    elif defined(SHNG_ARCH_X64)
    static_assert(offsetof(register_image, sp) == 120);
    static_assert(offsetof(register_image, flags) == 128);
    static_assert(offsetof(register_image, xmm) == 136);

    /// The general-purpose registers of `ctx` in register_image order, without the stack
    /// pointer.
    auto gprs(context &ctx) -> std::array<std::uintptr_t *, 15> {
        return {&ctx.rax,
                &ctx.rbx,
                &ctx.rcx,
                &ctx.rdx,
                &ctx.rsi,
                &ctx.rdi,
                &ctx.rbp,
                &ctx.r8,
                &ctx.r9,
                &ctx.r10,
                &ctx.r11,
                &ctx.r12,
                &ctx.r13,
                &ctx.r14,
                &ctx.r15};
    }
    auto gprs(register_image &image) -> std::array<std::uint64_t *, 15> {
        return {&image.rax,
                &image.rbx,
                &image.rcx,
                &image.rdx,
                &image.rsi,
                &image.rdi,
                &image.rbp,
                &image.r8,
                &image.r9,
                &image.r10,
                &image.r11,
                &image.r12,
                &image.r13,
                &image.r14,
                &image.r15};
    }
    auto flags_of(context &ctx) -> std::uintptr_t & {
        return ctx.rflags;
    }
    auto sp_of(context &ctx) -> std::uintptr_t & {
        return ctx.rsp;
    }
    auto xmms(context &ctx) -> std::array<x86::xmm *, k_xmm_count> {
        return {&ctx.xmm0,
                &ctx.xmm1,
                &ctx.xmm2,
                &ctx.xmm3,
                &ctx.xmm4,
                &ctx.xmm5,
                &ctx.xmm6,
                &ctx.xmm7,
                &ctx.xmm8,
                &ctx.xmm9,
                &ctx.xmm10,
                &ctx.xmm11,
                &ctx.xmm12,
                &ctx.xmm13,
                &ctx.xmm14,
                &ctx.xmm15};
    }
#    elif defined(SHNG_ARCH_RV64)
    static_assert(offsetof(register_image, sp) == 256);
    static_assert(offsetof(register_image, flags) == 264);
    static_assert(offsetof(register_image, xmm) == 272);

    /// The registers of `ctx` the image carries in x[], in order: x1 and x3-x31.
    auto gprs(context &ctx) -> std::array<std::uint64_t *, 30> {
        std::array<std::uint64_t *, 30> out {};
        static_assert(offsetof(context, x31) == 31 * sizeof(std::uint64_t));
        for (std::size_t i = 0; i < out.size(); ++i) {
            // x0-x31 are consecutive fields.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            out.at(i) = &ctx.x0 + (i == 0 ? 1 : i + 2);
        }
        return out;
    }
    auto gprs(register_image &image) -> std::array<std::uint64_t *, 30> {
        std::array<std::uint64_t *, 30> out {};
        for (std::size_t i = 0; i < out.size(); ++i) {
            out.at(i) = &image.x[i == 0 ? 1 : i + 2];
        }
        return out;
    }
    auto flags_of(context &ctx) -> std::uint64_t & {
        return ctx.fcsr;
    }
    auto sp_of(context &ctx) -> std::uint64_t & {
        return ctx.sp;
    }
    auto xmms(context &ctx) -> std::array<rv64::freg *, k_xmm_count> {
        std::array<rv64::freg *, k_xmm_count> out {};
        static_assert(offsetof(context, f31) - offsetof(context, f0) == 31 * sizeof(rv64::freg));
        for (std::size_t i = 0; i < out.size(); ++i) {
            // f0-f31 are consecutive fields.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            out.at(i) = &ctx.f0 + i;
        }
        return out;
    }

    /// The thread's own gp and tp, which the handler needs to run.
    auto own_gp() -> std::uint64_t {
        std::uint64_t v = 0;
        __asm__("mv %0, gp" : "=r"(v));
        return v;
    }
    auto own_tp() -> std::uint64_t {
        std::uint64_t v = 0;
        __asm__("mv %0, tp" : "=r"(v));
        return v;
    }
#    elif defined(SHNG_ARCH_X86)
    static_assert(offsetof(register_image, sp) == 28);
    static_assert(offsetof(register_image, flags) == 32);
    static_assert(offsetof(register_image, xmm) == 36);

    auto gprs(context &ctx) -> std::array<std::uintptr_t *, 7> {
        return {&ctx.eax, &ctx.ebx, &ctx.ecx, &ctx.edx, &ctx.esi, &ctx.edi, &ctx.ebp};
    }
    auto gprs(register_image &image) -> std::array<std::uint32_t *, 7> {
        return {&image.eax, &image.ebx, &image.ecx, &image.edx, &image.esi, &image.edi, &image.ebp};
    }
    auto flags_of(context &ctx) -> std::uintptr_t & {
        return ctx.eflags;
    }
    auto sp_of(context &ctx) -> std::uintptr_t & {
        return ctx.esp;
    }
    auto xmms(context &ctx) -> std::array<x86::xmm *, k_xmm_count> {
        return {&ctx.xmm0,
                &ctx.xmm1,
                &ctx.xmm2,
                &ctx.xmm3,
                &ctx.xmm4,
                &ctx.xmm5,
                &ctx.xmm6,
                &ctx.xmm7};
    }
#    endif

    /// An image whose every field differs from every other and from `seed`'s neighbours.
    auto make_image(std::uint8_t seed, std::uintptr_t flags) -> register_image {
        register_image image {};
        std::uint8_t   n = seed;
        for (auto *reg : gprs(image)) {
            *reg =
                static_cast<std::remove_pointer_t<decltype(reg)>>(0x0101'0101'0101'0101ULL * ++n);
        }
        image.flags = flags;
        for (auto &lanes : image.xmm) {
            ++n;
            for (std::size_t i = 0; i < lanes.size(); ++i) {
                lanes[i] = static_cast<std::uint8_t>(n ^ (i << 4U));
            }
        }
        return image;
    }
} // namespace

namespace {
    /// Hooks the round-trip harness with a breakpoint of `kind` and checks that every register
    /// reaches the callback as the harness loaded it and leaves it as the callback wrote it.
    void round_trip(breakpoint_kind kind) {
#    ifdef SHNG_ARCH_ARM64
        // Z and C in; N and V out. FPSR: IOC and IDC in, IXC and QC out. FPCR: DN in, FZ and
        // rounding towards minus infinity out (the harness only moves values under them).
        register_image in   = make_image(0x10, 0x6000'0000);
        register_image want = make_image(0x60, 0x9000'0000);
        in.fpsr             = 0x81;
        want.fpsr           = 0x0800'0010;
        in.fpcr             = 0x0200'0000;
        want.fpcr           = 0x0180'0000;
#    elifdef SHNG_ARCH_RV64
        // fcsr: round towards zero with NX and OF in; round down with UF and DZ out.
        register_image in   = make_image(0x10, 0x25);
        register_image want = make_image(0x60, 0x4A);
        // The handler runs with the thread's gp and tp, so those go in as they are; what the
        // callback writes to them (want's) comes out.
        in.x[3] = own_gp();
        in.x[4] = own_tp();
#    else
        // CF, ZF and OF in; PF, AF and SF out.
        register_image in   = make_image(0x10, 0x841);
        register_image want = make_image(0x60, 0x094);
#    endif
        register_image out        = {};
        std::uintptr_t seen_sp    = 0;
        std::uintptr_t seen_flags = 0;
        bool           inputs_ok  = true;

        const auto symbol = reinterpret_cast<std::uintptr_t>(&shng_test_bp_roundtrip_site[0]);
#    ifdef SHNG_ARCH_RV64
        // A copy away from the test binary, whose text and data span far more than JAL reach, so
        // that the slot can be within it: a return trap would take a second trap after the
        // callback, with the callback's gp and tp, which the handler cannot run on.
        const auto start = reinterpret_cast<std::uintptr_t>(&shng_test_bp_roundtrip);
        const auto end   = reinterpret_cast<std::uintptr_t>(&shng_test_bp_roundtrip_end[0]);
        const auto copy =
            test::make_code(std::span {reinterpret_cast<const std::uint8_t *>(start), end - start});
        REQUIRE(copy.address() != 0);
        const auto site      = copy.address() + (symbol - start);
        const auto roundtrip = copy.as<void(const void *, void *)>();
#    else
        const auto site      = symbol;
        const auto roundtrip = &shng_test_bp_roundtrip;
#    endif
        using P = with_alloc<none_policies, counting_alloc>;
        auto h  = breakpoint_hook<P>::create(
            reinterpret_cast<void *>(site),
            [&](context &ctx) {
                // Every field arrives as the harness loaded it...
                const auto ctx_gprs = gprs(ctx);
                const auto in_gprs  = gprs(in);
                const auto new_gprs = gprs(want);
                for (std::size_t i = 0; i < ctx_gprs.size(); ++i) {
                    inputs_ok    = inputs_ok && *ctx_gprs[i] == *in_gprs[i];
                    *ctx_gprs[i] = *new_gprs[i];
                }
                const auto ctx_xmms = xmms(ctx);
                for (std::size_t i = 0; i < ctx_xmms.size(); ++i) {
                    inputs_ok = inputs_ok &&
                                std::memcmp(ctx_xmms[i], in.xmm[i].data(), k_xmm_bytes) == 0;
                    std::memcpy(ctx_xmms[i], want.xmm[i].data(), k_xmm_bytes);
                }
#    ifdef SHNG_ARCH_ARM64
                inputs_ok = inputs_ok && ctx.fpsr == in.fpsr && ctx.fpcr == in.fpcr;
                ctx.fpsr  = want.fpsr;
                ctx.fpcr  = want.fpcr;
#    endif
                seen_flags = flags_of(ctx);
                seen_sp    = sp_of(ctx);
                // ...and every field written is restored, except the stack pointer.
                flags_of(ctx) = (flags_of(ctx) & ~k_flag_mask) | want.flags;
                sp_of(ctx)    = 0x1000;
            },
            {},
            kind);
        REQUIRE(h.has_value());
#    ifdef SHNG_ARCH_RV64
        const std::uintptr_t slot = counting_alloc::last.load();
        REQUIRE((slot > site ? slot - site : site - slot) < (std::uintptr_t {1} << 20) - 64);
#    endif

        roundtrip(&in, &out);

        CHECK(inputs_ok);
        CHECK((seen_flags & k_flag_mask) == in.flags);
        register_image expected = want;
#    if defined(SHNG_OS_FREEBSD) && defined(SHNG_ARCH_RV64)
        // FreeBSD's sigreturn does not restore tp (set_mcontext in sys/riscv/riscv/exec_machdep.c),
        // so the thread keeps its own whatever the callback wrote.
        expected.x[4] = in.x[4];
#    endif
        const auto out_gprs  = gprs(out);
        const auto want_gprs = gprs(expected);
        for (std::size_t i = 0; i < out_gprs.size(); ++i) {
            INFO("general-purpose register " << i);
            CHECK(*out_gprs[i] == *want_gprs[i]);
        }
        for (std::size_t i = 0; i < k_xmm_count; ++i) {
            INFO("xmm" << i);
            CHECK(out.xmm[i] == want.xmm[i]);
        }
        CHECK((out.flags & k_flag_mask) == want.flags);
#    ifdef SHNG_ARCH_ARM64
        CHECK(out.fpsr == want.fpsr);
        CHECK(out.fpcr == want.fpcr);
#    endif
        // The harness stored the stack pointer the callback saw, not the one it wrote.
        CHECK(seen_sp != 0);
        CHECK(out.sp == seen_sp);

        // Without the hook the harness is the identity, which is what the checks above rely on.
        h->reset();
        out = {};
        roundtrip(&in, &out);
        CHECK(*gprs(out)[0] == *gprs(in)[0]);
        CHECK(out.xmm[k_xmm_count - 1] == in.xmm[k_xmm_count - 1]);
        CHECK((out.flags & k_flag_mask) == in.flags);
    }
} // namespace

TEST_CASE("every register round-trips through the breakpoint context", "[breakpoint]") {
    round_trip(breakpoint_kind::software);
}

#    ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("every register round-trips through a hardware breakpoint context",
          "[breakpoint][hardware]") {
    require_hardware();
    round_trip(breakpoint_kind::hardware);
}
#    endif
#endif

TEST_CASE("breakpoint callback runs and the function still returns its value", "[breakpoint]") {
    g_hits = 0;
    // Called through a pointer the optimiser cannot see through, so every call reaches the
    // function's own entry.
    int (*volatile target)(int, int) = compiled_target();
    const auto fn                    = target;
    auto       h = breakpoint_hook<none_policies>::create(reinterpret_cast<void *>(fn), &count_hit);
    REQUIRE(h.has_value());
    CHECK(h->enabled());
    CHECK(h->kind() == breakpoint_kind::software);
    CHECK(h->target() == reinterpret_cast<std::uintptr_t>(fn));
    CHECK(fn(5, 4) == 19);
    CHECK(g_hits == 1);
    CHECK(fn(1, 1) == 4);
    CHECK(g_hits == 2);
    h->reset();
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(fn(5, 4) == 19);
    CHECK(g_hits == 2);
}

TEST_CASE("breakpoint on a code buffer instruction, enable and disable", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at),
                                                    &count_hit,
                                                    options {.start_disabled = true});
    REQUIRE(h.has_value());
    CHECK_FALSE(h->enabled());
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 0);
    CHECK(h->disable().error().code == errc::not_enabled);

    REQUIRE(h->enable().has_value());
    CHECK(h->enable().error().code == errc::already_enabled);
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    REQUIRE(h->original_bytes().size() == k_trap.size());
    CHECK(h->original_bytes()[0] == k_plus1[k_add_at]);
    CHECK(std::memcmp(code_at(code, k_add_at), k_trap.data(), k_trap.size()) == 0);

    REQUIRE(h->disable().has_value());
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);

    // A moved-to hook keeps working; the moved-from one is empty.
    REQUIRE(h->enable().has_value());
    breakpoint_hook<none_policies> moved {std::move(*h)};
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(entry<int_fn>(code)(2) == 3);
    CHECK(g_hits == 2);
}

TEST_CASE("breakpoint create rejects bad arguments", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    CHECK(breakpoint_hook<none_policies>::create(nullptr, &count_hit).error().code ==
          errc::invalid_argument);
    CHECK(breakpoint_hook<none_policies>::create(at(code), static_cast<mid_fn>(nullptr))
              .error()
              .code == errc::invalid_argument);
    CHECK(
        breakpoint_hook<none_policies>::create(at(code), static_cast<mid_user_fn>(nullptr), nullptr)
            .error()
            .code == errc::invalid_argument);
}

TEST_CASE("callback reads arguments and changes the return path", "[breakpoint]") {
    auto code = test::make_code(k_sum);
    auto ret  = test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    REQUIRE(ret.address() != 0);

    // A named function: MSVC's calling-convention keyword has no place in a lambda.
    struct seen {
        std::uintptr_t a {};
        std::uintptr_t b {};
        std::uintptr_t ret {};

        static void SHNG_MID_CC record(context &ctx, void *user) {
            auto &u = *static_cast<seen *>(user);
            u.a     = arg0(ctx);
            u.b     = arg1(ctx);
            set_result(ctx, 1000);
            set_pc(ctx, u.ret);
        }
    } s {.ret = ret.address()};

    auto h = breakpoint_hook<none_policies>::create(at(code), &seen::record, &s);
    REQUIRE(h.has_value());
    CHECK(entry<int2_fn>(code)(30, 12) == 1000);
    CHECK(s.a == 30);
    CHECK(s.b == 12);
    h->reset();
    CHECK(entry<int2_fn>(code)(30, 12) == 42);
}

TEST_CASE("callback writes an xmm register the target then reads", "[breakpoint]") {
    auto code = test::make_code(k_float);
    REQUIRE(code.address() != 0);
    float seen = 0.0F;
    auto  h = breakpoint_hook<none_policies>::create(at(code, k_float_hook_at), [&](context &ctx) {
        seen = first_float(ctx);
        double_float(ctx);
    });
    REQUIRE(h.has_value());
    CHECK(call_float(code, 1.25F) == 2.5F);
    CHECK(seen == 1.25F);
}

TEST_CASE("trampoline_rsp = rsp at the entry returns to the caller", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    auto h = breakpoint_hook<none_policies>::create(at(code), [](context &ctx) {
        set_result(ctx, 77);
        return_to_caller(ctx);
    });
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 77);
    CHECK(entry<int_fn>(code)(5) == 77);
}

TEST_CASE("slot runs a rip-relative load and a relative call correctly", "[breakpoint]") {
    g_hits = 0;
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
    {
        auto code = test::make_code(k_pc_relative_load);
        REQUIRE(code.address() != 0);
        auto h = breakpoint_hook<none_policies>::create(at(code), &count_hit);
        REQUIRE(h.has_value());
        CHECK(entry<void_fn>(code)() == 0x12345678);
        CHECK(g_hits == 1);
    }
    g_hits = 0;
#endif
    auto code = test::make_code(k_relative_call);
    REQUIRE(code.address() != 0);
    auto h = breakpoint_hook<none_policies>::create(at(code, k_relative_call_at), &count_hit);
    REQUIRE(h.has_value());
    CHECK(entry<void_fn>(code)() == 42);
    CHECK(g_hits == 1);
}

TEST_CASE("second breakpoint on the same target is refused", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits     = 0;
    auto first = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(first.has_value());

    int  other = 0;
    auto second =
        breakpoint_hook<none_policies>::create(at(code, k_add_at), [&](context &) { ++other; });
    REQUIRE_FALSE(second.has_value());
    CHECK(second.error().code == errc::invalid_argument);

    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    CHECK(other == 0);

    // A disabled hook still owns its address.
    REQUIRE(first->disable().has_value());
    CHECK(breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit).error().code ==
          errc::invalid_argument);
    // Once it is gone the address is free again.
    first->reset();
    auto third = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(third.has_value());
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 2);
}

namespace {
    SHNG_TEST_NOINLINE auto plus_ten(int x) -> int {
        return x + 10;
    }

    SHNG_TEST_NOINLINE auto return_41() -> int {
        return 41;
    }

    void ignore_context(context & /*ctx*/) {}

    /// With a breakpoint hook of `kind` at the first instruction of a k_plus1 buffer, an inline
    /// or mid hook whose patch covers it is refused with errc::invalid_argument naming the
    /// breakpoint, created disabled or not, and the breakpoint keeps firing.
    void refuse_over_breakpoint(breakpoint_kind kind) {
        auto code = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        g_hits  = 0;
        auto bp = breakpoint_hook<none_policies>::create(at(code), &count_hit, {}, kind);
        REQUIRE(bp.has_value());
        const auto trap    = code.address();
        const auto refused = [&](const error &e) -> void {
            CHECK(e.code == errc::invalid_argument);
            CHECK(e.address == trap);
        };

        auto ih = inline_hook<int_fn, none_policies>::create(entry<int_fn>(code), &plus_ten);
        REQUIRE_FALSE(ih.has_value());
        refused(ih.error());
        auto mh = mid_hook<none_policies>::create(at(code), &ignore_context);
        REQUIRE_FALSE(mh.has_value());
        refused(mh.error());
        auto disabled = inline_hook<int_fn, none_policies>::create(entry<int_fn>(code),
                                                                   &plus_ten,
                                                                   {.start_disabled = true});
        REQUIRE_FALSE(disabled.has_value());
        refused(disabled.error());

        // Created before the breakpoint hook, enabled after it.
        bp->reset();
        auto late = inline_hook<int_fn, none_policies>::create(entry<int_fn>(code),
                                                               &plus_ten,
                                                               {.start_disabled = true});
        REQUIRE(late.has_value());
        bp = breakpoint_hook<none_policies>::create(at(code), &count_hit, {}, kind);
        REQUIRE(bp.has_value());
        const auto enabled = late->enable();
        REQUIRE_FALSE(enabled.has_value());
        refused(enabled.error());

        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 1);

        // A call-site hook over a breakpoint hook's call.
        auto       bytes  = k_call_out;
        const auto callee = reinterpret_cast<std::uintptr_t>(&return_41);
        std::memcpy(bytes.data() + k_call_out_imm, &callee, sizeof(callee));
        auto call = test::make_code(bytes);
        REQUIRE(call.address() != 0);
        auto on_call =
            breakpoint_hook<none_policies>::create(at(call, k_call_out_at), &count_hit, {}, kind);
        REQUIRE(on_call.has_value());
        auto cs =
            call_site_hook<void_fn, none_policies>::create(at(call, k_call_out_at), &return_41);
        REQUIRE_FALSE(cs.has_value());
        CHECK(cs.error().code == errc::invalid_argument);
        CHECK(cs.error().address == call.address() + k_call_out_at);
        on_call->reset();
        auto late_cs = call_site_hook<void_fn, none_policies>::create(at(call, k_call_out_at),
                                                                      &return_41,
                                                                      {.start_disabled = true});
        INFO(test::describe(late_cs));
        REQUIRE(late_cs.has_value());
        on_call =
            breakpoint_hook<none_policies>::create(at(call, k_call_out_at), &count_hit, {}, kind);
        REQUIRE(on_call.has_value());
        const auto cs_enabled = late_cs->enable();
        REQUIRE_FALSE(cs_enabled.has_value());
        CHECK(cs_enabled.error().code == errc::invalid_argument);
        CHECK(entry<void_fn>(call)() == 42);
        CHECK(g_hits == 2);
    }

    /// An inline hook first, then a breakpoint hook of `kind` on its patched entry: both run,
    /// and resetting them in reverse order restores the original code.
    void breakpoint_over_inline(breakpoint_kind kind) {
        auto code = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        g_hits  = 0;
        auto ih = inline_hook<int_fn, none_policies>::create(entry<int_fn>(code), &plus_ten);
        REQUIRE(ih.has_value());
        auto bp = breakpoint_hook<none_policies>::create(at(code), &count_hit, {}, kind);
        REQUIRE(bp.has_value());
        CHECK(entry<int_fn>(code)(1) == 11);
        CHECK(g_hits == 1);
        bp->reset();
        CHECK(entry<int_fn>(code)(1) == 11);
        CHECK(g_hits == 1);
        ih->reset();
        CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
        CHECK(entry<int_fn>(code)(1) == 2);
    }
} // namespace

TEST_CASE("an inline or mid hook over a breakpoint hook is refused", "[breakpoint]") {
    refuse_over_breakpoint(breakpoint_kind::software);
}

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("an inline or mid hook over a hardware breakpoint hook is refused",
          "[breakpoint][hardware]") {
    require_hardware();
    refuse_over_breakpoint(breakpoint_kind::hardware);
}
#endif

TEST_CASE("a breakpoint hook on an inline hook's entry runs both", "[breakpoint]") {
    breakpoint_over_inline(breakpoint_kind::software);
}

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("a hardware breakpoint hook on an inline hook's entry runs both",
          "[breakpoint][hardware]") {
    require_hardware();
    breakpoint_over_inline(breakpoint_kind::hardware);
}
#endif

TEST_CASE("breakpoint inside a breakpoint callback", "[breakpoint]") {
    auto outer_code = test::make_code(k_plus1);
    auto inner_code = test::make_code(k_plus1);
    REQUIRE(outer_code.address() != 0);
    REQUIRE(inner_code.address() != 0);

    int  inner_calls  = 0;
    int  outer_calls  = 0;
    int  inner_result = 0;
    auto inner        = breakpoint_hook<none_policies>::create(at(inner_code, k_add_at),
                                                               [&](context &) { ++inner_calls; });
    REQUIRE(inner.has_value());
    auto outer = breakpoint_hook<none_policies>::create(at(outer_code, k_add_at), [&](context &) {
        ++outer_calls;
        inner_result = entry<int_fn>(inner_code)(10);
    });
    REQUIRE(outer.has_value());

    CHECK(entry<int_fn>(outer_code)(1) == 2);
    CHECK(outer_calls == 1);
    CHECK(inner_calls == 1);
    CHECK(inner_result == 11);
}

TEST_CASE("foreign trap reaches the previous handler", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code    = test::make_code(k_plus1);
    auto foreign = test::make_code(k_foreign_trap);
    REQUIRE(code.address() != 0);
    REQUIRE(foreign.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());

    const int before = previous::calls.load();
    raise_software_trap();
    CHECK(previous::calls.load() == before + 1);
#ifndef SHNG_OS_WINDOWS
    CHECK_FALSE(previous::from_kernel(previous::last_code.load()));
#endif

    // The previous handler returns, so execution continues after the int3.
    CHECK(entry<void_fn>(foreign)() == 7);
    CHECK(previous::calls.load() == before + 2);
#ifndef SHNG_OS_WINDOWS
    CHECK(previous::from_kernel(previous::last_code.load()));
#endif

    // Ours still works and is not passed on.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    CHECK(previous::calls.load() == before + 2);
}

#ifdef SHNG_OS_WINDOWS
namespace {
    std::atomic<int> g_filter_calls {0};

    auto count_breakpoint(const EXCEPTION_POINTERS *ep) -> int {
        if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        g_filter_calls.fetch_add(1);
        return EXCEPTION_EXECUTE_HANDLER;
    }

    /// In a function of its own: clang guards only the calls inside a __try block.
    SHNG_TEST_NOINLINE void debugbreak() {
        __debugbreak();
    }

    /// 1 if the breakpoint went unnoticed, 2 if the frame's own handler got it.
    auto debugbreak_in_try() -> int {
        __try {
            debugbreak();
            return 1;
        } __except (count_breakpoint(GetExceptionInformation())) {
            return 2;
        }
    }
} // namespace

TEST_CASE("foreign breakpoint reaches a later VEH and SEH", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    // The library's handler is in place and has handled a trap of its own.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);

    const int before = previous::calls.load();
    g_filter_calls   = 0;
    previous::pass_on.store(true);
    const int result = debugbreak_in_try();
    previous::pass_on.store(false);
    // No hook owns that breakpoint: the vectored handler after the library's saw it, and
    // then the frame-based handler around it.
    CHECK(previous::calls.load() == before + 1);
    CHECK(g_filter_calls.load() == 1);
    CHECK(result == 2);
    CHECK(g_hits == 1);
}

TEST_CASE("the trapped code keeps its last error across the handler", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at),
                                                    [](context &) { SetLastError(5); });
    REQUIRE(h.has_value());
    SetLastError(1234);
    const int   result = entry<int_fn>(code)(1);
    const DWORD error  = GetLastError();
    CHECK(result == 2);
    CHECK(error == 1234);
}

namespace {
    /// Hits of the hook under test on the thread whose TEB this is. Compared by TEB rather
    /// than by thread id: the hooked function may be GetCurrentThreadId itself.
    std::atomic<const void *> g_hit_teb {nullptr};
    std::atomic<int>          g_teb_hits {0};

    void count_teb_hit(context & /*ctx*/) {
        if (NtCurrentTeb() == g_hit_teb.load()) {
            g_teb_hits.fetch_add(1);
        }
    }

    using nt_raise_exception_fn = LONG(NTAPI *)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);

    /// Raises a breakpoint exception whose record says `address`, as a hand-built record
    /// passed to NtRaiseException; RtlRaiseException would replace the address with its
    /// caller's. The exception ends in this function's own handler once the vectored ones
    /// pass it on.
    SHNG_TEST_NOINLINE void
        raise_breakpoint_at(nt_raise_exception_fn raise, std::uintptr_t address) {
        CONTEXT          ctx {};
        EXCEPTION_RECORD rec {};
        rec.ExceptionCode    = EXCEPTION_BREAKPOINT;
        rec.ExceptionAddress = reinterpret_cast<void *>(address);
        __try {
            RtlCaptureContext(&ctx);
#    ifdef SHNG_ARCH_X86
            // The x86 capture is of the caller's frame, and the dispatcher builds its own
            // frame below Esp: below this frame, or it lands on live stack.
            DWORD top = 0;
            __asm {
                mov top, esp
            }
            ctx.Esp = top;
#    endif
            static_cast<void>(raise(&rec, &ctx, TRUE));
        } __except (GetExceptionCode() == EXCEPTION_BREAKPOINT ? EXCEPTION_EXECUTE_HANDLER
                                                               : EXCEPTION_CONTINUE_SEARCH) {
        }
    }
} // namespace

TEST_CASE("a breakpoint hook on GetLastError (and SetLastError / GetCurrentThreadId) does not "
          "recurse",
          "[breakpoint]") {
    g_hit_teb       = NtCurrentTeb();
    const DWORD tid = GetCurrentThreadId();

    SECTION("GetLastError") {
        SetLastError(77);
        auto h = breakpoint_hook<none_policies>::create(reinterpret_cast<void *>(&GetLastError),
                                                        &count_teb_hit);
        REQUIRE(h.has_value());
        for (int i = 1; i <= 3; ++i) {
            g_teb_hits        = 0;
            const DWORD error = GetLastError();
            CHECK(g_teb_hits.load() == 1);
            CHECK(error == 77);
        }
    }
    SECTION("SetLastError") {
        auto h = breakpoint_hook<none_policies>::create(reinterpret_cast<void *>(&SetLastError),
                                                        &count_teb_hit);
        REQUIRE(h.has_value());
        for (DWORD i = 1; i <= 3; ++i) {
            g_teb_hits = 0;
            SetLastError(40 + i);
            CHECK(g_teb_hits.load() == 1);
            CHECK(GetLastError() == 40 + i);
        }
    }
    SECTION("GetCurrentThreadId") {
        auto h =
            breakpoint_hook<none_policies>::create(reinterpret_cast<void *>(&GetCurrentThreadId),
                                                   &count_teb_hit);
        REQUIRE(h.has_value());
        for (int i = 1; i <= 3; ++i) {
            g_teb_hits     = 0;
            const DWORD id = GetCurrentThreadId();
            CHECK(g_teb_hits.load() == 1);
            CHECK(id == tid);
        }
    }
    g_hit_teb = nullptr;
}

TEST_CASE("a raised breakpoint with an unmapped address reaches a later handler", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);

    // An address that was mapped a moment ago and is not any more.
    void *page = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    REQUIRE(page != nullptr);
    REQUIRE(VirtualFree(page, 0, MEM_RELEASE) != 0);
    const auto unmapped = reinterpret_cast<std::uintptr_t>(page);

    const int  before = previous::calls.load();
    const int  faults = previous::faults.load();
    const auto raise  = reinterpret_cast<nt_raise_exception_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtRaiseException"));
    REQUIRE(raise != nullptr);
    previous::pass_on.store(true);
    raise_breakpoint_at(raise, unmapped);
    previous::pass_on.store(false);
    // The library's handler did not read the address. A fault there would be fatal on
    // Windows; under Wine a debugger started for it may let it continue.
    CHECK(previous::faults.load() == faults);
    CHECK(previous::calls.load() == before + 1);
    CHECK(previous::last_address.load() == unmapped);
    CHECK(g_hits == 1);
}
#endif

TEST_CASE("stale trap retries the restored instruction", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits                    = 0;
    const int previous_before = previous::calls.load();

    std::atomic<bool>          stop {false};
    std::atomic<bool>          running {false};
    std::atomic<std::uint64_t> calls {0};
    std::atomic<std::uint64_t> wrong {0};
    std::thread                worker {[&] {
        const auto fn = entry<int_fn>(code);
        int        x  = 0;
        running.store(true);
        while (!stop.load(std::memory_order_relaxed)) {
            if (fn(x) != x + 1) {
                wrong.fetch_add(1);
            }
            x = (x + 1) & 0xFFFF;
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    }};
    while (!running.load()) {
        std::this_thread::yield();
    }

    {
        auto h = breakpoint_hook<>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        for (int i = 0; i < 200; ++i) {
            REQUIRE(h->disable().has_value());
            REQUIRE(h->enable().has_value());
        }
    }
    // Creation and destruction as well: the hook leaves the registry while the worker traps.
    for (int i = 0; i < 20; ++i) {
        auto h = breakpoint_hook<>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        const auto seen = calls.load();
        while (calls.load() == seen) {
            std::this_thread::yield();
        }
    }
    stop.store(true);
    worker.join();

    CHECK(wrong.load() == 0);
    CHECK(calls.load() > 0);
    CHECK(g_hits.load() > 0);
    // No stale trap of ours was handed to the previous action.
    CHECK(previous::calls.load() == previous_before);
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
}

TEST_CASE("reset waits for an in-flight callback", "[breakpoint]") {
    using P                     = with_alloc<default_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    auto code                   = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);

    std::atomic<bool> entered {false};
    std::atomic<bool> latch {false};
    std::atomic<bool> reset_done {false};
    std::atomic<int>  result {0};

    auto h = breakpoint_hook<P>::create(at(code, k_add_at), [&](context &) {
        entered.store(true);
        while (!latch.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
    });
    REQUIRE(h.has_value());
    CHECK(counting_alloc::outstanding.load() == 1);

    std::thread caller {[&] { result.store(entry<int_fn>(code)(41)); }};
    while (!entered.load()) {
        std::this_thread::yield();
    }
    std::thread resetter {[&] {
        h->reset();
        reset_done.store(true);
    }};

    std::this_thread::sleep_for(std::chrono::milliseconds {100});
    CHECK_FALSE(reset_done.load());
    // The trap is already gone: only the wait for the callback holds reset back.
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
    CHECK(counting_alloc::outstanding.load() == 1);

    latch.store(true);
    resetter.join();
    caller.join();
    CHECK(reset_done.load());
    CHECK(result.load() == 42);
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(counting_alloc::outstanding.load() == 0);
}

TEST_CASE("reset from inside the callback leaks instead of deadlocking", "[breakpoint]") {
    using P                     = with_alloc<none_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    auto code                   = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);

    std::optional<breakpoint_hook<P>> hook;
    int                               calls = 0;
    auto h = breakpoint_hook<P>::create(at(code, k_add_at), [&](context &) {
        ++calls;
        hook->reset();
    });
    REQUIRE(h.has_value());
    hook.emplace(std::move(*h));

    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(calls == 1);
    CHECK_FALSE(static_cast<bool>(*hook));
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
    // The slot the trapped thread resumed through is leaked, not freed under it.
    CHECK(counting_alloc::outstanding.load() == 1);

    CHECK(entry<int_fn>(code)(7) == 8);
    CHECK(calls == 1);

    // The address is free for a new hook.
    g_hits     = 0;
    auto again = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit);
    REQUIRE(again.has_value());
    CHECK(entry<int_fn>(code)(7) == 8);
    CHECK(g_hits == 1);
}

namespace {
    /// Sets `stop` and joins every joinable thread of `threads` when it goes out of scope, so a
    /// failed REQUIRE ends the test case instead of destroying a joinable std::thread.
    class stop_and_join {
      public:
        stop_and_join(std::atomic<bool> &stop, std::span<std::thread> threads)
            : stop_(&stop),
              threads_(threads) {}
        stop_and_join(const stop_and_join &)                     = delete;
        auto operator=(const stop_and_join &) -> stop_and_join & = delete;
        stop_and_join(stop_and_join &&)                          = delete;
        auto operator=(stop_and_join &&) -> stop_and_join &      = delete;
        ~stop_and_join() {
            stop_->store(true);
            for (std::thread &t : threads_) {
                if (t.joinable()) {
                    t.join();
                }
            }
        }

      private:
        std::atomic<bool>     *stop_;
        std::span<std::thread> threads_;
    };

    /// reset() from inside the hook's own callback under default_policies, which freezes, with
    /// another thread calling the target meanwhile: the call that resets returns, the other
    /// thread keeps running the restored code, and only the slot the resetting thread resumed
    /// through is leaked.
    void reset_from_callback_while_another_runs(breakpoint_kind kind) {
        using P                     = with_alloc<default_policies, counting_alloc>;
        counting_alloc::outstanding = 0;
        auto code                   = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);

        std::optional<breakpoint_hook<P>> hook;
        std::atomic<bool>                 reset_now {false};
        std::atomic<bool>                 reset_done {false};
        std::atomic<int>                  calls {0};
        auto                              h = breakpoint_hook<P>::create(
            at(code, k_add_at),
            [&](context &) {
                calls.fetch_add(1);
                if (reset_now.exchange(false)) {
                    hook->reset();
                    reset_done.store(true);
                }
            },
            {},
            kind);
        INFO(test::describe(h));
        REQUIRE(h.has_value());
        hook.emplace(std::move(*h));

        std::atomic<bool>          spinner_started {false};
        std::atomic<bool>          stop {false};
        std::atomic<bool>          wrong {false};
        std::atomic<std::uint64_t> spins {0};
        std::thread                spinner {[&] -> void {
            spinner_started.store(true);
            for (int i = 0; !stop.load(); ++i) {
                if (entry<int_fn>(code)(i) != i + 1) {
                    wrong.store(true);
                }
                spins.fetch_add(1);
            }
        }};
        const stop_and_join        join {stop, std::span {&spinner, 1}};
        while (!spinner_started.load()) {
            std::this_thread::yield();
        }
        // Windows: the spinner was created after the hook was enabled, so it has no debug
        // register until now.
        REQUIRE(hook->refresh().has_value());
        while (calls.load() == 0) {
            std::this_thread::yield();
        }
        reset_now.store(true);
        CHECK(entry<int_fn>(code)(1) == 2);
        while (!reset_done.load()) {
            std::this_thread::yield();
        }
        // The spinner's call in flight at the reset has returned once it completes one more,
        // which started after the reset.
        const std::uint64_t sampled = spins.load();
        while (spins.load() < sampled + 2) {
            std::this_thread::yield();
        }
        const int after = calls.load();
        std::this_thread::sleep_for(std::chrono::milliseconds {20});
        stop.store(true);
        spinner.join();
        CHECK_FALSE(wrong.load());
        CHECK(calls.load() == after);
        CHECK_FALSE(static_cast<bool>(*hook));
        CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
        // The slot of the thread that reset from its callback is leaked, not freed under it.
        CHECK(counting_alloc::outstanding.load() == 1);
    }

    /// reset() from the hook's own callback while another thread is inside the callback: the
    /// reset returns without waiting for it, and that thread then finishes its callback and its
    /// call on the leaked callable and slot.
    void reset_from_callback_with_another_inside(breakpoint_kind kind) {
        using P                     = with_alloc<default_policies, counting_alloc>;
        counting_alloc::outstanding = 0;
        auto code                   = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);

        std::optional<breakpoint_hook<P>> hook;
        std::atomic<bool>                 reset_now {false};
        std::atomic<bool>                 reset_done {false};
        std::atomic<bool>                 gate_entered {false};
        std::atomic<bool>                 gate_open {false};
        std::atomic<int>                  calls {0};
        auto                              h = breakpoint_hook<P>::create(
            at(code, k_add_at),
            [&](context &) -> void {
                if (reset_now.exchange(false)) {
                    calls.fetch_add(1);
                    hook->reset();
                    reset_done.store(true);
                    return;
                }
                gate_entered.store(true);
                while (!gate_open.load()) {
                    std::this_thread::yield();
                }
                calls.fetch_add(1);
            },
            {},
            kind);
        INFO(test::describe(h));
        REQUIRE(h.has_value());
        hook.emplace(std::move(*h));

        std::atomic<bool>   worker_started {false};
        std::atomic<bool>   go {false};
        std::atomic<int>    gated_result {0};
        std::atomic<int>    further_result {0};
        std::thread         worker {[&] -> void {
            worker_started.store(true);
            while (!go.load()) {
                std::this_thread::yield();
            }
            gated_result.store(entry<int_fn>(code)(10));
            further_result.store(entry<int_fn>(code)(20));
        }};
        const stop_and_join join {gate_open, std::span {&worker, 1}};
        while (!worker_started.load()) {
            std::this_thread::yield();
        }
        // Windows: the worker was created after the hook was enabled, so it has no debug
        // register until now.
        const auto refreshed = hook->refresh();
        go.store(true);
        INFO(test::describe(refreshed));
        REQUIRE(refreshed.has_value());
        while (!gate_entered.load()) {
            std::this_thread::yield();
        }

        // This call resets from its own callback and returns while the worker is still held
        // inside the callback.
        reset_now.store(true);
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(reset_done.load());
        CHECK(gated_result.load() == 0);
        CHECK_FALSE(static_cast<bool>(*hook));
        const int after = calls.load();
        CHECK(after == 1);

        gate_open.store(true);
        worker.join();
        CHECK(gated_result.load() == 11);
        CHECK(further_result.load() == 21);
        CHECK(calls.load() == after + 1);
        CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
        // The slot of the thread that reset from its callback is leaked, not freed under it.
        CHECK(counting_alloc::outstanding.load() == 1);

        CHECK(entry<int_fn>(code)(30) == 31);
        CHECK(calls.load() == after + 1);
    }
} // namespace

TEST_CASE("reset from the callback with default policies while another thread calls the target",
          "[breakpoint]") {
    reset_from_callback_while_another_runs(breakpoint_kind::software);
}

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("reset from a hardware callback with default policies while another thread calls the "
          "target",
          "[breakpoint][hardware]") {
    require_hardware();
#    ifdef SHNG_OS_WINDOWS
    skip_hits_during_freeze_under_wine();
#    endif
    reset_from_callback_while_another_runs(breakpoint_kind::hardware);
}
#endif

TEST_CASE("reset from the callback does not wait for another thread inside the callback",
          "[breakpoint]") {
    reset_from_callback_with_another_inside(breakpoint_kind::software);
}

#ifndef SHNG_OS_WINDOWS
TEST_CASE("a fork child forked while reset waits does not keep the probe signal",
          "[breakpoint][fork]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);

    const auto before = test::rt_dispositions();
    // Whether real-time signal SIGRTMIN + `i`, default before, is not now and is not the one
    // the freeze keeps. Allocates nothing: the fork child calls it.
    const auto taken = [&before](std::size_t i) -> bool {
        const int sig = SIGRTMIN + static_cast<int>(i);
        if (sig == test::kept_stop_signal() || before[i].handler != nullptr ||
            (before[i].flags & SA_SIGINFO) != 0) {
            return false;
        }
        struct sigaction now {};
        sigaction(sig, nullptr, &now);
        return now.sa_sigaction != before[i].handler ||
               (now.sa_flags & ~test::k_sa_restorer) != before[i].flags;
    };
    const auto any_taken = [&before, &taken]() -> bool {
        for (std::size_t i = 0; i < before.size(); ++i) {
            if (taken(i)) {
                return true;
            }
        }
        return false;
    };

    auto h = breakpoint_hook<none_policies>::create(
        at(code, k_add_at),
        [](context &) -> void {},
        {},
        breakpoint_kind::software);
    INFO(test::describe(h));
    REQUIRE(h.has_value());

    // The worker leaves the callback with the real-time signals blocked, so the probe reset
    // sends it stays pending and reset waits for it.
    std::atomic<bool> worker_called {false};
    std::atomic<bool> unblock {false};
    std::thread       worker {[&] -> void {
        sigset_t rt;
        sigemptyset(&rt);
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            sigaddset(&rt, sig);
        }
        pthread_sigmask(SIG_BLOCK, &rt, nullptr);
        (void)entry<int_fn>(code)(1);
        worker_called.store(true);
        while (!unblock.load()) {
            std::this_thread::yield();
        }
        pthread_sigmask(SIG_UNBLOCK, &rt, nullptr);
    }};
    while (!worker_called.load()) {
        std::this_thread::yield();
    }
    std::thread resetter {[&] -> void { h->reset(); }};

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {10};
    while (!any_taken() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
    }
    const bool probe_open = any_taken();
    int        status     = -1;
    if (probe_open) {
        const pid_t pid = fork();
        if (pid == 0) {
            _exit(any_taken() ? 1 : 0);
        }
        REQUIRE(pid > 0);
        status = test::wait_child(pid);
    }
    unblock.store(true);
    resetter.join();
    worker.join();

    CHECK(probe_open);
    CHECK(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}
#endif

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("reset from a hardware callback does not wait for another thread inside the callback",
          "[breakpoint][hardware]") {
    require_hardware();
#    ifdef SHNG_OS_WINDOWS
    skip_hits_during_freeze_under_wine();
#    endif
    reset_from_callback_with_another_inside(breakpoint_kind::hardware);
}
#endif

TEST_CASE("observer sees the trap bytes with patch_kind::breakpoint", "[breakpoint]") {
    using P   = with_observer<none_policies, recording_observer>;
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    recording_observer::patches   = 0;
    recording_observer::unpatches = 0;

    auto h = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::address == code.address() + k_add_at);
    CHECK(recording_observer::patch == patch_kind::breakpoint);
    CHECK(recording_observer::replacement ==
          std::vector<std::uint8_t> {k_trap.begin(), k_trap.end()});
    REQUIRE(recording_observer::original.size() == k_trap.size());
    CHECK(recording_observer::original[0] == k_plus1[k_add_at]);

    h->reset();
    CHECK(recording_observer::unpatches == 1);
    CHECK(recording_observer::unpatch == patch_kind::breakpoint);
    CHECK(recording_observer::restored == recording_observer::original);
}

TEST_CASE("256 breakpoints, then not_enough_space", "[breakpoint]") {
    constexpr std::size_t     k_count = 256;
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i < k_count + 1; ++i) {
        bytes.insert(bytes.end(), k_nop.begin(), k_nop.end());
    }
    bytes.insert(bytes.end(), k_ret5.begin(), k_ret5.end());
    auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    g_hits = 0;

    std::vector<breakpoint_hook<none_policies>> hooks;
    hooks.reserve(k_count);
    for (std::size_t i = 0; i < k_count; ++i) {
        auto h = breakpoint_hook<none_policies>::create(at(code, i * k_nop.size()), &count_hit);
        REQUIRE(h.has_value());
        hooks.push_back(std::move(*h));
    }
    auto extra =
        breakpoint_hook<none_policies>::create(at(code, k_count * k_nop.size()), &count_hit);
    REQUIRE_FALSE(extra.has_value());
    CHECK(extra.error().code == errc::not_enough_space);

    CHECK(entry<void_fn>(code)() == 5);
    CHECK(g_hits == static_cast<int>(k_count));

    // Freeing one makes room for one.
    hooks.pop_back();
    auto again =
        breakpoint_hook<none_policies>::create(at(code, k_count * k_nop.size()), &count_hit);
    REQUIRE(again.has_value());
    g_hits = 0;
    CHECK(entry<void_fn>(code)() == 5);
    CHECK(g_hits == static_cast<int>(k_count));
}

TEST_CASE("threads::none and the default policy both work", "[breakpoint]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    {
        auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 1);
    }
    {
        auto h = breakpoint_hook<>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 2);
        REQUIRE(h->disable().has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 2);
    }
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 2);
}

#ifdef SHNG_ARCH_RV64
TEST_CASE("a compressed target gets a C.EBREAK and its neighbours stay as they are",
          "[breakpoint]") {
    // c.addi a0, 1; addiw a0, a0, 1; c.addi a0, 2; ret
    constexpr std::array<std::uint8_t, 12>
         k_mixed {0x05, 0x05, 0x1B, 0x05, 0x15, 0x00, 0x09, 0x05, 0x67, 0x80, 0x00, 0x00};
    auto code = test::make_code(k_mixed);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    // The default thread policy: the EBREAK at 2 mod 4 is written with the threads stopped.
    auto first = breakpoint_hook<>::create(at(code, 0), &count_hit);
    REQUIRE(first.has_value());
    CHECK(first->original_bytes().size() == 2);
    auto second = breakpoint_hook<>::create(at(code, 2), &count_hit);
    REQUIRE(second.has_value());
    CHECK(second->original_bytes().size() == 4);
    auto third = breakpoint_hook<>::create(at(code, 6), &count_hit);
    REQUIRE(third.has_value());
    // c.ebreak; ebreak; c.ebreak; ret
    constexpr std::array<std::uint8_t, 12>
        k_trapped {0x02, 0x90, 0x73, 0x00, 0x10, 0x00, 0x02, 0x90, 0x67, 0x80, 0x00, 0x00};
    CHECK(std::memcmp(code_at(code), k_trapped.data(), k_trapped.size()) == 0);
    CHECK(entry<int_fn>(code)(10) == 14);
    CHECK(g_hits == 3);
    first->reset();
    second->reset();
    third->reset();
    CHECK(std::memcmp(code_at(code), k_mixed.data(), k_mixed.size()) == 0);
    CHECK(entry<int_fn>(code)(10) == 14);
    CHECK(g_hits == 3);
}
#endif

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("a two-byte int 3 reaches the previous handler", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code    = test::make_code(k_plus1);
    auto foreign = test::make_code(k_two_byte_trap);
    REQUIRE(code.address() != 0);
    REQUIRE(foreign.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());

    // Its siginfo is an int3's, but the byte before the saved ip is not a trap and the address
    // never held a hook: it is passed on untouched and continues after the instruction.
    const int before = previous::calls.load();
    CHECK(entry<void_fn>(foreign)() == 7);
    CHECK(previous::calls.load() == before + 1);
    CHECK(g_hits == 0);
}

TEST_CASE("a two-byte int 3 written where a hook saw other bytes reaches the previous handler",
          "[breakpoint]") {
    REQUIRE(previous::installed);
    // nop; nop; mov eax, 7; ret
    constexpr std::array<std::uint8_t, 8> k_nops_7 {0x90, 0x90, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3};
    const auto                            code = test::make_code(k_nops_7);
    REQUIRE(code.address() != 0);
    // A hook on the second nop, gone again: the address the system reports for a two-byte int 3
    // over the nops is the one a stale trap of that hook would have.
    auto h = breakpoint_hook<none_policies>::create(at(code, 1), &count_hit);
    REQUIRE(h.has_value());
    h->reset();
    put_code(code.address(), k_two_byte_trap.at(0));
    put_code(code.address() + 1, k_two_byte_trap.at(1));
    const int before = previous::calls.load();
    CHECK(entry<void_fn>(code)() == 7);
    CHECK(previous::calls.load() == before + 1);
}
#endif

#ifndef SHNG_OS_WINDOWS
// Run only in a child process, by name, with SIG_DFL or SIG_IGN as the previous action.
TEST_CASE("child: a foreign trap takes the previous default action", "[.breakpoint_child]") {
    auto code    = test::make_code(k_plus1);
    auto foreign = test::make_code(k_foreign_trap);
    REQUIRE(code.address() != 0);
    REQUIRE(foreign.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    // The hook's own trap is handled whatever the previous action is.
    REQUIRE(entry<int_fn>(code)(1) == 2);
    REQUIRE(g_hits == 1);
    // A SIGTRAP someone sent: fatal by default, dropped when ignored.
    // NOLINTNEXTLINE(concurrency-mt-unsafe)
    const char *action = std::getenv(previous::k_action_variable);
    REQUIRE(action != nullptr);
    if (std::strcmp(action, "ignore") == 0) {
        REQUIRE(raise(k_trap_signal) == 0);
    }
    // A real trap cannot be ignored: it kills the process either way.
    static_cast<void>(entry<void_fn>(foreign)());
    // Not reached; a normal exit tells the parent so.
    _exit(3);
}

TEST_CASE("a foreign trap with SIG_DFL or SIG_IGN before the hook kills the process",
          "[breakpoint]") {
    constexpr const char *k_child = "child: a foreign trap takes the previous default action";
    for (const char *action : {"default", "ignore"}) {
        INFO("previous action: " << action);
        const int status = run_child(k_child, action);
        CHECK(WIFSIGNALED(status));
        if (WIFSIGNALED(status)) {
            CHECK(WTERMSIG(status) == k_trap_signal);
        }
    }
}
#endif

namespace {
    /// A thread calls through a hooked call into a callee that blocks, and the hook is reset
    /// meanwhile; `A` is the allocator, with `outstanding` and, if it has one, `near_to`.
    template<class A>
    void reset_inside_callee() {
        using P           = with_alloc<default_policies, A>;
        A::outstanding    = 0;
        auto       bytes  = k_call_out;
        const auto callee = reinterpret_cast<std::uintptr_t>(&blocking_callee);
        std::memcpy(bytes.data() + k_call_out_imm, &callee, sizeof(callee));
        auto code = test::make_code(bytes);
        REQUIRE(code.address() != 0);
        if constexpr (requires { A::near_to; }) {
            A::near_to.store(code.address());
        }
        g_callee_entered = false;
        g_callee_release = false;
        g_hits           = 0;

        auto h = breakpoint_hook<P>::create(at(code, k_call_out_at), &count_hit);
        REQUIRE(h.has_value());
        std::atomic<int> result {0};
        std::thread      caller {[&] { result.store(entry<void_fn>(code)()); }};
        while (!g_callee_entered.load()) {
            std::this_thread::yield();
        }
        CHECK(g_hits == 1);

        // The callee's return address is in the original code, so nothing holds the slot.
        h->reset();
        CHECK(A::outstanding.load() == 0);

        g_callee_release.store(true);
        caller.join();
        CHECK(result.load() == 42);
    }
} // namespace

TEST_CASE("reset while a thread is inside the callee of a hooked call", "[breakpoint]") {
    reset_inside_callee<counting_alloc>();
}

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
namespace {
    /// alloc::nearby, but 1 to 2 GiB away from `near_to` (ARM32: 64 MiB to 1 GiB, which a
    /// 32-bit address space has room for), beyond the reach of any branch from there: every
    /// slot ends in a return trap (ARM32: an `LDR pc` way back).
    struct far_alloc {
        static inline std::atomic<std::uintptr_t> near_to {0};
        static inline std::atomic<std::uintptr_t> last {0};
        static inline std::atomic<int>            outstanding {0};

        static auto allocate(std::size_t n, alloc::near_range r, const options &o)
            -> std::expected<alloc::allocation, error> {
#    ifdef SHNG_ARCH_ARM32
            constexpr std::uintptr_t k_inner = std::uintptr_t {64} << 20;
            constexpr std::uintptr_t k_outer = std::uintptr_t {1} << 30;
#    else
            constexpr std::uintptr_t k_inner = std::uintptr_t {1} << 30;
            constexpr std::uintptr_t k_outer = std::uintptr_t {2} << 30;
#    endif
            constexpr std::uintptr_t         k_top = ~std::uintptr_t {0};
            const std::uintptr_t             t     = near_to.load();
            std::array<alloc::near_range, 2> sides {
                alloc::near_range {.lo = t <= k_top - k_outer ? t + k_inner : 0,
                                   .hi = t <= k_top - k_outer ? t + k_outer : 0},
                alloc::near_range {.lo = t > k_outer ? t - k_outer : 0,
                                   .hi = t > k_outer ? t - k_inner : 0}};
            for (const auto &side : sides) {
                const alloc::near_range in {.lo = std::max(side.lo, r.lo),
                                            .hi = std::min(side.hi, r.hi)};
                if (in.lo >= in.hi) {
                    continue;
                }
                if (auto a = alloc::nearby::allocate(n, in, o)) {
                    last.store(a->exec);
                    outstanding.fetch_add(1);
                    return a;
                }
            }
            return make_error(errc::no_memory_in_range, r.lo);
        }
        static void free(const alloc::allocation &a) {
            outstanding.fetch_sub(1);
            alloc::nearby::free(a);
        }
    };

#    ifdef SHNG_ARCH_ARM64
    /// Whether no B at `a` reaches `b`.
    auto out_of_b_reach(std::uintptr_t a, std::uintptr_t b) -> bool {
        constexpr std::uintptr_t k_reach = std::uintptr_t {128} << 20;
        return (a > b ? a - b : b - a) >= k_reach;
    }

    /// cmp w0, #0; b.eq 1f; mov w0, #1; ret; 1: mov w0, #2; ret
    constexpr auto k_branch =
        words<6>({0x7100'001FU, 0x5400'0060U, 0x5280'0020U, k_ret_word, 0x5280'0040U, k_ret_word});
    constexpr std::size_t k_branch_at = 4;
#    elifdef SHNG_ARCH_ARM32
    /// Whether no B (A32, +/-32 MiB) at `a` reaches `b`, nor so a B.W (T32, +/-16 MiB).
    auto out_of_b_reach(std::uintptr_t a, std::uintptr_t b) -> bool {
        constexpr std::uintptr_t k_reach = std::uintptr_t {32} << 20;
        return (a > b ? a - b : b - a) >= k_reach;
    }

    /// cmp r0, #0; beq 1f; mov r0, #1; bx lr; 1: mov r0, #2; bx lr. T32: cbz r0, 1f; movs r0,
    /// #1; bx lr; 1: movs r0, #2; bx lr.
    const code_bytes k_branch = pick(
        le({0xE350'0000, 0x0A00'0001, 0xE3A0'0001, 0xE12F'FF1E, 0xE3A0'0002, 0xE12F'FF1E}, false),
        le({0xB108, 0x2001, 0x4770, 0x2002, 0x4770}, true));
    const std::size_t k_branch_at = g_thumb ? 0 : 4;
#    else
    /// Whether no JAL at `a` reaches `b`.
    auto out_of_b_reach(std::uintptr_t a, std::uintptr_t b) -> bool {
        constexpr std::uintptr_t k_reach = std::uintptr_t {1} << 20;
        return (a > b ? a - b : b - a) >= k_reach;
    }

    /// beqz a0, 1f; li a0, 1; ret; 1: li a0, 2; ret
    constexpr auto k_branch =
        words<5>({0x0005'0663U, 0x0010'0513U, k_ret_word, 0x0020'0513U, k_ret_word});
    constexpr std::size_t k_branch_at = 0;

    /// c.addi a0, 1; addiw a0, a0, 1; c.addi a0, 2; ret: a C.EBREAK, an EBREAK at 2 mod 4
    /// and another C.EBREAK go there, at k_compressed_at.
    constexpr std::array<std::uint8_t, 12> k_compressed {
        0x05, 0x05, 0x1B, 0x05, 0x15, 0x00, 0x09, 0x05, 0x67, 0x80, 0x00, 0x00};
    constexpr std::array<std::size_t, 3> k_compressed_at {0, 2, 6};
#    endif
} // namespace

TEST_CASE("return trap resumes after the instruction", "[breakpoint]") {
    using P                = with_alloc<none_policies, far_alloc>;
    far_alloc::outstanding = 0;
    g_hits                 = 0;

    SECTION("an ordinary instruction") {
        auto code = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        far_alloc::near_to.store(code.address());
        auto h = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(out_of_b_reach(far_alloc::last.load(), code.address()));
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(entry<int_fn>(code)(41) == 42);
        CHECK(g_hits == 2);
        h->reset();
        CHECK(far_alloc::outstanding.load() == 0);
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 2);
    }
    SECTION("a literal load") {
        auto code = test::make_code(k_pc_relative_load);
        REQUIRE(code.address() != 0);
        far_alloc::near_to.store(code.address());
        auto h = breakpoint_hook<P>::create(at(code), &count_hit);
        REQUIRE(h.has_value());
        CHECK(out_of_b_reach(far_alloc::last.load(), code.address()));
        CHECK(entry<void_fn>(code)() == 0x12345678);
        CHECK(g_hits == 1);
    }
    SECTION("a call, through the branch trap, returning to the original code") {
        auto code = test::make_code(k_relative_call);
        REQUIRE(code.address() != 0);
        far_alloc::near_to.store(code.address());
        auto h = breakpoint_hook<P>::create(at(code, k_relative_call_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(out_of_b_reach(far_alloc::last.load(), code.address()));
        CHECK(entry<void_fn>(code)() == 42);
        CHECK(entry<void_fn>(code)() == 42);
        CHECK(g_hits == 2);
    }
    SECTION("a conditional branch, taken through the branch trap and not") {
        auto code = test::make_code(k_branch);
        REQUIRE(code.address() != 0);
        far_alloc::near_to.store(code.address());
        auto h = breakpoint_hook<P>::create(at(code, k_branch_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(out_of_b_reach(far_alloc::last.load(), code.address()));
        CHECK(entry<int_fn>(code)(0) == 2);
        CHECK(entry<int_fn>(code)(5) == 1);
        CHECK(g_hits == 2);
    }
#    ifdef SHNG_ARCH_RV64
    SECTION("compressed instructions and one at 2 mod 4") {
        auto code = test::make_code(k_compressed);
        REQUIRE(code.address() != 0);
        far_alloc::near_to.store(code.address());
        std::vector<breakpoint_hook<P>> hooks;
        for (const std::size_t at_offset : k_compressed_at) {
            auto h = breakpoint_hook<P>::create(at(code, at_offset), &count_hit);
            REQUIRE(h.has_value());
            CHECK(out_of_b_reach(far_alloc::last.load(), code.address()));
            hooks.push_back(std::move(*h));
        }
        CHECK(entry<int_fn>(code)(10) == 14);
        CHECK(g_hits == 3);
        hooks.clear();
        CHECK(std::memcmp(code_at(code), k_compressed.data(), k_compressed.size()) == 0);
    }
#    endif
    SECTION("a redirect from the callback, which never reaches the trap") {
        auto code = test::make_code(k_plus1);
        auto ret  = test::make_code(k_ret);
        REQUIRE(code.address() != 0);
        REQUIRE(ret.address() != 0);
        far_alloc::near_to.store(code.address());
        auto h = breakpoint_hook<P>::create(at(code, k_add_at), [&](context &ctx) {
            set_result(ctx, 1000);
            set_pc(ctx, ret.address());
        });
        REQUIRE(h.has_value());
        CHECK(entry<int_fn>(code)(1) == 1000);
    }
    CHECK(far_alloc::outstanding.load() == 0);
}
#endif

namespace {
    /// Threads trap on two hooks and run through their slots while the hooks are created and
    /// reset under them, round after round.
    template<class P>
    void race_resets() {
        constexpr int k_threads = 8;
        constexpr int k_rounds  = 150;
        auto          code      = test::make_code(k_plus1);
        auto          calls     = test::make_code(k_relative_call);
        REQUIRE(code.address() != 0);
        REQUIRE(calls.address() != 0);
        if constexpr (requires { P::alloc::near_to; }) {
            P::alloc::near_to.store(code.address());
        }
        g_hits                    = 0;
        const int previous_before = previous::calls.load();
        // The freezes compete with the trapping threads, so their timeout scales.
        const auto    scale = static_cast<std::uint32_t>(test::time_scale());
        const options o {.freeze_timeout_ms = 1000U * scale};

        std::atomic<bool>          stop {false};
        std::atomic<int>           running {0};
        std::atomic<std::uint64_t> wrong {0};
        std::vector<std::thread>   workers;
        workers.reserve(k_threads);
        for (int t = 0; t < k_threads; ++t) {
            workers.emplace_back([&, t] {
                const auto plus1 = entry<int_fn>(code);
                const auto call  = entry<void_fn>(calls);
                int        x     = t;
                running.fetch_add(1);
                while (!stop.load(std::memory_order_relaxed)) {
                    if (plus1(x) != x + 1 || call() != 42) {
                        wrong.fetch_add(1);
                    }
                    x = (x + 1) & 0xFFFF;
                }
            });
        }
        const stop_and_join join {stop, workers};
        while (running.load() != k_threads) {
            std::this_thread::yield();
        }

        // Every round frees both slots while the workers trap on them, sit in the callbacks and
        // run through the slots.
        for (int i = 0; i < k_rounds; ++i) {
            auto a = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit, o);
            auto b = breakpoint_hook<P>::create(at(calls, k_relative_call_at), &count_hit, o);
            INFO(test::describe(a));
            REQUIRE(a.has_value());
            INFO(test::describe(b));
            REQUIRE(b.has_value());
            std::this_thread::yield();
            // Disabled here, so a failed freeze is reported where it happens and not by the
            // next round's create().
            const auto a_off = a->disable();
            INFO(test::describe(a_off));
            REQUIRE(a_off.has_value());
            const auto b_off = b->disable();
            INFO(test::describe(b_off));
            REQUIRE(b_off.has_value());
        }
        stop.store(true);
        for (auto &w : workers) {
            w.join();
        }

        CHECK(wrong.load() == 0);
        CHECK(g_hits.load() > 0);
        // No stale trap of ours was handed to the previous action.
        CHECK(previous::calls.load() == previous_before);
        CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
        CHECK(std::memcmp(code_at(calls), k_relative_call.data(), k_relative_call.size()) == 0);
    }
} // namespace

TEST_CASE("reset races many trapping threads", "[breakpoint]") {
    race_resets<default_policies>();
}

#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
TEST_CASE("reset while a thread is inside the callee of a hooked call through a far slot",
          "[breakpoint]") {
    // The callee is called from the slot through the branch trap.
    reset_inside_callee<far_alloc>();
    CHECK(out_of_b_reach(far_alloc::last.load(), far_alloc::near_to.load()));
}

TEST_CASE("reset races many threads trapping through return traps", "[breakpoint]") {
    far_alloc::outstanding = 0;
    race_resets<with_alloc<default_policies, far_alloc>>();
    CHECK(far_alloc::outstanding.load() == 0);
}
#endif

TEST_CASE("a disabled hook over an int3 reaches the previous handler", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code = test::make_code(k_foreign_trap);
    REQUIRE(code.address() != 0);
    g_hits = 0;

    // Enabled: the callback runs, then the copy of the int3 in the slot traps as a foreign one.
    auto h = breakpoint_hook<none_policies>::create(at(code), &count_hit);
    REQUIRE(h.has_value());
    int before = previous::calls.load();
    CHECK(entry<void_fn>(code)() == 7);
    CHECK(g_hits == 1);
    CHECK(previous::calls.load() == before + 1);

    // Disabled: the trap at the hook's address is the program's own again, not a stale one of
    // the hook's, so it is passed on rather than retried forever.
    REQUIRE(h->disable().has_value());
    before = previous::calls.load();
    CHECK(entry<void_fn>(code)() == 7);
    CHECK(g_hits == 1);
    CHECK(previous::calls.load() == before + 1);
}

TEST_CASE("an int3 planted over a disabled hook reaches the previous handler", "[breakpoint]") {
    REQUIRE(previous::installed);
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 2);
    REQUIRE(h->disable().has_value());

    // Somebody else's trap, over an instruction that is not one, at the address of a hook
    // that has no trap in memory: not the hook's, so it is passed on, not retried.
    const std::uintptr_t address = code.address() + k_add_at;
    const int            before  = previous::calls.load();
    previous::planted_over.store(code_word(k_plus1, k_add_at));
    previous::planted_at.store(address);
    put_code(address, code_word(k_trap));

    std::atomic<int>  result {0};
    std::atomic<bool> done {false};
    std::thread       worker {[&] {
        result.store(entry<int_fn>(code)(1));
        done.store(true);
    }};
    // The previous handler puts the instruction back and the call completes. A handler that
    // took the trap for the hook's own would have the thread take it for ever.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
    while (!done.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    CHECK(done.load());
    CHECK(previous::calls.load() == before + 1);
    previous::planted_at.store(0);
    // Whatever happened, the thread gets on once the instruction is back.
    put_code(address, code_word(k_plus1, k_add_at));
    worker.join();
    CHECK(result.load() == 2);
    CHECK(g_hits == 1);

    // The same for a hook that is gone.
    h->reset();
    previous::planted_at.store(address);
    put_code(address, code_word(k_trap));
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(previous::calls.load() == before + 2);
    previous::planted_at.store(0);
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
}

#ifndef SHNG_OS_WINDOWS
namespace {
    /// Three rounds of a hit from another thread and a reset with the freeze limited to
    /// [SIGRTMIN + Offset, SIGRTMAX]; the probe has to come from the same signals and be back
    /// before the freeze.
    template<int Offset>
    void probe_in_range() {
#    ifdef SHNG_OS_FREEBSD
        using narrow = threads::freebsd_signal_stop<Offset>;
#    else
        using narrow = threads::linux_signal_stop<Offset>;
#    endif
        using P            = with_alloc<with_threads<default_policies, narrow>, counting_alloc>;
        const auto actions = [] {
            int count = 0;
            for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
                struct sigaction sa {};
                if (sigaction(s, nullptr, &sa) == 0 &&
                    ((sa.sa_flags & SA_SIGINFO) != 0 || sa.sa_handler != SIG_DFL)) {
                    ++count;
                }
            }
            return count;
        };
        const int before            = actions();
        counting_alloc::outstanding = 0;
        auto code                   = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        g_hits = 0;
        for (int round = 0; round < 3; ++round) {
            auto h = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit);
            REQUIRE(h.has_value());
            // Another thread hits the hook and lives on, so reset() has somebody to probe.
            std::atomic<bool> hit {false};
            std::atomic<bool> stop {false};
            std::thread       worker {[&] {
                CHECK(entry<int_fn>(code)(1) == 2);
                hit.store(true);
                while (!stop.load()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds {1});
                }
            }};
            while (!hit.load()) {
                std::this_thread::yield();
            }
            h->reset();
            CHECK(counting_alloc::outstanding.load() == 0);
            CHECK(actions() == before);
            stop.store(true);
            worker.join();
        }
        CHECK(g_hits == 3);
        // The freeze still finds its signal, for this hook type and any other.
        auto again = breakpoint_hook<P>::create(at(code, k_add_at), &count_hit);
        REQUIRE(again.has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 4);
    }
} // namespace

TEST_CASE("reset takes its probe signal from the thread policy's range and gives it back",
          "[breakpoint]") {
    // Leaves the freeze one or two signals at the top of the range, whichever the C library
    // has there.
#    ifdef SHNG_OS_FREEBSD
    // FreeBSD's real-time signals are 65-126, the C library's none of them.
    static_assert(SIGRTMAX - SIGRTMIN == 61);
    probe_in_range<60>();
#    else
    probe_in_range<29>();
#    endif
}
#endif

namespace {
    auto reset_ms(auto &hook) -> long long {
        const auto start = std::chrono::steady_clock::now();
        hook.reset();
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - start)
            .count();
    }
} // namespace

#ifdef SHNG_OS_WINDOWS
TEST_CASE("reset does not wait for a thread that hit the hook and went on", "[breakpoint]") {
    using P                     = with_alloc<none_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    auto code                   = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<P>::create(at(code, k_add_at),
                                        &count_hit,
                                        options {.freeze_timeout_ms = 5000});
    REQUIRE(h.has_value());

    // Each hits the hook once and lives on: running, asleep, and suspended by somebody else.
    // None of them is in the handler or in the slot, which reset() sees for itself.
    struct lingering {
        lingering(int_fn *fn, bool spin)
            : thread {[this, fn, spin] {
                  result.store(fn(1));
                  ready.store(true);
                  while (!stop.load()) {
                      if (!spin) {
                          std::this_thread::sleep_for(std::chrono::milliseconds {1});
                      }
                  }
              }} {
            while (!ready.load()) {
                std::this_thread::yield();
            }
        }
        lingering(const lingering &)                     = delete;
        auto operator=(const lingering &) -> lingering & = delete;
        lingering(lingering &&)                          = delete;
        auto operator=(lingering &&) -> lingering &      = delete;
        ~lingering() {
            stop.store(true);
            thread.join();
        }

        std::atomic<int>  result {0};
        std::atomic<bool> ready {false};
        std::atomic<bool> stop {false};
        std::thread       thread;
    };
    lingering running {entry<int_fn>(code), true};
    lingering asleep {entry<int_fn>(code), false};
    lingering suspended {entry<int_fn>(code), true};
    REQUIRE(SuspendThread(suspended.thread.native_handle()) != static_cast<DWORD>(-1));
    // The resetting thread has hit it as well.
    CHECK(entry<int_fn>(code)(1) == 2);

    const auto ms = reset_ms(*h);
    ResumeThread(suspended.thread.native_handle());
    CHECK(ms < 2500);
    CHECK(counting_alloc::outstanding.load() == 0);
    CHECK(running.result.load() == 2);
    CHECK(asleep.result.load() == 2);
    CHECK(suspended.result.load() == 2);
    CHECK(g_hits == 4);
}
#else
namespace {
    /// Hits `fn` once, then stays alive with `blocked` blocked: spinning if `spin`, asleep
    /// otherwise.
    struct masked_thread {
        masked_thread(int_fn *fn, const sigset_t &blocked, bool spin)
            : thread {[this, fn, blocked, spin] {
                  result.store(fn(1));
                  pthread_sigmask(SIG_BLOCK, &blocked, nullptr);
                  ready.store(true);
                  while (!stop.load()) {
                      if (!spin) {
                          std::this_thread::sleep_for(std::chrono::milliseconds {1});
                      }
                  }
              }} {
            while (!ready.load()) {
                std::this_thread::yield();
            }
        }
        masked_thread(const masked_thread &)                     = delete;
        auto operator=(const masked_thread &) -> masked_thread & = delete;
        masked_thread(masked_thread &&)                          = delete;
        auto operator=(masked_thread &&) -> masked_thread &      = delete;
        ~masked_thread() {
            stop.store(true);
            thread.join();
        }

        std::atomic<int>  result {0};
        std::atomic<bool> ready {false};
        std::atomic<bool> stop {false};
        std::thread       thread;
    };
} // namespace

TEST_CASE("reset does not wait for a thread that can take the probe", "[breakpoint]") {
    using P                     = with_alloc<none_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    auto code                   = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    sigset_t trap;
    sigemptyset(&trap);
    sigaddset(&trap, SIGTRAP);

    SECTION("another thread, running") {
        auto h = breakpoint_hook<P>::create(at(code, k_add_at),
                                            &count_hit,
                                            options {.freeze_timeout_ms = 5000});
        REQUIRE(h.has_value());
        const masked_thread t {entry<int_fn>(code), trap, true};
        CHECK(t.result.load() == 2);
        CHECK(reset_ms(*h) < 2500);
        CHECK(counting_alloc::outstanding.load() == 0);
    }
    SECTION("the resetting thread itself, with every signal blocked") {
        auto h = breakpoint_hook<P>::create(at(code, k_add_at),
                                            &count_hit,
                                            options {.freeze_timeout_ms = 5000});
        REQUIRE(h.has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        sigset_t all;
        sigfillset(&all);
        sigset_t saved;
        REQUIRE(pthread_sigmask(SIG_BLOCK, &all, &saved) == 0);
        const auto ms = reset_ms(*h);
        pthread_sigmask(SIG_SETMASK, &saved, nullptr);
        CHECK(ms < 2500);
        CHECK(counting_alloc::outstanding.load() == 0);
    }
    CHECK(g_hits == 1);
}

TEST_CASE("reset leaks the slot when a thread cannot be shown to have left the handler",
          "[breakpoint]") {
    using P                     = with_alloc<none_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    auto code                   = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    auto h = breakpoint_hook<P>::create(at(code, k_add_at),
                                        &count_hit,
                                        options {.freeze_timeout_ms = 50});
    REQUIRE(h.has_value());
    sigset_t all;
    sigfillset(&all);
    // Every signal blocked after its hit, as a thread still inside the handler has them: the
    // probe gets no answer, whether the thread runs or sleeps.
    const bool          spin = GENERATE(true, false);
    const masked_thread t {entry<int_fn>(code), all, spin};
    CHECK(reset_ms(*h) >= 50);
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(counting_alloc::outstanding.load() == 1);
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
}
#endif

namespace {
    /// Threads trap on a hook that is disabled and enabled `toggles` times under them.
    void toggle_under_load(breakpoint_kind kind = breakpoint_kind::software, int toggles = 300) {
        constexpr int k_threads = 4;
        auto          code      = test::make_code(k_plus1);
        REQUIRE(code.address() != 0);
        g_hits = 0;

        std::atomic<bool>          stop {false};
        std::atomic<int>           running {0};
        std::atomic<std::uint64_t> wrong {0};
        std::vector<std::thread>   workers;
        workers.reserve(k_threads);
        for (int t = 0; t < k_threads; ++t) {
            workers.emplace_back([&, t] {
                const auto fn = entry<int_fn>(code);
                int        x  = t;
                running.fetch_add(1);
                while (!stop.load(std::memory_order_relaxed)) {
                    if (fn(x) != x + 1) {
                        wrong.fetch_add(1);
                    }
                    x = (x + 1) & 0xFFFF;
                }
            });
        }
        const stop_and_join join {stop, workers};
        while (running.load() != k_threads) {
            std::this_thread::yield();
        }
        {
            auto h = breakpoint_hook<>::create(at(code, k_add_at), &count_hit, {}, kind);
            REQUIRE(h.has_value());
            for (int i = 0; i < toggles; ++i) {
                REQUIRE(h->disable().has_value());
                REQUIRE(h->enable().has_value());
            }
        }
        stop.store(true);
        for (auto &w : workers) {
            w.join();
        }
        CHECK(wrong.load() == 0);
        CHECK(g_hits.load() > 0);
    }
} // namespace

#ifdef SHNG_OS_WINDOWS
TEST_CASE("a toggled hook's own trap never reaches a later handler", "[breakpoint]") {
    const int before = previous::calls.load();
    toggle_under_load();
    CHECK(previous::calls.load() == before);
}
#else
// Run only in a child process, by name, with SIG_DFL as the previous action: any trap of the
// hook that was passed on as foreign would kill it.
TEST_CASE("child: a toggled hook never passes its own trap on", "[.breakpoint_child]") {
    toggle_under_load();
}

TEST_CASE("a toggled hook's own trap never reaches a previous SIG_DFL", "[breakpoint]") {
    const int status = run_child("child: a toggled hook never passes its own trap on", "default");
    CHECK(WIFEXITED(status));
    if (WIFEXITED(status)) {
        CHECK(WEXITSTATUS(status) == 0);
    }
}
#endif

#ifdef SHNG_ARCH_ARM32
namespace {
    namespace ah = test::arm32_harness;

#    ifdef SHNG_TEST_INTERNALS
    /// Whether this 32-bit process runs under an arm64 kernel's freebsd32 layer: such a kernel
    /// lists aarch64 among the architectures it runs (kern.supported_archs), a 32-bit one never.
    auto under_freebsd32() -> bool {
#        ifdef SHNG_OS_FREEBSD
        std::array<char, 64> archs {};
        std::size_t          len = archs.size() - 1;
        if (sysctlbyname("kern.supported_archs", archs.data(), &len, nullptr, 0) != 0) {
            return false;
        }
        return std::string_view {archs.data()}.contains("aarch64");
#        else
        return false;
#        endif
    }

    // What freebsd32 (releng/15.1, sys/arm64/arm64/freebsd32_machdep.c) does to the round trip,
    // and nothing else: get_fpcontext32 reports FPCR alone as fpscr, so the positions of N, Z,
    // C, V, QC and the cumulative exception flags hold FPCR's bits there (zero, or FIZ, AH and
    // NEP on a CPU with FEAT_AFP once set_fpcontext32 has written them) instead of the status;
    // set_fpcontext32 writes fpscr without AHP, DN, FZ and RMode to both FPSR and FPCR, so those
    // come back clear.
    constexpr std::uint32_t k_fpscr_status = 0xF800'009FU;
    constexpr std::uint32_t k_fpcr_lost    = 0x07C0'0000U;

    /// After round_trip::reset(): what the callback can see of fpscr on this kernel.
    void expect_kernel_limits() {
        if (under_freebsd32()) {
            ah::round_trip::fpscr_in_mask = ~k_fpscr_status;
        }
    }

    /// The fpscr the harness finds after the callback wrote round_trip::want's.
    auto expected_fpscr() -> std::uint32_t {
        const std::uint32_t want = ah::round_trip::want.fpscr;
        return under_freebsd32() ? want & ~k_fpcr_lost : want;
    }

    /// The APSR flags the harness finds after the callback wrote round_trip::want's.
    auto expected_apsr() -> std::uint32_t {
        return ah::round_trip::want.apsr & ah::k_apsr_flags;
    }
#    endif
} // namespace

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
#    ifdef SHNG_TEST_INTERNALS
TEST_CASE("ARM32 every register round-trips through the breakpoint context", "[breakpoint]") {
    const bool d32 = detail::arm32::vfp_d32();
    // Which D register count the CPU (or qemu's model of it) has.
    INFO("HWCAP_VFPD32: " << d32);
    for (const auto &[thumb, redirected] :
         {std::pair {false, false}, {false, true}, {true, false}, {true, true}}) {
        CAPTURE(thumb, redirected);
        const auto c    = ah::harness_code(thumb);
        const auto hook = static_cast<std::uint32_t>(c.hook());
        // Redirected: skipping the hooked nop resumes the harness right after it, in the same
        // state.
        ah::round_trip::reset(redirected ? hook + 4 : 0, thumb, d32);
        expect_kernel_limits();
        auto h = breakpoint_hook<none_policies>::create(c.target(), &ah::round_trip::callback);
        REQUIRE(h.has_value());
        // A Thumb target holds the 16-bit trap; the nop.w's second halfword stays.
        if (thumb) {
            CHECK(ah::u16_at(c.hook()) == 0xDE53U);
            CHECK(ah::u16_at(c.hook() + 2) == (ah::k_nop_w >> 16));
        } else {
            CHECK(ah::u32_at(c.hook()) == 0xE7F5'34F8U);
        }
        const ah::reg_image out = ah::run_harness(c);
        CAPTURE(ah::round_trip::first_mismatch, ah::round_trip::seen_fpscr);
        CHECK(ah::round_trip::mismatches == 0);
        // ctx.pc starts at the copy of the nop in the slot, bit 0 clear.
        REQUIRE(ah::round_trip::seen_pc != 0);
        CHECK((ah::round_trip::seen_pc & 1U) == 0);
        CHECK(ah::round_trip::seen_pc != hook);
        CHECK(ah::u32_at(ah::round_trip::seen_pc) == (thumb ? ah::k_nop_w : ah::k_nop_a32));
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            if (ah::loaded(n)) {
                CHECK(out.r.at(n) == ah::round_trip::want.r.at(n));
            }
        }
        // The harness stored the sp the callback saw, not the one it wrote.
        CHECK(ah::round_trip::seen_sp == out.r.at(13));
        CHECK((out.apsr & ah::k_apsr_flags) == expected_apsr());
        CHECK(out.fpscr == expected_fpscr());
        for (std::size_t n = 0; n < (d32 ? 32U : 16U); ++n) {
            CAPTURE(n);
            CHECK(out.d.at(n) == ah::round_trip::want.d.at(n));
        }
    }
}
#    endif

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
#    ifdef SHNG_TEST_INTERNALS
TEST_CASE("ARM32 breakpoint with the D32 flag forced clear leaves d16-d31 alone", "[breakpoint]") {
    const bool d32 = detail::arm32::vfp_d32();
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto c = ah::harness_code(thumb);
        ah::round_trip::reset(0, thumb, false);
        expect_kernel_limits();
        ah::reg_image out {};
        {
            auto h = breakpoint_hook<none_policies>::create(c.target(), &ah::round_trip::callback);
            REQUIRE(h.has_value());
            // Read by the handler at the trap, not when the hook is made.
            const ah::forced_d16 force;
            out = ah::run_harness(c);
        }
        // The callback saw d16-d31 as zero, and its writes to them had no effect.
        CAPTURE(ah::round_trip::first_mismatch, ah::round_trip::seen_fpscr);
        CHECK(ah::round_trip::mismatches == 0);
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            CHECK(out.d.at(n) == ah::round_trip::want.d.at(n));
        }
        if (d32) {
            for (std::size_t n = 16; n < 32; ++n) {
                CAPTURE(n);
                CHECK(out.d.at(n) == ah::round_trip::in.d.at(n));
            }
        }
    }
}
#    endif

TEST_CASE("ARM32 breakpoint redirects into the other state by flipping cpsr bit 5",
          "[breakpoint]") {
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        const auto    c     = ah::plus1_code(thumb);
        const auto    other = ah::ret7_code(!thumb);
        std::uint32_t pc    = 0;
        std::uint32_t cpsr  = 0;
        auto          h     = breakpoint_hook<none_policies>::create(c.target(), [&](context &ctx) {
            pc     = ctx.pc;
            cpsr   = ctx.cpsr;
            ctx.pc = static_cast<std::uint32_t>(other.buf.address());
            ctx.cpsr ^= ah::k_t_bit;
        });
        REQUIRE(h.has_value());
        CHECK(c.as<int(int)>()(5) == 7);
        // The slot, in the target's state.
        CHECK((pc & 1U) == 0);
        CHECK(pc != c.hook());
        CHECK(((cpsr & ah::k_t_bit) != 0) == thumb);
        h->reset();
        CHECK(c.as<int(int)>()(5) == 6);
    }
}

namespace {
    /// Spins in Thumb code until `*stop`: the builtin load is inline at any optimisation level,
    /// where std::atomic's member would be a call into code of the default state.
    [[gnu::target("thumb")]] SHNG_TEST_NOINLINE void spin_in_thumb(const bool *stop) {
        while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
        }
    }
} // namespace

// An arm64 kernel cannot return a 32-bit process to Thumb code from a signal handler: the
// process exits with status 0 instead (freebsd32_sigreturn and set_mcontext32 in
// sys/arm64/arm64/freebsd32_machdep.c). Every Thumb hit resumes through the trap handler's
// return, and reset() probes the worker while it runs Thumb code, so both handlers must resume
// Thumb code the way the stop signal does. Elsewhere the same holds trivially.
// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("Thumb breakpoint resumes under freebsd32", "[breakpoint]") {
    using P                     = with_alloc<default_policies, counting_alloc>;
    counting_alloc::outstanding = 0;
    g_hits                      = 0;
    auto h                      = breakpoint_hook<P>::create(
        reinterpret_cast<void *>(reinterpret_cast<std::uintptr_t>(&compiled_target_t32)),
        &count_hit);
    REQUIRE(h.has_value());

    constexpr int     k_calls = 100;
    std::atomic<int>  right {0};
    std::atomic<bool> called {false};
    bool              stop = false;
    std::thread       worker {[&] {
        for (int i = 0; i < k_calls; ++i) {
            if (compiled_target_t32(i, 1) == (i * 3) + 1) {
                right.fetch_add(1);
            }
        }
        called.store(true);
        spin_in_thumb(&stop);
    }};
    while (!called.load()) {
        std::this_thread::yield();
    }
    CHECK(g_hits == k_calls);
    CHECK(right == k_calls);
    // The worker left the handler toward the slot last, so reset() probes it, in Thumb code.
    h->reset();
    CHECK(counting_alloc::outstanding.load() == 0);
    __atomic_store_n(&stop, true, __ATOMIC_RELEASE);
    worker.join();
    CHECK(compiled_target_t32(2, 1) == 7);
    CHECK(g_hits == k_calls);
}

namespace {
    constexpr std::uint32_t k_q_bit  = 1U << 27;
    constexpr std::uint32_t k_ge_set = 0xFU << 16;

    /// nop; mrs r0, apsr; bx lr: the APSR the thread resumes with after the hooked nop.
    auto apsr_code(bool thumb) -> ah::state_code {
        if (thumb) {
            return ah::make_state_code(ah::le({0xBF00, 0xF3EF, 0x8000, 0x4770}, true), true, 0);
        }
        return ah::make_state_code(ah::le({0xE320'F000, 0xE10F'0000, 0xE12F'FF1E}, false),
                                   false,
                                   0);
    }

    /// Sets the live Q flag with a saturating add and all four GE flags with a byte add that
    /// carries out of every byte, as a callback's own code may.
    void dirty_q_and_ge() {
        std::uint32_t r = 0;
        __asm__ volatile("qadd %0, %1, %1\n\tuadd8 %0, %2, %2"
                         : "=&r"(r)
                         : "r"(0x7FFF'FFFFU), "r"(0xFFFF'FFFFU)
                         : "cc");
    }
} // namespace

// Under freebsd32 sigreturn refuses a context whose Q or GE differ from the live ones at the
// sigreturn call, and the process then exits with status 0 (set_mcontext32 and
// freebsd32_sigreturn in sys/arm64/arm64/freebsd32_machdep.c); the handler's own code, such as
// a callback that saturates, sets those live bits. Elsewhere the same holds trivially.
TEST_CASE("ARM32 a callback that saturates or sets GE resumes with the Q and GE it wrote",
          "[breakpoint]") {
    for (const bool thumb : {false, true}) {
        for (const std::uint32_t wanted : {k_q_bit | (0x5U << 16), 0xAU << 16, 0U}) {
            CAPTURE(thumb, wanted);
            const auto c = apsr_code(thumb);
            auto h = breakpoint_hook<none_policies>::create(c.target(), [wanted](context &ctx) {
                dirty_q_and_ge();
                ctx.cpsr = (ctx.cpsr & ~(k_q_bit | k_ge_set)) | wanted;
            });
            REQUIRE(h.has_value());
            const std::uint32_t apsr = c.as<std::uint32_t()>()();
            CHECK((apsr & (k_q_bit | k_ge_set)) == wanted);
        }
    }
}

namespace {
    /// A call into the other state: `x + 1` around a call to a helper that tail-calls the
    /// function at `imm_at`, through BLX imm, at `call_at`.
    struct interworking_call {
        ah::state_code code;
        std::size_t    imm_at {};
    };

    auto interworking_call_code(bool thumb) -> interworking_call {
        if (thumb) {
            // push {r4, lr}; blx helper; adds r0, #1; pop {r4, pc}; nop; helper (A32):
            // ldr pc, [pc, #-4]; .word imm
            auto       bytes  = ah::le({0xB510, 0xF000, 0xE804, 0x3001, 0xBD10, 0xBF00}, true);
            const auto helper = ah::le({0xE51F'F004, 0}, false);
            bytes.insert(bytes.end(), helper.begin(), helper.end());
            return {.code = ah::make_state_code(bytes, true, 2), .imm_at = 16};
        }
        // push {r4, lr}; blx helper; add r0, r0, #1; pop {r4, pc}; helper (T32):
        // ldr.w pc, [pc, #0]; .word imm
        return {
            .code = ah::make_state_code(
                ah::le({0xE92D'4010, 0xFA00'0001, 0xE280'0001, 0xE8BD'8010, 0xF000'F8DF, 0}, false),
                false,
                4),
            .imm_at = 20};
    }
} // namespace

TEST_CASE("ARM32 a hooked call into the other state returns to the original code", "[breakpoint]") {
    using P           = with_alloc<default_policies, counting_alloc>;
    const auto callee = reinterpret_cast<std::uintptr_t>(&blocking_callee);
    for (const bool thumb : {false, true}) {
        CAPTURE(thumb);
        counting_alloc::outstanding = 0;
        auto call                   = interworking_call_code(thumb);
        std::memcpy(reinterpret_cast<void *>(call.code.buf.address() + call.imm_at),
                    &callee,
                    sizeof(callee));
        __builtin___clear_cache(reinterpret_cast<char *>(call.code.buf.address()),
                                reinterpret_cast<char *>(call.code.buf.address() + 32));
        const auto fn    = call.code.as<int()>();
        g_callee_release = true;
        REQUIRE(fn() == 42);
        g_hits = 0;
        auto h = breakpoint_hook<P>::create(call.code.target(), &count_hit);
        REQUIRE(h.has_value());
        CHECK(fn() == 42);
        CHECK(g_hits == 1);

        // Reset while a thread is inside the callee: its return address is the original
        // code's, in the caller's state, so nothing holds the slot.
        g_callee_entered = false;
        g_callee_release = false;
        std::atomic<int> result {0};
        std::thread      caller {[&] { result.store(fn()); }};
        while (!g_callee_entered.load()) {
            std::this_thread::yield();
        }
        CHECK(g_hits == 2);
        h->reset();
        CHECK(counting_alloc::outstanding.load() == 0);
        g_callee_release.store(true);
        caller.join();
        CHECK(result.load() == 42);
    }
}

#    ifdef SHNG_TEST_INTERNALS
namespace {
    /// N, Z, C and V (bits 3:0) for which A32 condition `cond` holds.
    auto cond_holds(std::uint32_t cond, std::uint32_t nzcv) -> bool {
        const bool n = (nzcv & 8U) != 0;
        const bool z = (nzcv & 4U) != 0;
        const bool c = (nzcv & 2U) != 0;
        const bool v = (nzcv & 1U) != 0;
        bool       r = true;
        switch (cond >> 1U) {
            case 0:
                r = z;
                break;
            case 1:
                r = c;
                break;
            case 2:
                r = n;
                break;
            case 3:
                r = v;
                break;
            case 4:
                r = c && !z;
                break;
            case 5:
                r = n == v;
                break;
            case 6:
                r = !z && n == v;
                break;
            default:
                return true;
        }
        return (cond & 1U) != 0 ? !r : r;
    }
} // namespace

// Catch2's assertion macros count as branches.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST_CASE("ARM32 a conditional branch or call through a far slot never runs into a literal",
          "[breakpoint]") {
    using P        = with_alloc<none_policies, far_alloc>;
    const bool d32 = detail::arm32::vfp_d32();
    enum class form : std::uint8_t { a32_branch, a32_call, t32_branch };
    for (const form f : {form::a32_branch, form::a32_call, form::t32_branch}) {
        CAPTURE(static_cast<int>(f));
        const bool thumb = f == form::t32_branch;
        auto       c     = ah::harness_code(thumb);
        // The hooked nop becomes a branch (or call) to the harness's own start, so a slot far
        // from the harness needs the LDR pc form, whose literal is that address.
        const std::uintptr_t to   = c.buf.address();
        const auto           lit  = static_cast<std::uint32_t>(to);
        const std::uint32_t  cond = lit >> 28U;
        // Flags under which the literal, run as an A32 instruction, would execute, and the
        // hooked condition fails: NE needs Z set, EQ clear.
        std::uint32_t nzcv = 16;
        std::uint32_t hooked {};
        for (std::uint32_t z : {1U, 0U}) {
            for (std::uint32_t n = 0; n < 16 && nzcv == 16; ++n) {
                if (((n >> 2U) & 1U) == z && cond_holds(cond, n)) {
                    nzcv   = n;
                    hooked = z != 0 ? 1U : 0U;
                }
            }
        }
        REQUIRE(nzcv != 16);
        std::uint32_t        insn = 0;
        const std::uintptr_t at   = c.hook();
        if (f == form::t32_branch) {
            insn = detail::arm32::t32_bcond(hooked, detail::arm32::pc_delta(at + 4, to));
        } else {
            insn = detail::arm32::a32_b(hooked,
                                        detail::arm32::pc_delta(at + 8, to),
                                        f == form::a32_call);
        }
        std::memcpy(reinterpret_cast<void *>(at), &insn, sizeof(insn));
        __builtin___clear_cache(reinterpret_cast<char *>(at), reinterpret_cast<char *>(at + 4));

        ah::round_trip::reset(0, thumb, d32);
        // The callback leaves these flags, under which the hooked branch is not taken.
        ah::round_trip::want.apsr = (nzcv << 28U) | (ah::round_trip::want.apsr & 0x0FFF'FFFFU);
        expect_kernel_limits();
        far_alloc::near_to.store(c.buf.address());
        auto h = breakpoint_hook<P>::create(c.target(), &ah::round_trip::callback);
        REQUIRE(h.has_value());
        REQUIRE(out_of_b_reach(far_alloc::last.load(), to));
        const ah::reg_image out = ah::run_harness(c);
        CAPTURE(ah::round_trip::first_mismatch, ah::round_trip::seen_fpscr);
        CHECK(ah::round_trip::mismatches == 0);
        for (std::size_t n = 0; n < 16; ++n) {
            CAPTURE(n);
            if (ah::loaded(n)) {
                CHECK(out.r.at(n) == ah::round_trip::want.r.at(n));
            }
        }
        CHECK((out.apsr & ah::k_apsr_flags) == expected_apsr());
    }
}
#    endif

TEST_CASE("an undefined instruction under a disabled or destroyed hook reaches the previous "
          "handler once",
          "[breakpoint]") {
    REQUIRE(previous::installed);
    // cdp p7, ...; mov r0, #5; bx lr. The previous handler steps over the cdp.
    const code_bytes k_undefined = pick(le({k_cdp_p7, 0xE3A0'0005, 0xE12F'FF1E}, false),
                                        le({k_cdp_p7 >> 16U, 0x0700, 0x2005, 0x4770}, true));
    auto             code        = test::make_code(k_undefined);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = breakpoint_hook<none_policies>::create(at(code), &count_hit);
    REQUIRE(h.has_value());
    // Enabled: the callback runs, then the copy in the slot faults and is passed on.
    int before = previous::calls.load();
    CHECK(entry<void_fn>(code)() == 5);
    CHECK(g_hits == 1);
    CHECK(previous::calls.load() == before + 1);

    // Each call faults once at the hook's address and must reach the previous handler once,
    // not be retried for ever as a stale trap. Run on a thread that is let go if it hangs.
    const auto calls_reach_previous = [&] {
        for (int i = 0; i < 3; ++i) {
            const int         seen = previous::calls.load();
            std::atomic<int>  result {0};
            std::atomic<bool> done {false};
            std::thread       worker {[&] {
                result.store(entry<void_fn>(code)());
                done.store(true);
            }};
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {20};
            while (!done.load() && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
            }
            const bool in_time = done.load();
            CHECK(in_time);
            if (!in_time) {
                // Lets a thread that retries for ever go on.
                put_code(code.address(), code_word(k_nop));
            }
            worker.join();
            CHECK(result.load() == 5);
            CHECK(previous::calls.load() == seen + (in_time ? 1 : 0));
            if (!in_time) {
                put_code(code.address(), code_word(k_undefined));
                return;
            }
        }
    };
    REQUIRE(h->disable().has_value());
    calls_reach_previous();
    h->reset();
    calls_reach_previous();
    CHECK(g_hits == 1);
}
#endif

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
namespace {
    /// Creates a hardware breakpoint hook with the test policies.
    template<class F>
    auto hardware_hook(void *target, F &&fn, const options &o = {}) {
        return breakpoint_hook<none_policies>::create(target,
                                                      std::forward<F>(fn),
                                                      o,
                                                      breakpoint_kind::hardware);
    }

#    ifdef SHNG_OS_LINUX
    /// The number of file descriptors the process has open.
    auto open_fds() -> std::size_t {
        DIR *dir = opendir("/proc/self/fd");
        REQUIRE(dir != nullptr);
        std::size_t n = 0;
        while (const dirent *e = readdir(dir)) {
            n += e->d_name[0] != '.' ? 1 : 0;
        }
        closedir(dir);
        // The directory stream's own descriptor.
        return n - 1;
    }

    /// Opens a perf hardware breakpoint of `type` and `len` on `address` for thread `tid`, with
    /// a SIGTRAP carrying `sig_data` when `sigtrap`; returns the descriptor or -1.
    auto open_raw_breakpoint(pid_t          tid,
                             std::uintptr_t address,
                             std::uint32_t  type,
                             std::uint64_t  len,
                             bool           sigtrap,
                             std::uint64_t  sig_data = 0) -> int {
        perf_event_attr attr {};
        attr.type           = PERF_TYPE_BREAKPOINT;
        attr.size           = sizeof(attr);
        attr.bp_type        = type;
        attr.bp_addr        = address;
        attr.bp_len         = len;
        attr.exclude_kernel = 1;
        attr.exclude_hv     = 1;
        if (sigtrap) {
            attr.sample_period  = 1;
            attr.sigtrap        = 1;
            attr.remove_on_exec = 1;
            attr.sig_data       = sig_data;
        }
        return static_cast<int>(
            syscall(SYS_perf_event_open, &attr, tid, -1, -1, PERF_FLAG_FD_CLOEXEC));
    }
#    endif
} // namespace

TEST_CASE("hardware breakpoint is created, or refused with errc::not_supported",
          "[breakpoint][hardware]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    if (h.has_value()) {
        CHECK(h->kind() == breakpoint_kind::hardware);
        CHECK(h->enabled());
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits == 1);
        return;
    }
    CHECK(h.error().code == errc::not_supported);
    CHECK(h.error().os_code != 0);
#    ifdef SHNG_OS_WINDOWS
    WARN("hardware breakpoints refused: error " << h.error().os_code);
#    else
    WARN("hardware breakpoints refused: errno "
         << h.error().os_code << " (" << std::strerror(static_cast<int>(h.error().os_code)) << ")");
#    endif
    // Nothing is left behind: the target is free for another hook, and runs unhooked.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 0);
    auto software = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
    REQUIRE(software.has_value());
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
}

TEST_CASE("a software and a hardware breakpoint hook on one target refuse each other",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    for (const auto &[first, second] :
         {std::pair {breakpoint_kind::software, breakpoint_kind::hardware},
          std::pair {breakpoint_kind::hardware, breakpoint_kind::software}}) {
        auto a = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit, {}, first);
        REQUIRE(a.has_value());
        auto b = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit, {}, second);
        REQUIRE_FALSE(b.has_value());
        CHECK(b.error().code == errc::invalid_argument);
        // Only the first one fires, once.
        const int before = g_hits.load();
        CHECK(entry<int_fn>(code)(1) == 2);
        CHECK(g_hits.load() == before + 1);
    }
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
}

TEST_CASE("hardware breakpoint runs the callback without writing code", "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    CHECK(h->kind() == breakpoint_kind::hardware);
    CHECK(h->original_bytes().empty());
    CHECK(h->refresh().has_value());
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    // Every pass traps exactly once: nothing refires after the resume, nothing is missed.
    for (int i = 0; i < 100; ++i) {
        CHECK(entry<int_fn>(code)(i) == i + 1);
    }
    CHECK(g_hits == 101);
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);

    // A compiled function, entered through its own first instruction.
    int (*volatile target)(int, int) = compiled_target();
    const auto fn                    = target;
    auto       f                     = hardware_hook(reinterpret_cast<void *>(fn), &count_hit);
    REQUIRE(f.has_value());
    CHECK(fn(5, 4) == 19);
    CHECK(g_hits == 102);

    h->reset();
    f->reset();
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(fn(5, 4) == 19);
    CHECK(g_hits == 102);
}

#    ifndef SHNG_OS_WINDOWS
TEST_CASE("hardware breakpoint fires on a thread created after the hook",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    int         outer = 0;
    int         inner = 0;
    std::thread t {[&] {
        outer = entry<int_fn>(code)(1);
        // A thread created by a thread that inherited the breakpoint inherits it too.
        std::thread nested {[&] { inner = entry<int_fn>(code)(2); }};
        nested.join();
    }};
    t.join();
    CHECK(outer == 2);
    CHECK(inner == 3);
    CHECK(g_hits == 2);
}
#    else
namespace {
    /// A thread that calls `fn` each time it is asked to, and keeps the result.
    class caller_thread {
      public:
        explicit caller_thread(int_fn *fn)
            : thread_ {[this, fn] {
                  started_.store(true);
                  for (int want = 1;; ++want) {
                      while (asked_.load() < want) {
                          if (stop_.load()) {
                              return;
                          }
                          std::this_thread::yield();
                      }
                      result_.store(fn(want));
                      done_.store(want);
                  }
              }} {
            while (!started_.load()) {
                std::this_thread::yield();
            }
        }
        caller_thread(const caller_thread &)                     = delete;
        auto operator=(const caller_thread &) -> caller_thread & = delete;
        caller_thread(caller_thread &&)                          = delete;
        auto operator=(caller_thread &&) -> caller_thread &      = delete;
        ~caller_thread() {
            stop_.store(true);
            thread_.join();
        }

        /// Has the thread call `fn` once more and returns what it returned.
        auto call() -> int {
            const int want = asked_.fetch_add(1) + 1;
            while (done_.load() != want) {
                std::this_thread::yield();
            }
            return result_.load();
        }

        auto native_handle() -> HANDLE { return thread_.native_handle(); }

      private:
        std::atomic<int>  asked_ {0};
        std::atomic<int>  done_ {0};
        std::atomic<int>  result_ {0};
        std::atomic<bool> stop_ {false};
        std::atomic<bool> started_ {false};
        std::thread       thread_;
    };
} // namespace

TEST_CASE("thread created after the hook is not armed before refresh", "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    // Debug registers are per thread, and a new thread starts with none set.
    caller_thread t {entry<int_fn>(code)};
    CHECK(t.call() == 2);
    CHECK(t.call() == 3);
    CHECK(g_hits == 0);
    // The threads that were there are armed.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
}

TEST_CASE("refresh re-arms a thread created after the hook", "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    caller_thread t {entry<int_fn>(code)};
    CHECK(t.call() == 2);
    CHECK(g_hits == 0);
    REQUIRE(h->refresh().has_value());
    CHECK(t.call() == 3);
    CHECK(g_hits == 1);
    // A second refresh leaves an armed thread with one breakpoint, not two.
    REQUIRE(h->refresh().has_value());
    CHECK(t.call() == 4);
    CHECK(g_hits == 2);
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 3);
    // A thread created after the refresh waits for the next one.
    caller_thread later {entry<int_fn>(code)};
    CHECK(later.call() == 2);
    CHECK(g_hits == 3);
    REQUIRE(h->refresh().has_value());
    CHECK(later.call() == 3);
    CHECK(g_hits == 4);
    // Disabling reaches the refreshed threads too; refresh on a disabled hook arms nothing.
    REQUIRE(h->disable().has_value());
    REQUIRE(h->refresh().has_value());
    CHECK(t.call() == 5);
    CHECK(later.call() == 4);
    CHECK(g_hits == 4);
}
#    endif

TEST_CASE("hardware breakpoint on a thread that existed before the hook",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    std::atomic<bool> started {false};
    std::atomic<int>  phase {0};
    std::atomic<int>  result {0};
    std::thread       t {[&] {
        started.store(true);
        for (int want = 1; want <= 2; ++want) {
            while (phase.load() != want) {
                std::this_thread::yield();
            }
            result.store(entry<int_fn>(code)(want));
            phase.store(want + 10);
        }
    }};
    // A register set on a thread that has not started to run yet can be lost.
    while (!started.load()) {
        std::this_thread::yield();
    }
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    phase.store(1);
    while (phase.load() != 11) {
        std::this_thread::yield();
    }
    CHECK(result.load() == 2);
    CHECK(g_hits == 1);
    // Disarmed on that thread as well.
    REQUIRE(h->disable().has_value());
    phase.store(2);
    t.join();
    CHECK(result.load() == 3);
    CHECK(g_hits == 1);
}

TEST_CASE("disable stops the hardware breakpoint; enable restarts it", "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
#    ifdef SHNG_OS_LINUX
    const std::size_t fds = open_fds();
#    endif
    auto h = hardware_hook(at(code, k_add_at), &count_hit, options {.start_disabled = true});
    REQUIRE(h.has_value());
    CHECK_FALSE(h->enabled());
    CHECK(h->disable().error().code == errc::not_enabled);
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 0);
#    ifdef SHNG_OS_LINUX
    CHECK(open_fds() == fds);
#    endif

    REQUIRE(h->enable().has_value());
    CHECK(h->enable().error().code == errc::already_enabled);
#    ifdef SHNG_OS_LINUX
    // One event per thread, at least this one.
    CHECK(open_fds() > fds);
#    endif
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);

    REQUIRE(h->disable().has_value());
#    ifdef SHNG_OS_LINUX
    // Every event is closed.
    CHECK(open_fds() == fds);
#    endif
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    CHECK(std::memcmp(code_at(code), k_plus1.data(), k_plus1.size()) == 0);

    REQUIRE(h->enable().has_value());
    breakpoint_hook<none_policies> moved {std::move(*h)};
    CHECK(entry<int_fn>(code)(2) == 3);
    CHECK(g_hits == 2);
    moved.reset();
#    ifdef SHNG_OS_LINUX
    CHECK(open_fds() == fds);
#    endif
    CHECK(entry<int_fn>(code)(2) == 3);
    CHECK(g_hits == 2);
}

TEST_CASE("hardware breakpoint callback reads arguments and changes the return path",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_sum);
    auto ret  = test::make_code(k_ret);
    REQUIRE(code.address() != 0);
    REQUIRE(ret.address() != 0);
    std::uintptr_t a = 0;
    std::uintptr_t b = 0;
    auto           h = hardware_hook(at(code), [&](context &ctx) {
        a = arg0(ctx);
        b = arg1(ctx);
        set_result(ctx, 1000);
        set_pc(ctx, ret.address() | state_bit());
    });
    REQUIRE(h.has_value());
    CHECK(entry<int2_fn>(code)(30, 12) == 1000);
    CHECK(a == 30);
    CHECK(b == 12);
    h->reset();
    CHECK(entry<int2_fn>(code)(30, 12) == 42);
}

TEST_CASE("hardware trampoline_rsp = rsp at the entry returns to the caller",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    auto h = hardware_hook(at(code), [](context &ctx) {
        set_result(ctx, 77);
        return_to_caller(ctx);
    });
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 77);
    CHECK(entry<int_fn>(code)(5) == 77);
}

TEST_CASE("hardware breakpoint inside a hardware breakpoint callback", "[breakpoint][hardware]") {
    require_hardware();
    auto outer_code = test::make_code(k_plus1);
    auto inner_code = test::make_code(k_plus1);
    REQUIRE(outer_code.address() != 0);
    REQUIRE(inner_code.address() != 0);
    int  inner_calls  = 0;
    int  outer_calls  = 0;
    int  inner_result = 0;
    auto inner        = hardware_hook(at(inner_code, k_add_at), [&](context &) { ++inner_calls; });
    REQUIRE(inner.has_value());
    auto outer = hardware_hook(at(outer_code, k_add_at), [&](context &) {
        ++outer_calls;
        inner_result = entry<int_fn>(inner_code)(10);
    });
    REQUIRE(outer.has_value());
    CHECK(entry<int_fn>(outer_code)(1) == 2);
    CHECK(outer_calls == 1);
    CHECK(inner_calls == 1);
    CHECK(inner_result == 11);

    // And a software breakpoint inside a hardware one's callback.
    inner->reset();
    auto soft = breakpoint_hook<none_policies>::create(at(inner_code, k_add_at),
                                                       [&](context &) { ++inner_calls; });
    REQUIRE(soft.has_value());
    CHECK(entry<int_fn>(outer_code)(1) == 2);
    CHECK(outer_calls == 2);
    CHECK(inner_calls == 2);
}

namespace {
    /// Hits counted on the thread that took them.
    thread_local int t_hits = 0;

    void count_thread_hit(context & /*ctx*/) {
        ++t_hits;
        g_hits.fetch_add(1);
    }
} // namespace

// Linux: a thread created while enabling runs inherits the breakpoint from its armed creator.
// Windows has no inheritance; what a thread created after the hook gets is tested above.
#    ifndef SHNG_OS_WINDOWS
TEST_CASE("hardware breakpoint reaches threads created while it is being enabled",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    for (int round = 0; round < 10; ++round) {
        std::atomic<bool> stop {false};
        std::atomic<bool> hooked {false};
        std::atomic<int>  missed {0};
        std::atomic<int>  doubled {0};
        std::atomic<int>  after {0};
        // A thread that keeps creating threads, each of which calls the target once.
        std::thread spawner {[&] {
            while (!stop.load()) {
                // Read before the thread is created: true means it is created after the
                // hook was enabled, by a thread that was armed then, so it inherits it.
                const bool  created_after = hooked.load();
                std::thread worker {[&, created_after] {
                    t_hits = 0;
                    static_cast<void>(entry<int_fn>(code)(1));
                    if (t_hits > 1) {
                        doubled.fetch_add(1);
                    }
                    if (created_after) {
                        after.fetch_add(1);
                        if (t_hits != 1) {
                            missed.fetch_add(1);
                        }
                    }
                }};
                worker.join();
            }
        }};
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
        auto h = hardware_hook(at(code, k_add_at), &count_thread_hit);
        REQUIRE(h.has_value());
        hooked.store(true);
        while (after.load() < 20) {
            std::this_thread::yield();
        }
        stop.store(true);
        spawner.join();
        CHECK(missed.load() == 0);
        CHECK(doubled.load() == 0);
    }
}
#    endif

namespace {
    /// A chain of threads, each of which calls the target, creates the next and exits, so a
    /// listing of the process's threads is never the same twice. Stopped and waited for when
    /// it goes out of scope.
    class relay {
      public:
        explicit relay(const test::code_buffer &code) : code_ {&code} {
            std::thread {[this] { run(); }}.detach();
        }
        relay(const relay &)                     = delete;
        auto operator=(const relay &) -> relay & = delete;
        relay(relay &&)                          = delete;
        auto operator=(relay &&) -> relay &      = delete;
        ~relay() {
            stop_.store(true);
            while (!done_.load()) {
                std::this_thread::yield();
            }
        }

        [[nodiscard]] auto runs() const -> int { return runs_.load(); }
        [[nodiscard]] auto doubled() const -> int { return doubled_.load(); }

      private:
        void run() {
            t_hits = 0;
            static_cast<void>(entry<int_fn>(*code_)(1));
            if (t_hits > 1) {
                doubled_.fetch_add(1);
            }
            runs_.fetch_add(1);
            if (stop_.load()) {
                done_.store(true);
                return;
            }
            std::thread {[this] { run(); }}.detach();
        }

        const test::code_buffer *code_;
        std::atomic<bool>        stop_ {false};
        std::atomic<bool>        done_ {false};
        std::atomic<int>         runs_ {0};
        std::atomic<int>         doubled_ {0};
    };
} // namespace

// Each thread creates the next before an enable can arm it, so the chain may stay unarmed:
// what the class documents for threads created while it is enabled. Enabling still ends, and
// the copies it gives such threads do not add up and crowd out other hooks.
TEST_CASE("hardware breakpoint enable returns while threads keep replacing each other",
          "[breakpoint][hardware]") {
    require_hardware();
#    ifdef SHNG_OS_WINDOWS
    skip_thread_creation_during_freeze_under_wine();
#    endif
    auto code  = test::make_code(k_plus1);
    auto other = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    REQUIRE(other.address() != 0);
    for (int round = 0; round < 10; ++round) {
        const relay r {code};
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
        auto h = hardware_hook(at(code, k_add_at), &count_thread_hit);
        REQUIRE(h.has_value());
        int  other_hits = 0;
        auto o          = hardware_hook(at(other, k_add_at), [&](context &) { ++other_hits; });
        REQUIRE(o.has_value());
        // The threads that were there before have it.
        CHECK(entry<int_fn>(other)(1) == 2);
        CHECK(other_hits == 1);
        const int runs = r.runs();
        while (r.runs() < runs + 20) {
            std::this_thread::yield();
        }
        CHECK(r.doubled() == 0);
    }
}

TEST_CASE("a hardware breakpoint callback that resumes at the target runs it once",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + k_add_at;
    int                  calls  = 0;
    auto                 h      = hardware_hook(at(code, k_add_at), [&](context &ctx) {
        // The instruction runs once, from its copy in the slot, and the breakpoint stays armed
        // for the next call.
        ++calls;
        set_pc(ctx, target);
    });
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(calls == 1);
    CHECK(entry<int_fn>(code)(2) == 3);
    CHECK(calls == 2);
}

TEST_CASE("a hardware breakpoint callback that sets pc elsewhere resumes there",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code  = test::make_code(k_plus1);
    auto other = test::make_code(k_ret5);
    REQUIRE(code.address() != 0);
    REQUIRE(other.address() != 0);
    int  calls = 0;
    auto h     = hardware_hook(at(code, k_add_at), [&](context &ctx) {
        ++calls;
        set_pc(ctx, other.address() | state_bit());
    });
    REQUIRE(h.has_value());
    CHECK(entry<int_fn>(code)(1) == 5);
    CHECK(calls == 1);
}

#    if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("fifth hardware breakpoint is not_enough_space", "[breakpoint][hardware]") {
    require_hardware();
    std::vector<test::code_buffer> codes;
    for (int i = 0; i < 5; ++i) {
        codes.push_back(test::make_code(k_plus1));
        REQUIRE(codes.back().address() != 0);
    }
    g_hits = 0;
    std::vector<breakpoint_hook<none_policies>> hooks;
    for (std::size_t i = 0; i < 4; ++i) {
        auto h = hardware_hook(at(codes[i], k_add_at), &count_hit);
        REQUIRE(h.has_value());
        hooks.push_back(std::move(*h));
    }
    auto fifth = hardware_hook(at(codes[4], k_add_at), &count_hit);
    REQUIRE_FALSE(fifth.has_value());
    CHECK(fifth.error().code == errc::not_enough_space);
#        ifdef SHNG_OS_WINDOWS
    // Four debug registers, and the library keeps count of its own.
    CHECK(fifth.error().os_code == 0);
#        else
    CHECK(fifth.error().os_code == ENOSPC);
#        endif
    for (std::size_t i = 0; i < 5; ++i) {
        CHECK(entry<int_fn>(codes[i])(1) == 2);
    }
    CHECK(g_hits == 4);
    // A free debug register makes room for it.
    hooks.front().reset();
    fifth = hardware_hook(at(codes[4], k_add_at), &count_hit);
    REQUIRE(fifth.has_value());
    CHECK(entry<int_fn>(codes[4])(1) == 2);
    CHECK(g_hits == 5);
}

TEST_CASE("a fourth hardware breakpoint enables while threads come and go",
          "[breakpoint][hardware]") {
    require_hardware();
#        ifdef SHNG_OS_WINDOWS
    skip_thread_creation_during_freeze_under_wine();
#        endif
    std::vector<test::code_buffer> codes;
    for (int i = 0; i < 4; ++i) {
        codes.push_back(test::make_code(k_plus1));
        REQUIRE(codes.back().address() != 0);
    }
    g_hits = 0;
    std::vector<breakpoint_hook<none_policies>> hooks;
    for (std::size_t i = 0; i < 3; ++i) {
        auto h = hardware_hook(at(codes[i], k_add_at), &count_hit);
        REQUIRE(h.has_value());
        hooks.push_back(std::move(*h));
    }
    // Every worker inherits the three, and the fourth from the spawner once that has it; a
    // worker the enable then also lists must not be given a second copy it has no room for.
    std::atomic<bool> stop {false};
    std::thread       spawner {[&] {
        while (!stop.load()) {
            std::thread {[&] { static_cast<void>(entry<int_fn>(codes[0])(1)); }}.join();
        }
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds {2});
    for (int round = 0; round < 10; ++round) {
        auto fourth = hardware_hook(at(codes[3], k_add_at), &count_hit);
        INFO(test::describe(fourth));
        CHECK(fourth.has_value());
        if (!fourth.has_value()) {
            CHECK(fourth.error().os_code == 0);
            break;
        }
        const int before = g_hits.load();
        CHECK(entry<int_fn>(codes[3])(1) == 2);
        CHECK(g_hits.load() > before);
    }
    stop.store(true);
    spawner.join();
}

#        ifdef SHNG_OS_LINUX
TEST_CASE("a hardware enable that fails on one thread leaves no thread armed",
          "[breakpoint][hardware]") {
    require_hardware();
    std::vector<test::code_buffer> codes;
    for (int i = 0; i < 4; ++i) {
        codes.push_back(test::make_code(k_plus1));
        REQUIRE(codes.back().address() != 0);
    }
    g_hits = 0;
    // Another thread whose four debug registers fill up one hook earlier than this thread's:
    // it carries a watchpoint of its own.
    alignas(8) static int watched = 0;
    std::atomic<int>      phase {0};
    std::atomic<int>      result {0};
    std::atomic<int>      watch_fd {-1};
    std::thread           t {[&] {
        watch_fd.store(open_raw_breakpoint(static_cast<pid_t>(syscall(SYS_gettid)),
                                           reinterpret_cast<std::uintptr_t>(&watched),
                                           HW_BREAKPOINT_W,
                                           HW_BREAKPOINT_LEN_4,
                                           false));
        phase.store(1);
        while (phase.load() != 2) {
            std::this_thread::yield();
        }
        result.store(entry<int_fn>(codes[0])(5));
        phase.store(3);
    }};
    while (phase.load() != 1) {
        std::this_thread::yield();
    }
    REQUIRE(watch_fd.load() >= 0);
    const std::size_t fds = open_fds();

    std::vector<breakpoint_hook<none_policies>> hooks;
    for (std::size_t i = 0; i < 3; ++i) {
        auto h = hardware_hook(at(codes[i], k_add_at), &count_hit);
        REQUIRE(h.has_value());
        hooks.push_back(std::move(*h));
    }
    // This thread has a register left, the other has not.
    auto fourth =
        hardware_hook(at(codes[3], k_add_at), &count_hit, options {.start_disabled = true});
    REQUIRE(fourth.has_value());
    const std::size_t armed_fds = open_fds();
    const auto        r         = fourth->enable();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == errc::not_enough_space);
    CHECK_FALSE(fourth->enabled());
    // Whatever was armed before the failure is closed again.
    CHECK(open_fds() == armed_fds);
    CHECK(entry<int_fn>(codes[3])(1) == 2);
    CHECK(g_hits == 0);
    // The three that fit work on both threads.
    CHECK(entry<int_fn>(codes[0])(1) == 2);
    CHECK(g_hits == 1);
    phase.store(2);
    while (phase.load() != 3) {
        std::this_thread::yield();
    }
    CHECK(result.load() == 6);
    CHECK(g_hits == 2);
    t.join();
    close(watch_fd.load());
    hooks.clear();
    fourth->reset();
    CHECK(open_fds() == fds - 1);
}
#        endif
#    endif
#endif

#ifdef SHNG_OS_LINUX
#    ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
namespace {
    /// Whether the running kernel is at least `major`.`minor`, from uname's release.
    auto kernel_at_least(int major, int minor) -> bool {
        utsname u {};
        REQUIRE(uname(&u) == 0);
        int         have_major = 0;
        int         have_minor = 0;
        const char *p          = static_cast<const char *>(u.release);
        for (; *p >= '0' && *p <= '9'; ++p) {
            have_major = (have_major * 10) + (*p - '0');
        }
        if (*p == '.') {
            for (++p; *p >= '0' && *p <= '9'; ++p) {
                have_minor = (have_minor * 10) + (*p - '0');
            }
        }
        return have_major > major || (have_major == major && have_minor >= minor);
    }

    /// The perf event descriptors the process has open.
    auto perf_fds() -> std::size_t {
        DIR *dir = opendir("/proc/self/fd");
        REQUIRE(dir != nullptr);
        std::size_t n = 0;
        while (const dirent *e = readdir(dir)) {
            std::array<char, 64> link {};
            const auto len = readlinkat(dirfd(dir), e->d_name, link.data(), link.size() - 1);
            n += len > 0 && std::string_view {link.data(), static_cast<std::size_t>(len)} ==
                                "anon_inode:[perf_event]"
                     ? 1
                     : 0;
        }
        closedir(dir);
        return n;
    }
} // namespace
#    endif

namespace {
    /// Hooks `name` from libc with a breakpoint of `kind` that counts hits on this thread, then
    /// calls `call` three times; the handler must not call the hooked function itself.
    template<class F>
    void hook_libc_and_call(const char *name, breakpoint_kind kind, F &&call) {
        void *fn = dlsym(RTLD_DEFAULT, name);
        REQUIRE(fn != nullptr);
        g_hits = 0;
        auto h = breakpoint_hook<none_policies>::create(fn, &count_hit, {}, kind);
        REQUIRE(h.has_value());
        for (int i = 1; i <= 3; ++i) {
            call();
            CHECK(g_hits.load() >= i);
        }
    }

    void call_libc_used_by_the_handler(breakpoint_kind kind) {
        SECTION("syscall") {
            hook_libc_and_call("syscall", kind, [] { CHECK(syscall(SYS_getppid) == getppid()); });
        }
        SECTION("pthread_sigmask") {
            hook_libc_and_call("pthread_sigmask", kind, [] {
                sigset_t old;
                CHECK(pthread_sigmask(SIG_BLOCK, nullptr, &old) == 0);
            });
        }
    }
} // namespace

TEST_CASE("a breakpoint hook on syscall or pthread_sigmask does not recurse", "[breakpoint]") {
    call_libc_used_by_the_handler(breakpoint_kind::software);
}

#    ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
TEST_CASE("a hardware breakpoint hook on syscall or pthread_sigmask does not recurse",
          "[breakpoint][hardware]") {
    require_hardware();
    call_libc_used_by_the_handler(breakpoint_kind::hardware);
}

TEST_CASE("child: a hardware breakpoint hit while SIGTRAP is blocked", "[.breakpoint_child]") {
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const int   before = previous::calls.load();
    int         result = 0;
    std::thread t {[&] {
        sigset_t trap;
        sigemptyset(&trap);
        sigaddset(&trap, SIGTRAP);
        pthread_sigmask(SIG_BLOCK, &trap, nullptr);
        // Before Linux 5.19 the kernel forces the signal at the hit, which kills the process.
        result = entry<int_fn>(code)(1);
        // From 5.19 the signal waits and arrives here, far from the target, and is dropped.
        pthread_sigmask(SIG_UNBLOCK, &trap, nullptr);
    }};
    t.join();
    CHECK(result == 2);
    CHECK(g_hits == 0);
    CHECK(previous::calls.load() == before);
    // Still armed.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
}

TEST_CASE("a hardware breakpoint hit while SIGTRAP is blocked kills before Linux 5.19 and is "
          "missed from it",
          "[breakpoint][hardware]") {
    require_hardware();
    const int status =
        run_child("child: a hardware breakpoint hit while SIGTRAP is blocked", "handler");
    if (kernel_at_least(5, 19)) {
        CHECK(WIFEXITED(status));
        CHECK(WEXITSTATUS(status) == 0);
    } else {
        CHECK(WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == SIGTRAP);
    }
}

TEST_CASE("a forked child closes its copies of a hardware hook's events",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits                = 0;
    const std::size_t fds = perf_fds();
    auto              h   = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    REQUIRE(perf_fds() > fds);
    // The parent lets the child go through `pipe_fds`; the child says it runs through `ready`.
    std::array<int, 2> pipe_fds {};
    std::array<int, 2> ready {};
    REQUIRE(pipe(pipe_fds.data()) == 0);
    REQUIRE(pipe(ready.data()) == 0);
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        // No events of the parent's survive here, as descriptors or as breakpoints.
        close(pipe_fds[1]);
        close(ready[0]);
        const bool closed = perf_fds() == fds;
        const int  result = entry<int_fn>(code)(1);
        const auto hits   = g_hits.load();
        char       c      = 0;

        [[maybe_unused]] const ssize_t sent = write(ready[1], &c, 1);
        [[maybe_unused]] const ssize_t got  = read(pipe_fds[0], &c, 1);
        _exit(closed && result == 2 && hits == 0 ? 0 : 1);
    }
    close(pipe_fds[0]);
    close(ready[1]);
    // Lets the child go and reaps it however the test ends.
    struct release_child {
        release_child(pid_t child_pid, int write_fd) : pid {child_pid}, fd {write_fd} {}

        pid_t pid;
        int   fd;
        int   status {};
        bool  reaped {};

        void release() {
            if (!reaped) {
                close(fd);
                reaped = waitpid(pid, &status, 0) == pid;
            }
        }
        release_child(const release_child &)                     = delete;
        auto operator=(const release_child &) -> release_child & = delete;
        release_child(release_child &&)                          = delete;
        auto operator=(release_child &&) -> release_child &      = delete;
        ~release_child() { release(); }
    } guard {child, pipe_fds[1]};
    // The child closed its copies as it started, before its own code ran.
    char c = 0;
    REQUIRE(read(ready[0], &c, 1) == 1);
    close(ready[0]);
    const int before = previous::calls.load();
    // With the child still alive, disabling ends the events: their debug registers are free
    // again, which the child's copies of the descriptors would otherwise prevent.
    REQUIRE(h->disable().has_value());
    CHECK(perf_fds() == fds);
#        if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    {
        std::vector<test::code_buffer>              codes;
        std::vector<breakpoint_hook<none_policies>> hooks;
        for (int i = 0; i < 4; ++i) {
            codes.push_back(test::make_code(k_plus1));
            REQUIRE(codes.back().address() != 0);
            auto other = hardware_hook(at(codes.back(), k_add_at), &count_hit);
            REQUIRE(other.has_value());
            hooks.push_back(std::move(*other));
        }
        CHECK(entry<int_fn>(codes.back())(1) == 2);
        CHECK(g_hits == 1);
        g_hits = 0;
    }
#        endif
    for (int i = 0; i < 10; ++i) {
        CHECK(entry<int_fn>(code)(i) == i + 1);
    }
    h->reset();
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 0);
    CHECK(previous::calls.load() == before);
    guard.release();
    REQUIRE(guard.reaped);
    CHECK(WIFEXITED(guard.status));
    CHECK(WEXITSTATUS(guard.status) == 0);
}

TEST_CASE("child: hardware hooks enabled and disabled while another thread forks",
          "[.breakpoint_child]") {
    // A deadlock between fork and enabling or disabling ends the process instead of the run.
    alarm(60);
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    std::atomic<bool> stop {false};
    std::atomic<int>  forks {0};
    std::thread       forker {[&] {
        while (!stop.load()) {
            const pid_t pid = fork();
            if (pid == 0) {
                _exit(0);
            }
            if (pid > 0) {
                waitpid(pid, nullptr, 0);
                forks.fetch_add(1);
            }
        }
    }};
    // The first enable of this process, which registers the fork handlers, races the forks.
    g_hits = 0;
    for (int i = 0; i < 20; ++i) {
        auto h = hardware_hook(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
        h->reset();
    }
    while (forks.load() < 20) {
        std::this_thread::yield();
    }
    stop.store(true);
    forker.join();
    CHECK(g_hits == 20);
    alarm(0);
}

TEST_CASE("hardware hooks enabled and disabled while another thread forks",
          "[breakpoint][hardware]") {
    require_hardware();
    for (int i = 0; i < 10; ++i) {
        const int status =
            run_child("child: hardware hooks enabled and disabled while another thread forks",
                      "handler");
        CHECK(WIFEXITED(status));
        CHECK(WEXITSTATUS(status) == 0);
    }
}

TEST_CASE("a foreign perf SIGTRAP reaches the previous handler past a hardware hook",
          "[breakpoint][hardware]") {
    require_hardware();
    REQUIRE(previous::installed);
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());

    // The application's own sigtrap watchpoint, on this thread only.
    alignas(8) static volatile int watched = 0;
    const int fd         = open_raw_breakpoint(0,
                                               reinterpret_cast<std::uintptr_t>(&watched),
                                               HW_BREAKPOINT_RW,
                                               HW_BREAKPOINT_LEN_4,
                                               true,
                                               0x1234);
    const int open_errno = errno;
    INFO("perf_event_open: " << std::strerror(open_errno));
    REQUIRE(fd >= 0);
    previous::watchpoint_fd.store(fd);
    const int before = previous::calls.load();
    watched          = 1;
    previous::watchpoint_fd.store(-1);
    CHECK(previous::calls.load() == before + 1);
    CHECK(previous::last_code.load() == k_trap_perf);
    close(fd);

    // Ours still works and is not passed on.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    CHECK(previous::calls.load() == before + 1);
}
#    endif
#endif

#if defined(SHNG_OS_WINDOWS) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)
namespace {
    /// Sets debug register `slot` of the suspended or other thread `thread` to `address`,
    /// locally enabled with the R/W and LEN bits `rw_len` (Dr7 bits 16 + 4 * slot), or clears
    /// it when `address` is 0.
    void set_debug_register(HANDLE thread, unsigned slot, std::uintptr_t address, unsigned rw_len) {
        REQUIRE(SuspendThread(thread) != static_cast<DWORD>(-1));
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        REQUIRE(GetThreadContext(thread, &ctx) != 0);
        using reg                      = decltype(ctx.Dr7);
        std::array<reg *, 4> addresses = {&ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3};
        *addresses.at(slot)            = static_cast<reg>(address);
        const reg control              = (reg {0xF} << (16 + (4 * slot))) | (reg {3} << (2 * slot));
        ctx.Dr7 &= ~control;
        if (address != 0) {
            ctx.Dr7 |= (reg {1} << (2 * slot)) | (reg {rw_len} << (16 + (4 * slot)));
        }
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        REQUIRE(SetThreadContext(thread, &ctx) != 0);
        REQUIRE(ResumeThread(thread) != static_cast<DWORD>(-1));
    }

    /// Sets debug register `slot` of the suspended or other thread `thread` to `address`,
    /// locally enabled as an execute breakpoint, also for an `address` of 0.
    void enable_debug_register_at(HANDLE thread, unsigned slot, std::uintptr_t address) {
        REQUIRE(SuspendThread(thread) != static_cast<DWORD>(-1));
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        REQUIRE(GetThreadContext(thread, &ctx) != 0);
        using reg                      = decltype(ctx.Dr7);
        std::array<reg *, 4> addresses = {&ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3};
        *addresses.at(slot)            = static_cast<reg>(address);
        ctx.Dr7 &= ~((reg {0xF} << (16 + (4 * slot))) | (reg {3} << (2 * slot)));
        ctx.Dr7 |= reg {1} << (2 * slot);
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        REQUIRE(SetThreadContext(thread, &ctx) != 0);
        REQUIRE(ResumeThread(thread) != static_cast<DWORD>(-1));
    }

    /// Dr0-Dr3 and Dr7 of `thread`, which is suspended for the look.
    auto debug_registers_of(HANDLE thread) -> std::array<std::uintptr_t, 5> {
        REQUIRE(SuspendThread(thread) != static_cast<DWORD>(-1));
        CONTEXT ctx {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        REQUIRE(GetThreadContext(thread, &ctx) != 0);
        REQUIRE(ResumeThread(thread) != static_cast<DWORD>(-1));
        return {ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3, ctx.Dr7};
    }

    alignas(8) int g_watched = 0;

    /// A function no hook ever targets, for a debug register of the test's own.
    SHNG_TEST_NOINLINE auto foreign_dr_target(int x) -> int {
        volatile int y = x;
        return y + 1;
    }

    /// One execution of `nop` with the trap flag set: a single-step exception that is nobody's
    /// debug register.
    void trap_flag_step() {
        __writeeflags(__readeflags() | 0x100U);
        __nop();
    }
} // namespace

#    if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
TEST_CASE("a hardware enable that finds no debug register free on every thread arms none",
          "[breakpoint][hardware]") {
    require_hardware();
    std::vector<test::code_buffer> codes;
    for (int i = 0; i < 4; ++i) {
        codes.push_back(test::make_code(k_plus1));
        REQUIRE(codes.back().address() != 0);
    }
    g_hits = 0;
    // Another thread with a write watchpoint of its own in Dr0, as a debugger would set it.
    // The hooks take the other three.
    caller_thread t {entry<int_fn>(codes[0])};
    set_debug_register(t.native_handle(), 0, reinterpret_cast<std::uintptr_t>(&g_watched), 0xD);

    std::vector<breakpoint_hook<none_policies>> hooks;
    for (std::size_t i = 0; i < 3; ++i) {
        auto h = hardware_hook(at(codes[i], k_add_at), &count_hit);
        REQUIRE(h.has_value());
        hooks.push_back(std::move(*h));
    }
    // This thread has a register left, the other has not.
    auto fourth =
        hardware_hook(at(codes[3], k_add_at), &count_hit, options {.start_disabled = true});
    REQUIRE(fourth.has_value());
    const auto r = fourth->enable();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == errc::not_enough_space);
    CHECK_FALSE(fourth->enabled());
    CHECK(entry<int_fn>(codes[3])(1) == 2);
    CHECK(g_hits == 0);
    // The three that fit work on both threads, and the watchpoint is as it was.
    CHECK(entry<int_fn>(codes[0])(1) == 2);
    CHECK(g_hits == 1);
    CHECK(t.call() == 2);
    CHECK(g_hits == 2);
    const auto regs = debug_registers_of(t.native_handle());
    CHECK(regs[0] == reinterpret_cast<std::uintptr_t>(&g_watched));
    CHECK((regs[4] & 3U) == 1U);
    CHECK(((regs[4] >> 16) & 0xFU) == 0xDU);
    // Gone once the hooks are: the library clears only its own registers.
    hooks.clear();
    const auto after = debug_registers_of(t.native_handle());
    CHECK((after[4] & 0xFCU) == 0);
    CHECK((after[4] & 3U) == 1U);
    CHECK(after[0] == reinterpret_cast<std::uintptr_t>(&g_watched));
    set_debug_register(t.native_handle(), 0, 0, 0);
}

TEST_CASE("a refresh that finds the debug register taken on a new thread arms none",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    // A thread that has the hook, to read which debug register it took from.
    caller_thread before {entry<int_fn>(code)};
    auto          h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const std::uint32_t slot = [&] {
        const auto regs = debug_registers_of(before.native_handle());
        for (std::uint32_t n = 0; n < 4; ++n) {
            if (((regs[4] >> (2 * n)) & 1U) != 0) {
                return n;
            }
        }
        return 4U;
    }();
    REQUIRE(slot < 4);
    // Two threads created after the hook; one has the hook's register in use for a watchpoint
    // of its own. Whichever of them the refresh meets first, neither ends up armed.
    caller_thread a {entry<int_fn>(code)};
    caller_thread b {entry<int_fn>(code)};
    set_debug_register(b.native_handle(), slot, reinterpret_cast<std::uintptr_t>(&g_watched), 0xD);
    const auto r = h->refresh();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == errc::not_enough_space);
    CHECK(a.call() == 2);
    CHECK(b.call() == 2);
    CHECK(g_hits == 0);
    // The threads armed before are as they were.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    set_debug_register(b.native_handle(), slot, 0, 0);
    REQUIRE(h->refresh().has_value());
    CHECK(a.call() == 3);
    CHECK(b.call() == 3);
    CHECK(g_hits == 3);
}

TEST_CASE("a refresh re-arms a thread whose hook register was left enabled at 0",
          "[breakpoint][hardware]") {
    require_hardware();
    const auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    caller_thread before {entry<int_fn>(code)};
    auto          h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const auto     target = reinterpret_cast<std::uintptr_t>(at(code, k_add_at));
    const unsigned slot   = [&] -> unsigned {
        const auto regs = debug_registers_of(before.native_handle());
        for (unsigned n = 0; n < 4; ++n) {
            if (regs.at(n) == target && ((regs.at(4) >> (2 * n)) & 1U) != 0) {
                return n;
            }
        }
        return 4U;
    }();
    REQUIRE(slot < 4);
    // The hook's register enabled at 0 on that thread: nobody's breakpoint, as a torn write of
    // the debug registers can leave it.
    enable_debug_register_at(before.native_handle(), slot, 0);
    const auto torn = debug_registers_of(before.native_handle());
    REQUIRE(torn.at(slot) == 0);
    REQUIRE(((torn.at(4) >> (2 * slot)) & 1U) != 0);
    REQUIRE(h->refresh().has_value());
    CHECK(before.call() == 2);
    CHECK(g_hits == 1);
    CHECK(debug_registers_of(before.native_handle()).at(slot) == target);
}
#    endif

TEST_CASE("a foreign single step reaches a later handler past a hardware hook",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const int before = previous::single_steps.load();

    // A trap flag step. Its Dr6 should have BS set, but Wine 11 reported it without (on a
    // thread whose debug registers another thread had set), so only the absence of
    // breakpoint bits is checked.
    trap_flag_step();
    CHECK(previous::single_steps.load() == before + 1);
    CAPTURE(previous::last_dr6.load());
    CHECK((previous::last_dr6.load() & 0xFU) == 0);

    // A debug register the library does not own, on a thread that also has the hook's.
    int_fn *volatile target = &foreign_dr_target;
    caller_thread t {target};
    REQUIRE(h->refresh().has_value());
    set_debug_register(t.native_handle(), 3, reinterpret_cast<std::uintptr_t>(target), 0);
    CHECK(t.call() == 2);
    CHECK(previous::single_steps.load() == before + 2);
    CHECK((previous::last_dr6.load() & 0xFU) == 8U);
    CHECK(g_hits == 0);

    // Ours still works on both threads and is not passed on.
    CHECK(entry<int_fn>(code)(1) == 2);
    CHECK(g_hits == 1);
    CHECK(previous::single_steps.load() == before + 2);
    set_debug_register(t.native_handle(), 3, 0, 0);
}

TEST_CASE("a foreign single step onto a hooked instruction reaches a later handler",
          "[breakpoint][hardware]") {
    require_hardware();
    // pushf; or [esp/rsp], 0x100; popf; nop. The trap flag popf sets traps after the nop, so
    // the step lands on the first instruction of the k_plus1 that follows, which the hook
    // targets.
#    ifdef SHNG_ARCH_X64
    constexpr std::array<std::uint8_t, 11>
        k_set_trap_flag {0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D, 0x90};
#    else
    constexpr std::array<std::uint8_t, 10>
        k_set_trap_flag {0x9C, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D, 0x90};
#    endif
    constexpr std::size_t                                k_onto_at = k_set_trap_flag.size();
    std::array<std::uint8_t, k_onto_at + k_plus1.size()> bytes {};
    std::ranges::copy(k_set_trap_flag, bytes.begin());
    std::ranges::copy(k_plus1, bytes.begin() + k_onto_at);
    const auto code = test::make_code(bytes);
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + k_onto_at;
    g_hits                      = 0;
    auto h                      = hardware_hook(at(code, k_onto_at), &count_hit);
    REQUIRE(h.has_value());
    const int before = previous::single_steps.load();

    int hits = 0;
    SECTION("on a thread the hook has not reached") {
        caller_thread t {entry<int_fn>(code)};
        CHECK(t.call() == 2);
        // The handler gives the thread the hook's register on the step it passes on, and the
        // hook then takes the instruction the step stopped at.
        hits = 1;
    }
    SECTION("after the hook is disabled") {
        REQUIRE(h->disable().has_value());
        CHECK(entry<int_fn>(code)(1) == 2);
    }
    CAPTURE(previous::last_dr6.load());
    CHECK(previous::single_steps.load() == before + 1);
    CHECK(previous::last_step_address.load() == target);
    CHECK(g_hits == hits);
}

// The system resumes a thread from an exception with the debug registers of the context the
// handlers saw, saved before the hook was armed or disarmed: the handler brings that context in
// line, and takes a hit that is left over all the same.
TEST_CASE("a thread inside a breakpoint callback while a hardware hook is enabled keeps it",
          "[breakpoint][hardware]") {
    require_hardware();
    auto soft_code = test::make_code(k_plus1);
    auto code      = test::make_code(k_plus1);
    REQUIRE(soft_code.address() != 0);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    std::atomic<bool> entered {false};
    std::atomic<bool> release {false};
    // A hardware one as well: Wine sends a context's debug registers back only when they
    // differ from the ones it saw last, and a hit's context is one where they can.
    const auto kind = GENERATE(breakpoint_kind::software, breakpoint_kind::hardware);
    CAPTURE(kind);
    auto soft = breakpoint_hook<none_policies>::create(
        at(soft_code, k_add_at),
        [&](context &) {
            entered.store(true);
            while (!release.load()) {
                std::this_thread::yield();
            }
        },
        {},
        kind);
    REQUIRE(soft.has_value());

    std::atomic<int>  result {0};
    std::atomic<bool> started {false};
    std::atomic<bool> start {false};
    std::thread       t {[&] {
        started.store(true);
        while (!start.load()) {
            std::this_thread::yield();
        }
        static_cast<void>(entry<int_fn>(soft_code)(1));
        result.store(entry<int_fn>(code)(5));
    }};
    // A hardware hook reaches a thread created after it at the next refresh, once the thread
    // runs: one given the register before it starts can lose it.
    while (!started.load()) {
        std::this_thread::yield();
    }
    REQUIRE(soft->refresh().has_value());
    start.store(true);
    while (!entered.load()) {
        std::this_thread::yield();
    }
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    release.store(true);
    t.join();
    CHECK(result.load() == 6);
    CHECK(g_hits == 1);

    // And disabled while an armed thread is in a callback.
    entered.store(false);
    release.store(false);
    std::atomic<bool> go {false};
    started.store(false);
    std::thread u {[&] {
        started.store(true);
        while (!go.load()) {
            std::this_thread::yield();
        }
        static_cast<void>(entry<int_fn>(soft_code)(1));
        result.store(entry<int_fn>(code)(7));
    }};
    while (!started.load()) {
        std::this_thread::yield();
    }
    REQUIRE(soft->refresh().has_value());
    REQUIRE(h->refresh().has_value());
    go.store(true);
    while (!entered.load()) {
        std::this_thread::yield();
    }
    const int steps = previous::single_steps.load();
    REQUIRE(h->disable().has_value());
    release.store(true);
    u.join();
    CHECK(result.load() == 8);
    CHECK(g_hits == 1);
    CHECK(previous::single_steps.load() == steps);
}

// The later handler continues the trap flag step with the debug registers its context was
// saved with, which still have the hook: the thread takes a hit left over from it.
TEST_CASE("a hit left over from a disabled hardware hook runs the instruction unhooked",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    g_hits = 0;
    auto h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const int steps = previous::single_steps.load();
    previous::held.store(false);
    previous::hold.store(true);
    std::atomic<int>  result {0};
    std::atomic<bool> go {false};
    std::thread       t {[&] {
        while (!go.load()) {
            std::this_thread::yield();
        }
        trap_flag_step();
        result.store(entry<int_fn>(code)(1));
    }};
    REQUIRE(h->refresh().has_value());
    go.store(true);
    while (!previous::held.load()) {
        std::this_thread::yield();
    }
    REQUIRE(h->disable().has_value());
    previous::hold.store(false);
    t.join();
    CHECK(result.load() == 2);
    CHECK(g_hits == 0);
    // Only the trap flag step reached it.
    CHECK(previous::single_steps.load() == steps + 1);
}

namespace {
    /// A write to g_watched, for a watchpoint of the test's own.
    SHNG_TEST_NOINLINE auto write_watched(int x) -> int {
        *static_cast<volatile int *>(&g_watched) = x;
        return x + 1;
    }

    /// The debug register `thread`, which has hardware hooks, holds `address` in, or 4.
    auto slot_holding(HANDLE thread, std::uintptr_t address) -> unsigned {
        const auto regs = debug_registers_of(thread);
        for (unsigned n = 0; n < 4; ++n) {
            if (regs.at(n) == address && ((regs[4] >> (2 * n)) & 1U) != 0) {
                return n;
            }
        }
        return 4;
    }
} // namespace

TEST_CASE("a debug register somebody else set in a hook's slot reaches a later handler as set",
          "[breakpoint][hardware]") {
    require_hardware();
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    const std::uintptr_t target = code.address() + k_add_at;
    caller_thread        before {entry<int_fn>(code)};
    auto                 h = hardware_hook(at(code, k_add_at), &count_hit);
    REQUIRE(h.has_value());
    const unsigned slot = slot_holding(before.native_handle(), target);
    REQUIRE(slot < 4);

    // A thread created after the hook, with a write watchpoint of its own in the hook's
    // register. Its hit passes through the library's handler on its way to the later one.
    int_fn *volatile writer = &write_watched;
    caller_thread t {writer};
    set_debug_register(t.native_handle(), slot, reinterpret_cast<std::uintptr_t>(&g_watched), 0xD);
    const int steps = previous::single_steps.load();
    CHECK(t.call() == 2);
    CHECK(previous::single_steps.load() == steps + 1);
    CHECK((previous::last_dr6.load() & (1U << slot)) != 0);
    CHECK(previous::last_dr.at(slot).load() == reinterpret_cast<std::uintptr_t>(&g_watched));
    CHECK(((previous::last_dr7.load() >> (2 * slot)) & 3U) == 1U);
    CHECK(((previous::last_dr7.load() >> (16 + (4 * slot))) & 0xFU) == 0xDU);
    set_debug_register(t.native_handle(), slot, 0, 0);
}

// The disable cannot take the freeze lock, which this thread holds: every thread keeps the
// register. Its hits are still the library's, and the register goes to the next hook.
TEST_CASE("a hardware disable that cannot suspend the threads leaves hits the handler takes",
          "[breakpoint][hardware]") {
    // Allocated first, so that no earlier hook in this process was at these addresses: the
    // slot would remember it.
    auto a_code = test::make_code(k_plus1);
    auto b_code = test::make_code(k_plus1);
    REQUIRE(a_code.address() != 0);
    REQUIRE(b_code.address() != 0);
    require_hardware();
    g_hits = 0;
    caller_thread before {entry<int_fn>(a_code)};
    // Keeps A's register until B is enabled: it calls B only.
    caller_thread idle {entry<int_fn>(b_code)};
    auto a = hardware_hook(at(a_code, k_add_at), &count_hit, options {.lock_timeout_ms = 50});
    REQUIRE(a.has_value());
    CHECK(before.call() == 2);
    CHECK(g_hits == 1);

    shng::detail::freeze_lock_acquire();
    const auto r = a->disable();
    shng::detail::freeze_lock_release();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == errc::thread_freeze_failed);
    CHECK_FALSE(a->enabled());
    CHECK(slot_holding(before.native_handle(), a_code.address() + k_add_at) < 4);

    // Each thread takes its next hit as a left-over one: no callback, nothing passed on.
    const int steps = previous::single_steps.load();
    CHECK(entry<int_fn>(a_code)(1) == 2);
    CHECK(before.call() == 3);
    CHECK(g_hits == 1);
    CHECK(previous::single_steps.load() == steps);

    // The register is free for another hook, also on a thread that still has A in it, and
    // every thread gets B.
    CHECK(slot_holding(idle.native_handle(), a_code.address() + k_add_at) < 4);
    auto b = hardware_hook(at(b_code, k_add_at), &count_hit);
    REQUIRE(b.has_value());
    CHECK(entry<int_fn>(b_code)(1) == 2);
    CHECK(g_hits == 2);
    CHECK(idle.call() == 2);
    CHECK(g_hits == 3);
    a->reset();
    CHECK(entry<int_fn>(a_code)(1) == 2);
    CHECK(g_hits == 3);
    CHECK(previous::single_steps.load() == steps);
}

// The later handler continues a thread with hook A's register after A was disabled and B took
// that register: the hit there is still A's left-over, and the handler gives the thread B.
TEST_CASE("a hit left over from a hook whose register went to another hook is taken",
          "[breakpoint][hardware]") {
    auto a_code = test::make_code(k_plus1);
    auto b_code = test::make_code(k_plus1);
    REQUIRE(a_code.address() != 0);
    REQUIRE(b_code.address() != 0);
    require_hardware();
    int  a_hits = 0;
    int  b_hits = 0;
    auto a      = hardware_hook(at(a_code, k_add_at), [&](context &) { ++a_hits; });
    REQUIRE(a.has_value());
    caller_thread probe {entry<int_fn>(a_code)};
    REQUIRE(a->refresh().has_value());
    const unsigned slot = slot_holding(probe.native_handle(), a_code.address() + k_add_at);
    REQUIRE(slot < 4);

    const int steps = previous::single_steps.load();
    previous::held.store(false);
    previous::hold.store(true);
    std::atomic<int>  a_result {0};
    std::atomic<int>  b_result {0};
    std::atomic<bool> go {false};
    std::thread       t {[&] {
        while (!go.load()) {
            std::this_thread::yield();
        }
        trap_flag_step();
        a_result.store(entry<int_fn>(a_code)(1));
        b_result.store(entry<int_fn>(b_code)(2));
    }};
    REQUIRE(a->refresh().has_value());
    go.store(true);
    while (!previous::held.load()) {
        std::this_thread::yield();
    }
    REQUIRE(a->disable().has_value());
    auto b = hardware_hook(at(b_code, k_add_at), [&](context &) { ++b_hits; });
    REQUIRE(b.has_value());
    CHECK(slot_holding(probe.native_handle(), b_code.address() + k_add_at) == slot);
    previous::hold.store(false);
    t.join();
    CHECK(a_result.load() == 2);
    CHECK(b_result.load() == 3);
    CHECK(a_hits == 0);
    CHECK(b_hits == 1);
    // Only the trap flag step reached it.
    CHECK(previous::single_steps.load() == steps + 1);
}

TEST_CASE("a toggled hardware hook's own trap never reaches a later handler",
          "[breakpoint][hardware]") {
    require_hardware();
    skip_hits_during_freeze_under_wine();
    const int calls = previous::calls.load();
    const int steps = previous::single_steps.load();
    toggle_under_load(breakpoint_kind::hardware, 50);
    CHECK(previous::calls.load() == calls);
    INFO(std::format(
        "last single step flags {:#x} at {:#x}, Dr6 {:#x}, Dr7 {:#x}, Dr0-3 {:#x} {:#x} {:#x} {:#x}",
        previous::last_step_flags.load(),
        previous::last_step_address.load(),
        previous::last_dr6.load(),
        previous::last_dr7.load(),
        previous::last_dr[0].load(),
        previous::last_dr[1].load(),
        previous::last_dr[2].load(),
        previous::last_dr[3].load()));
    CHECK(previous::single_steps.load() == steps);
}
#endif

TEST_CASE("breakpoint hooks free their record and callable box", "[.isolated_bp]") {
    using test::counting_heap;
    REQUIRE(set_heap(counting_heap::make()).has_value());
    const auto outstanding = [] {
        return counting_heap::allocations.load() - counting_heap::deallocations.load();
    };
    auto code = test::make_code(k_plus1);
    REQUIRE(code.address() != 0);
    // The first hook installs the handler, which may keep what it allocates for good.
    {
        auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
        REQUIRE(h.has_value());
    }
    const auto baseline = outstanding();

    int count = 0;
    for (int round = 0; round < 3; ++round) {
        {
            auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at), &count_hit);
            REQUIRE(h.has_value());
            CHECK(outstanding() == baseline + 1);
            CHECK(entry<int_fn>(code)(1) == 2);
        }
        CHECK(outstanding() == baseline);
        {
            auto h = breakpoint_hook<none_policies>::create(at(code, k_add_at),
                                                            [&count](context &) { ++count; });
            REQUIRE(h.has_value());
            CHECK(outstanding() == baseline + 2);
            CHECK(entry<int_fn>(code)(1) == 2);
            h->reset();
            CHECK(outstanding() == baseline);
        }
    }
    CHECK(count == 3);
    CHECK(outstanding() == baseline);
}
