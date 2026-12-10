#pragma once

// ARM32 test helpers shared by the mid-hook and breakpoint-hook tests: machine code in either
// state, and a harness that loads every register the context carries, runs one hooked nop and
// stores them all again.

#include <shng/config.hpp>

#ifdef SHNG_ARCH_ARM32
#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <initializer_list>
#    include <utility>
#    include <vector>

#    include <catch2/catch_test_macros.hpp>

#    include <shng/context.hpp>

#    include "support/code_buffer.hpp"

#    ifdef SHNG_TEST_INTERNALS
#        include "engine/mid_engine.hpp"
#    endif

namespace shng::test::arm32_harness {
    /// The T bit of cpsr.
    inline constexpr std::uint32_t k_t_bit = 0x20;
    /// N, Z, C, V, Q and GE: the cpsr bits other than T that the context carries.
    inline constexpr std::uint32_t k_apsr_flags = 0xF80F'0000U;

    inline constexpr std::uint32_t k_nop_a32 = 0xE320'F000U;
    /// T32 `nop.w`, in the layout u32_at reads it.
    inline constexpr std::uint32_t k_nop_w = 0x8000'F3AFU;

    inline auto u16_at(std::uintptr_t address) -> std::uint16_t {
        std::uint16_t h {};
        std::memcpy(&h, reinterpret_cast<const void *>(address), sizeof(h));
        return h;
    }

    inline auto u32_at(std::uintptr_t address) -> std::uint32_t {
        std::uint32_t w {};
        std::memcpy(&w, reinterpret_cast<const void *>(address), sizeof(w));
        return w;
    }

    inline auto bytes_at(std::uintptr_t address, std::size_t size) -> std::vector<std::uint8_t> {
        const auto *p = reinterpret_cast<const std::uint8_t *>(address);
        return {p, p + size};
    }

    /// Little-endian bytes of A32 words, or with `thumb` of T32 halfwords (a 32-bit T32
    /// instruction is given as its two halfwords, first one first).
    inline auto le(std::initializer_list<std::uint32_t> units, bool thumb)
        -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        for (const std::uint32_t u : units) {
            const std::size_t n = thumb ? 2 : 4;
            for (std::size_t b = 0; b < n; ++b) {
                out.push_back(static_cast<std::uint8_t>(u >> (8 * b)));
            }
        }
        return out;
    }

    /// Machine code in one state, with the offset a hook goes at.
    struct state_code {
        test::code_buffer         buf;
        std::vector<std::uint8_t> bytes;
        bool                      thumb {};
        std::size_t               hook_at {};

        /// The code address of the hooked instruction, bit 0 clear.
        [[nodiscard]] auto hook() const -> std::uintptr_t { return buf.address() + hook_at; }

        /// The hooked instruction as a mid-hook target, with bit 0 set for Thumb.
        [[nodiscard]] auto target() const -> void * {
            return reinterpret_cast<void *>(hook() | (thumb ? 1U : 0U));
        }

        template<class Fn>
        [[nodiscard]] auto as() const -> Fn * {
            return reinterpret_cast<Fn *>(buf.address() | (thumb ? 1U : 0U));
        }
    };

    inline auto make_state_code(std::vector<std::uint8_t> bytes, bool thumb, std::size_t hook_at)
        -> state_code {
        state_code c {.buf     = test::make_code(bytes),
                      .bytes   = std::move(bytes),
                      .thumb   = thumb,
                      .hook_at = hook_at};
        REQUIRE(c.buf.address() != 0);
        return c;
    }

    /// `x + 1`, hooked at the add, with room after it for every patch form (T32: at a 2-mod-4
    /// address, so abs_indirect is the 10-byte form).
    inline auto plus1_code(bool thumb) -> state_code {
        if (thumb) {
            // nop; add.w r0, r0, #1; nop.w; nop.w; bx lr
            return make_state_code(
                le({0xBF00, 0xF100, 0x0001, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0x4770}, true),
                true,
                2);
        }
        // nop; add r0, r0, #1; nop; bx lr
        return make_state_code(le({0xE320'F000, 0xE280'0001, 0xE320'F000, 0xE12F'FF1E}, false),
                               false,
                               4);
    }

    /// `double(double, double)` returning its second argument, hooked at a nop while d0 holds
    /// it.
    inline auto double_code(bool thumb) -> state_code {
        if (thumb) {
            // vmov.f64 d0, d1; nop.w; nop.w; bx lr
            return make_state_code(le({0xEEB0, 0x0B41, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0x4770},
                                      true),
                                   true,
                                   4);
        }
        // vmov.f64 d0, d1; nop; bx lr
        return make_state_code(le({0xEEB0'0B41, 0xE320'F000, 0xE12F'FF1E}, false), false, 4);
    }

    /// `mov r0, #7; bx lr`, a redirect destination in the given state.
    inline auto ret7_code(bool thumb) -> state_code {
        if (thumb) {
            // movs r0, #7; bx lr
            return make_state_code(le({0x2007, 0x4770}, true), true, 0);
        }
        return make_state_code(le({0xE3A0'0007, 0xE12F'FF1E}, false), false, 0);
    }

#    ifdef SHNG_TEST_INTERNALS
    /// Restores the CPU's D register count for stubs built after the scope ends.
    struct forced_d16 {
        forced_d16() { detail::arm32::force_vfp_d16(true); }
        forced_d16(const forced_d16 &)                     = delete;
        auto operator=(const forced_d16 &) -> forced_d16 & = delete;
        forced_d16(forced_d16 &&)                          = delete;
        auto operator=(forced_d16 &&) -> forced_d16 &      = delete;
        ~forced_d16() { detail::arm32::force_vfp_d16(false); }
    };
#    endif

    /// Register state the round-trip harness loads before the hooked instruction (`in`) or
    /// stores after it (`out`). `r[13]` is only stored: sp at the hooked instruction. `r[15]`
    /// is unused. `d32` tells the harness to load and store d16-d31 too.
    struct reg_image {
        std::array<std::uint32_t, 16> r;
        std::uint32_t                 apsr;
        std::uint32_t                 fpscr;
        std::uint32_t                 d32;
        std::uint32_t                 pad;
        std::array<std::uint64_t, 32> d;
    };
    static_assert(offsetof(reg_image, apsr) == 64);
    static_assert(offsetof(reg_image, fpscr) == 68);
    static_assert(offsetof(reg_image, d32) == 72);
    static_assert(offsetof(reg_image, d) == 80);

    /// `void harness(const reg_image *in, reg_image *out)`: saves the callee-saved state, loads
    /// d0-d31 (d16-d31 only with `in->d32`), fpscr, the APSR flags, lr and r0-r12 from `in`,
    /// runs a nop (T32: `nop.w`) at hook_at, stores every register and sp to `out` (d16-d31
    /// only with `out->d32`) and returns. Assembled with llvm-mc --triple=armv7a-linux-gnueabihf
    /// (thumbv7a for T32) -mattr=+vfp3. Nothing between the loads and the stores changes the flags
    /// or fpscr.
    inline auto harness_code(bool thumb) -> state_code {
        if (thumb) {
            return make_state_code(le({0xE92D, 0x4FF2, // push.w {r1, r4-r11, lr}
                                       0xED2D, 0x8B10, // vpush {d8-d15}
                                       0xEEF1, 0x2A10, // vmrs r2, fpscr
                                       0xB40C,         // push {r2, r3}
                                       0xF100, 0x0250, // add.w r2, r0, #80
                                       0xECB2, 0x0B20, // vldmia r2!, {d0-d15}
                                       0x6C83,         // ldr r3, [r0, #72]
                                       0x2B00,         // cmp r3, #0
                                       0xBF18,         // it ne
                                       0xECD2, 0x0B20, // vldmiane r2, {d16-d31}
                                       0x6C42,         // ldr r2, [r0, #68]
                                       0xEEE1, 0x2A10, // vmsr fpscr, r2
                                       0x6C02,         // ldr r2, [r0, #64]
                                       0xF382, 0x8C00, // msr APSR_nzcvqg, r2
                                       0xF8D0, 0xE038, // ldr.w lr, [r0, #56]
                                       0xE890, 0x1FFF, // ldm.w r0, {r0-r12}
                                       0xF3AF, 0x8000, // nop.w (hooked, at 0x34)
                                       0xF84D, 0x0D08, // str r0, [sp, #-8]!
                                       0x9814,         // ldr r0, [sp, #80] (out)
                                       0xF8C0, 0xE038, // str.w lr, [r0, #56]
                                       0xF100, 0x0004, // add.w r0, r0, #4
                                       0xE880, 0x1FFE, // stm.w r0, {r1-r12}
                                       0xF1A0, 0x0004, // sub.w r0, r0, #4
                                       0xF85D, 0x1B08, // ldr r1, [sp], #8
                                       0x6001,         // str r1, [r0]
                                       0xF8C0, 0xD034, // str.w sp, [r0, #52]
                                       0xF3EF, 0x8100, // mrs r1, apsr
                                       0x6401,         // str r1, [r0, #64]
                                       0xEEF1, 0x1A10, // vmrs r1, fpscr
                                       0x6441,         // str r1, [r0, #68]
                                       0xF100, 0x0250, // add.w r2, r0, #80
                                       0xECA2, 0x0B20, // vstmia r2!, {d0-d15}
                                       0x6C83,         // ldr r3, [r0, #72]
                                       0x2B00,         // cmp r3, #0
                                       0xBF18,         // it ne
                                       0xECC2, 0x0B20, // vstmiane r2, {d16-d31}
                                       0xBC0C,         // pop {r2, r3}
                                       0xEEE1, 0x2A10, // vmsr fpscr, r2
                                       0xECBD, 0x8B10, // vpop {d8-d15}
                                       0xE8BD, 0x8FF2},
                                      true), // pop.w {r1, r4-r11, pc}
                                   true,
                                   0x34);
        }
        return make_state_code(le({0xE92D'4FF2,  // push {r1, r4-r11, lr}
                                   0xED2D'8B10,  // vpush {d8-d15}
                                   0xEEF1'2A10,  // vmrs r2, fpscr
                                   0xE92D'000C,  // push {r2, r3}
                                   0xE280'2050,  // add r2, r0, #80
                                   0xECB2'0B20,  // vldmia r2!, {d0-d15}
                                   0xE590'3048,  // ldr r3, [r0, #72]
                                   0xE353'0000,  // cmp r3, #0
                                   0x1CD2'0B20,  // vldmiane r2, {d16-d31}
                                   0xE590'2044,  // ldr r2, [r0, #68]
                                   0xEEE1'2A10,  // vmsr fpscr, r2
                                   0xE590'2040,  // ldr r2, [r0, #64]
                                   0xE12C'F002,  // msr APSR_nzcvqg, r2
                                   0xE590'E038,  // ldr lr, [r0, #56]
                                   0xE890'1FFF,  // ldm r0, {r0-r12}
                                   0xE320'F000,  // nop (hooked, at 0x3c)
                                   0xE52D'0008,  // str r0, [sp, #-8]!
                                   0xE59D'0050,  // ldr r0, [sp, #80] (out)
                                   0xE580'E038,  // str lr, [r0, #56]
                                   0xE280'0004,  // add r0, r0, #4
                                   0xE880'1FFE,  // stm r0, {r1-r12}
                                   0xE240'0004,  // sub r0, r0, #4
                                   0xE49D'1008,  // ldr r1, [sp], #8
                                   0xE580'1000,  // str r1, [r0]
                                   0xE580'D034,  // str sp, [r0, #52]
                                   0xE10F'1000,  // mrs r1, apsr
                                   0xE580'1040,  // str r1, [r0, #64]
                                   0xEEF1'1A10,  // vmrs r1, fpscr
                                   0xE580'1044,  // str r1, [r0, #68]
                                   0xE280'2050,  // add r2, r0, #80
                                   0xECA2'0B20,  // vstmia r2!, {d0-d15}
                                   0xE590'3048,  // ldr r3, [r0, #72]
                                   0xE353'0000,  // cmp r3, #0
                                   0x1CC2'0B20,  // vstmiane r2, {d16-d31}
                                   0xE8BD'000C,  // pop {r2, r3}
                                   0xEEE1'2A10,  // vmsr fpscr, r2
                                   0xECBD'8B10,  // vpop {d8-d15}
                                   0xE8BD'8FF2}, // pop {r1, r4-r11, pc}
                                  false),
                               false,
                               0x3C);
    }

    inline auto reg_at(context &ctx, std::size_t n) -> std::uint32_t * {
        // r0..r15 are consecutive 4-byte fields; test_arm32_stubs.cpp checks the layout.
        return reinterpret_cast<std::uint32_t *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                                 offsetof(context, r0) + (n * 4));
    }

    inline auto dreg_at(context &ctx, std::size_t n) -> arm32::dreg * {
        return reinterpret_cast<arm32::dreg *>(reinterpret_cast<std::uint8_t *>(&ctx) +
                                               offsetof(context, d0) + (n * 8));
    }

    /// r0-r12 and lr: the core registers the harness loads.
    inline constexpr auto loaded(std::size_t n) -> bool {
        return n <= 12 || n == 14;
    }

#    ifdef SHNG_TEST_INTERNALS
    /// Checks the context against `in`, then overwrites every loaded register, d0-d31, the
    /// flags and fpscr with `want`, and sp with garbage, which the stub must ignore.
    struct round_trip {
        static inline reg_image in {};
        static inline reg_image want {};
        static inline int       mismatches {};
        /// Field of the first mismatch: r0-r15 as 0-15, d0-d31 as 16-47, then the flags, the
        /// other cpsr bits, the T bit, fpscr and the aliases as 48-52; -1 if none.
        static inline int first_mismatch {-1};
        /// The state the target is in.
        static inline bool thumb {};
        /// Whether the stub saves d16-d31; when it does not they must read as zero.
        static inline bool          stub_d32 {};
        static inline std::uint32_t seen_sp {};
        static inline std::uint32_t seen_pc {};
        static inline std::uint32_t seen_fpscr {};
        /// Assigned to ctx.pc when nonzero.
        static inline std::uint32_t redirect {};
        /// The bits of fpscr the context carries in; the rest are not compared. All of them
        /// unless a test that knows its kernel loses some says otherwise after reset().
        static inline std::uint32_t fpscr_in_mask {~std::uint32_t {0}};

        static void mismatch(int field) {
            if (mismatches++ == 0) {
                first_mismatch = field;
            }
        }

        // d16-d31 are call-clobbered, and with NEON (FreeBSD's armv7 default) an optimized
        // build copies through q8-q15, so the forced-D16 test could not tell the stub's work from
        // the callback's own. Compiled for 16 D registers, the callback leaves them alone.
#        ifdef __clang__
        [[gnu::target("no-neon,no-d32")]]
#        else
        [[gnu::target("fpu=vfpv3-d16")]]
#        endif
        static void callback(context &ctx) {
            for (std::size_t n = 0; n < 16; ++n) {
                if (loaded(n) && *reg_at(ctx, n) != in.r.at(n)) {
                    mismatch(static_cast<int>(n));
                }
            }
            for (std::size_t n = 0; n < 32; ++n) {
                const std::uint64_t expected = n < 16 || stub_d32 ? in.d.at(n) : 0;
                if (dreg_at(ctx, n)->u64 != expected) {
                    mismatch(16 + static_cast<int>(n));
                }
            }
            if ((ctx.cpsr & k_apsr_flags) != (in.apsr & k_apsr_flags)) {
                mismatch(48);
            }
            if ((ctx.cpsr & ~(k_apsr_flags | k_t_bit)) != 0) {
                mismatch(49);
            }
            if (((ctx.cpsr & k_t_bit) != 0) != thumb) {
                mismatch(50);
            }
            if ((ctx.fpscr & fpscr_in_mask) != (in.fpscr & fpscr_in_mask)) {
                mismatch(51);
            }
            if (ctx.ip != ctx.r12 || ctx.sp != ctx.r13 || ctx.lr != ctx.r14 || ctx.pc != ctx.r15) {
                mismatch(52);
            }
            seen_sp    = ctx.sp;
            seen_pc    = ctx.pc;
            seen_fpscr = ctx.fpscr;

            for (std::size_t n = 0; n < 16; ++n) {
                if (loaded(n)) {
                    *reg_at(ctx, n) = want.r.at(n);
                }
            }
            ctx.sp = 0xDEAD'BEEFU;
            for (std::size_t n = 0; n < 32; ++n) {
                dreg_at(ctx, n)->u64 = want.d.at(n);
            }
            ctx.cpsr  = (want.apsr & k_apsr_flags) | (ctx.cpsr & k_t_bit);
            ctx.fpscr = want.fpscr;
            if (redirect != 0) {
                ctx.pc = redirect;
            }
        }

        static void reset(std::uint32_t to, bool target_thumb, bool d32) {
            for (std::size_t n = 0; n < 16; ++n) {
                in.r.at(n)   = 0xA5A5'0000U | static_cast<std::uint32_t>((n << 8) | n);
                want.r.at(n) = ~in.r.at(n);
            }
            for (std::size_t n = 0; n < 32; ++n) {
                in.d.at(n)   = 0x0101'0101'0101'0101ULL * (n + 1);
                want.d.at(n) = ~in.d.at(n);
            }
            // N, C, Q and GE 0101 in; Z, V and GE 1010 out.
            in.apsr   = 0xA805'0000U;
            want.apsr = 0x500A'0000U;
            // N and C, DN and IXC in; Z and V, FZ, round towards plus infinity, DZC and IOC
            // out.
            in.fpscr       = 0xA200'0010U;
            want.fpscr     = 0x5140'0003U;
            in.d32         = detail::arm32::vfp_d32() ? 1U : 0U;
            mismatches     = 0;
            first_mismatch = -1;
            thumb          = target_thumb;
            stub_d32       = d32;
            seen_sp        = 0;
            seen_pc        = 0;
            seen_fpscr     = 0;
            redirect       = to;
            fpscr_in_mask  = ~std::uint32_t {0};
        }
    };

    /// Runs the harness on round_trip::in, storing d16-d31 too when it loads them.
    inline auto run_harness(const state_code &c) -> reg_image {
        using fn = void(const reg_image *, reg_image *);
        reg_image out {};
        out.d32 = round_trip::in.d32;
        c.as<fn>()(&round_trip::in, &out);
        return out;
    }
#    endif
} // namespace shng::test::arm32_harness
#endif
