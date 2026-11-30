# Mid-hook stub, RV64 LP64D (RV64GC). One stub serves Linux and FreeBSD.
#
# Builds a shng::rv64::context on the stack, calls callback(context &, user) and resumes. The
# stub is copied to arbitrary memory, so it must stay position independent. Linker relaxation is
# off, which lets the assembler resolve every pc-relative reference below itself, leaving the
# object without relocations. Patched in place at install time: the 64-bit literals 0x1111..
# (callback), 0x2222.. (user) and 0x3333.. (resume address, the relocated original
# instructions), and the 0x44444444 word, which becomes `JAL x0, resume`.
#
# Frame: the psABI has no red zone, so the context goes directly below the entry sp (E). The
# psABI keeps sp 16-aligned throughout a function, and the context size is a multiple of 16, so
# the callback is entered with an aligned sp. Resume rules:
#   - ctx.pc unchanged: every register is restored from the context, t1 and t2 included, and
#     the patched `JAL x0` continues at the trampoline, so nothing is clobbered.
#   - ctx.pc changed: every register except t1 is restored, then `JALR x0, 0(t1)` continues at
#     ctx.pc, so t1 holds ctx.pc there.
# ctx.sp (x2) is E and is never restored from; ctx.x0 is stored as 0 and never loaded. gp
# and tp are saved and restored like the other registers; the stub itself never writes them.
# t1 and t2 are the only scratch registers, and only once the context holds their values.

    .text
    .option norelax

# context field offsets. tools/gen_stubs.py copies every CTX_* value into mid_stubs.inc and the
# tests check them against offsetof on the C++ type.
    .set CTX_X0, 0
    .set CTX_PC, 256
    .set CTX_F0, 264
    .set CTX_FCSR, 520
    .set CTX_SIZE, 528

    .if CTX_PC != CTX_X0 + 32 * 8 || CTX_F0 != CTX_PC + 8 || CTX_FCSR != CTX_F0 + 32 * 8
    .error "x0..x31, pc, f0..f31 and fcsr must be consecutive"
    .endif
    .if CTX_SIZE != CTX_FCSR + 8 || CTX_SIZE % 16 != 0
    .error "fcsr must end the context, whose size keeps sp 16-aligned"
    .endif

    addi sp, sp, -CTX_SIZE
    sd x1, CTX_X0 + 1 * 8(sp)
    sd x3, CTX_X0 + 3 * 8(sp)
    sd x4, CTX_X0 + 4 * 8(sp)
    sd x5, CTX_X0 + 5 * 8(sp)
    sd x6, CTX_X0 + 6 * 8(sp)
    sd x7, CTX_X0 + 7 * 8(sp)
    sd x8, CTX_X0 + 8 * 8(sp)
    sd x9, CTX_X0 + 9 * 8(sp)
    sd x10, CTX_X0 + 10 * 8(sp)
    sd x11, CTX_X0 + 11 * 8(sp)
    sd x12, CTX_X0 + 12 * 8(sp)
    sd x13, CTX_X0 + 13 * 8(sp)
    sd x14, CTX_X0 + 14 * 8(sp)
    sd x15, CTX_X0 + 15 * 8(sp)
    sd x16, CTX_X0 + 16 * 8(sp)
    sd x17, CTX_X0 + 17 * 8(sp)
    sd x18, CTX_X0 + 18 * 8(sp)
    sd x19, CTX_X0 + 19 * 8(sp)
    sd x20, CTX_X0 + 20 * 8(sp)
    sd x21, CTX_X0 + 21 * 8(sp)
    sd x22, CTX_X0 + 22 * 8(sp)
    sd x23, CTX_X0 + 23 * 8(sp)
    sd x24, CTX_X0 + 24 * 8(sp)
    sd x25, CTX_X0 + 25 * 8(sp)
    sd x26, CTX_X0 + 26 * 8(sp)
    sd x27, CTX_X0 + 27 * 8(sp)
    sd x28, CTX_X0 + 28 * 8(sp)
    sd x29, CTX_X0 + 29 * 8(sp)
    sd x30, CTX_X0 + 30 * 8(sp)
    sd x31, CTX_X0 + 31 * 8(sp)
    # Every GPR but sp is saved, so t1 and t2 are free from here on.
    sd x0, CTX_X0 + 0 * 8(sp)
    addi t1, sp, CTX_SIZE
    sd t1, CTX_X0 + 2 * 8(sp)
    ld t1, .Lresume
    sd t1, CTX_PC(sp)
    # fsd and fld raise no floating-point flags, so fcsr is exactly as the hooked code left it.
    frcsr t1
    sd t1, CTX_FCSR(sp)
    fsd f0, CTX_F0 + 0 * 8(sp)
    fsd f1, CTX_F0 + 1 * 8(sp)
    fsd f2, CTX_F0 + 2 * 8(sp)
    fsd f3, CTX_F0 + 3 * 8(sp)
    fsd f4, CTX_F0 + 4 * 8(sp)
    fsd f5, CTX_F0 + 5 * 8(sp)
    fsd f6, CTX_F0 + 6 * 8(sp)
    fsd f7, CTX_F0 + 7 * 8(sp)
    fsd f8, CTX_F0 + 8 * 8(sp)
    fsd f9, CTX_F0 + 9 * 8(sp)
    fsd f10, CTX_F0 + 10 * 8(sp)
    fsd f11, CTX_F0 + 11 * 8(sp)
    fsd f12, CTX_F0 + 12 * 8(sp)
    fsd f13, CTX_F0 + 13 * 8(sp)
    fsd f14, CTX_F0 + 14 * 8(sp)
    fsd f15, CTX_F0 + 15 * 8(sp)
    fsd f16, CTX_F0 + 16 * 8(sp)
    fsd f17, CTX_F0 + 17 * 8(sp)
    fsd f18, CTX_F0 + 18 * 8(sp)
    fsd f19, CTX_F0 + 19 * 8(sp)
    fsd f20, CTX_F0 + 20 * 8(sp)
    fsd f21, CTX_F0 + 21 * 8(sp)
    fsd f22, CTX_F0 + 22 * 8(sp)
    fsd f23, CTX_F0 + 23 * 8(sp)
    fsd f24, CTX_F0 + 24 * 8(sp)
    fsd f25, CTX_F0 + 25 * 8(sp)
    fsd f26, CTX_F0 + 26 * 8(sp)
    fsd f27, CTX_F0 + 27 * 8(sp)
    fsd f28, CTX_F0 + 28 * 8(sp)
    fsd f29, CTX_F0 + 29 * 8(sp)
    fsd f30, CTX_F0 + 30 * 8(sp)
    fsd f31, CTX_F0 + 31 * 8(sp)

    mv a0, sp
    ld a1, .Luser
    ld t1, .Lcallback
    jalr ra, 0(t1)

    # sp is callee-saved, so it still points at the context. Restoring fcsr discards whatever
    # flags the callback raised.
    ld t1, CTX_FCSR(sp)
    fscsr t1
    fld f0, CTX_F0 + 0 * 8(sp)
    fld f1, CTX_F0 + 1 * 8(sp)
    fld f2, CTX_F0 + 2 * 8(sp)
    fld f3, CTX_F0 + 3 * 8(sp)
    fld f4, CTX_F0 + 4 * 8(sp)
    fld f5, CTX_F0 + 5 * 8(sp)
    fld f6, CTX_F0 + 6 * 8(sp)
    fld f7, CTX_F0 + 7 * 8(sp)
    fld f8, CTX_F0 + 8 * 8(sp)
    fld f9, CTX_F0 + 9 * 8(sp)
    fld f10, CTX_F0 + 10 * 8(sp)
    fld f11, CTX_F0 + 11 * 8(sp)
    fld f12, CTX_F0 + 12 * 8(sp)
    fld f13, CTX_F0 + 13 * 8(sp)
    fld f14, CTX_F0 + 14 * 8(sp)
    fld f15, CTX_F0 + 15 * 8(sp)
    fld f16, CTX_F0 + 16 * 8(sp)
    fld f17, CTX_F0 + 17 * 8(sp)
    fld f18, CTX_F0 + 18 * 8(sp)
    fld f19, CTX_F0 + 19 * 8(sp)
    fld f20, CTX_F0 + 20 * 8(sp)
    fld f21, CTX_F0 + 21 * 8(sp)
    fld f22, CTX_F0 + 22 * 8(sp)
    fld f23, CTX_F0 + 23 * 8(sp)
    fld f24, CTX_F0 + 24 * 8(sp)
    fld f25, CTX_F0 + 25 * 8(sp)
    fld f26, CTX_F0 + 26 * 8(sp)
    fld f27, CTX_F0 + 27 * 8(sp)
    fld f28, CTX_F0 + 28 * 8(sp)
    fld f29, CTX_F0 + 29 * 8(sp)
    fld f30, CTX_F0 + 30 * 8(sp)
    fld f31, CTX_F0 + 31 * 8(sp)
    ld x1, CTX_X0 + 1 * 8(sp)
    ld x3, CTX_X0 + 3 * 8(sp)
    ld x4, CTX_X0 + 4 * 8(sp)
    ld x5, CTX_X0 + 5 * 8(sp)
    ld x8, CTX_X0 + 8 * 8(sp)
    ld x9, CTX_X0 + 9 * 8(sp)
    ld x10, CTX_X0 + 10 * 8(sp)
    ld x11, CTX_X0 + 11 * 8(sp)
    ld x12, CTX_X0 + 12 * 8(sp)
    ld x13, CTX_X0 + 13 * 8(sp)
    ld x14, CTX_X0 + 14 * 8(sp)
    ld x15, CTX_X0 + 15 * 8(sp)
    ld x16, CTX_X0 + 16 * 8(sp)
    ld x17, CTX_X0 + 17 * 8(sp)
    ld x18, CTX_X0 + 18 * 8(sp)
    ld x19, CTX_X0 + 19 * 8(sp)
    ld x20, CTX_X0 + 20 * 8(sp)
    ld x21, CTX_X0 + 21 * 8(sp)
    ld x22, CTX_X0 + 22 * 8(sp)
    ld x23, CTX_X0 + 23 * 8(sp)
    ld x24, CTX_X0 + 24 * 8(sp)
    ld x25, CTX_X0 + 25 * 8(sp)
    ld x26, CTX_X0 + 26 * 8(sp)
    ld x27, CTX_X0 + 27 * 8(sp)
    ld x28, CTX_X0 + 28 * 8(sp)
    ld x29, CTX_X0 + 29 * 8(sp)
    ld x30, CTX_X0 + 30 * 8(sp)
    ld x31, CTX_X0 + 31 * 8(sp)

    # Only t1 and t2 are left. RISC-V branches compare registers directly, so the test below
    # changes nothing else.
    ld t1, CTX_PC(sp)
    ld t2, .Lresume
    bne t1, t2, .Lredirected
    ld t1, CTX_X0 + 6 * 8(sp)
    ld t2, CTX_X0 + 7 * 8(sp)
    addi sp, sp, CTX_SIZE
    # Patched to `JAL x0, resume`.
    .4byte 0x44444444

.Lredirected:
    # t1 holds ctx.pc.
    ld t2, CTX_X0 + 7 * 8(sp)
    addi sp, sp, CTX_SIZE
    jr t1

    .p2align 3
.Lcallback:
    .quad 0x1111111111111111
.Luser:
    .quad 0x2222222222222222
.Lresume:
    .quad 0x3333333333333333
