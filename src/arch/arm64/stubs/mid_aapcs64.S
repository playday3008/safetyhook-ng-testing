# Mid-hook stub, AAPCS64. One stub serves Linux and Windows ARM64.
#
# Builds a shng::arm64::context on the stack, calls callback(context &, user) and resumes. The
# stub is copied to arbitrary memory, so it must stay position independent. Patched in place at
# install time: the 64-bit literals 0x1111.. (callback), 0x2222.. (user) and 0x3333.. (resume
# address, the relocated original instructions), and the `udf #0x4444` word, which becomes a
# direct `B resume`.
#
# Frame: AAPCS64 has no red zone, so the context goes directly below the entry sp (E). E is
# 16-aligned, as AAPCS64 requires of sp whenever it is used as a base register, and the context
# size is a multiple of 16, so the callback is entered with an aligned sp. Resume rules:
#   - ctx.pc unchanged: every register is restored from the context, x16 and x17 included, and
#     the patched `B` continues at the trampoline, so nothing is clobbered.
#   - ctx.pc changed: every register except x16 is restored, then `BR x16` continues at
#     ctx.pc, so x16 holds ctx.pc there.
# ctx.sp is E and is never restored from. x18 (the TEB pointer on Windows) is saved and restored
# like the other registers; the stub itself never writes it. x16 and x17 are the only scratch
# registers, and only once the context holds their values.

    .text

# context field offsets. tools/gen_stubs.py copies every CTX_* value into mid_stubs.inc and the
# tests check them against offsetof on the C++ type.
    .set CTX_X0, 0
    .set CTX_X16, 128
    .set CTX_X17, 136
    .set CTX_X29, 232
    .set CTX_X30, 240
    .set CTX_SP, 248
    .set CTX_PC, 256
    .set CTX_NZCV, 264
    .set CTX_FPSR, 272
    .set CTX_FPCR, 280
    .set CTX_Q0, 288
    .set CTX_SIZE, 800

# The paired stores and loads below rely on these neighbours.
    .if CTX_X16 != CTX_X0 + 16 * 8 || CTX_X17 != CTX_X16 + 8 || CTX_X29 != CTX_X0 + 29 * 8
    .error "x0..x30 must be consecutive"
    .endif
    .if CTX_X30 != CTX_X29 + 8 || CTX_SP != CTX_X30 + 8
    .error "x30 and sp must follow x29"
    .endif
    .if CTX_PC != CTX_SP + 8 || CTX_NZCV != CTX_PC + 8 || CTX_FPSR != CTX_NZCV + 8 || CTX_FPCR != CTX_FPSR + 8
    .error "pc, nzcv, fpsr and fpcr must follow sp"
    .endif
    .if CTX_Q0 != CTX_FPCR + 8 || CTX_Q0 % 16 != 0 || CTX_SIZE != CTX_Q0 + 32 * 16 || CTX_SIZE % 16 != 0
    .error "q0..q31 must end the 16-aligned context"
    .endif

    # BTI j, as a hint so no BTI-aware assembler mode is needed.
    hint #36
    sub sp, sp, #CTX_SIZE
    stp x0, x1, [sp, #CTX_X0 + 0]
    stp x2, x3, [sp, #CTX_X0 + 16]
    stp x4, x5, [sp, #CTX_X0 + 32]
    stp x6, x7, [sp, #CTX_X0 + 48]
    stp x8, x9, [sp, #CTX_X0 + 64]
    stp x10, x11, [sp, #CTX_X0 + 80]
    stp x12, x13, [sp, #CTX_X0 + 96]
    stp x14, x15, [sp, #CTX_X0 + 112]
    stp x16, x17, [sp, #CTX_X0 + 128]
    stp x18, x19, [sp, #CTX_X0 + 144]
    stp x20, x21, [sp, #CTX_X0 + 160]
    stp x22, x23, [sp, #CTX_X0 + 176]
    stp x24, x25, [sp, #CTX_X0 + 192]
    stp x26, x27, [sp, #CTX_X0 + 208]
    stp x28, x29, [sp, #CTX_X0 + 224]
    # x0..x29 are saved, so x16 and x17 are free from here on.
    add x16, sp, #CTX_SIZE
    stp x30, x16, [sp, #CTX_X30]
    mrs x16, nzcv
    ldr x17, .Lresume
    stp x17, x16, [sp, #CTX_PC]
    mrs x16, fpsr
    mrs x17, fpcr
    stp x16, x17, [sp, #CTX_FPSR]
    stp q0, q1, [sp, #CTX_Q0 + 0]
    stp q2, q3, [sp, #CTX_Q0 + 32]
    stp q4, q5, [sp, #CTX_Q0 + 64]
    stp q6, q7, [sp, #CTX_Q0 + 96]
    stp q8, q9, [sp, #CTX_Q0 + 128]
    stp q10, q11, [sp, #CTX_Q0 + 160]
    stp q12, q13, [sp, #CTX_Q0 + 192]
    stp q14, q15, [sp, #CTX_Q0 + 224]
    stp q16, q17, [sp, #CTX_Q0 + 256]
    stp q18, q19, [sp, #CTX_Q0 + 288]
    stp q20, q21, [sp, #CTX_Q0 + 320]
    stp q22, q23, [sp, #CTX_Q0 + 352]
    stp q24, q25, [sp, #CTX_Q0 + 384]
    stp q26, q27, [sp, #CTX_Q0 + 416]
    stp q28, q29, [sp, #CTX_Q0 + 448]
    stp q30, q31, [sp, #CTX_Q0 + 480]

    mov x0, sp
    ldr x1, .Luser
    ldr x16, .Lcallback
    blr x16

    # sp is callee-saved, so it still points at the context.
    ldp q0, q1, [sp, #CTX_Q0 + 0]
    ldp q2, q3, [sp, #CTX_Q0 + 32]
    ldp q4, q5, [sp, #CTX_Q0 + 64]
    ldp q6, q7, [sp, #CTX_Q0 + 96]
    ldp q8, q9, [sp, #CTX_Q0 + 128]
    ldp q10, q11, [sp, #CTX_Q0 + 160]
    ldp q12, q13, [sp, #CTX_Q0 + 192]
    ldp q14, q15, [sp, #CTX_Q0 + 224]
    ldp q16, q17, [sp, #CTX_Q0 + 256]
    ldp q18, q19, [sp, #CTX_Q0 + 288]
    ldp q20, q21, [sp, #CTX_Q0 + 320]
    ldp q22, q23, [sp, #CTX_Q0 + 352]
    ldp q24, q25, [sp, #CTX_Q0 + 384]
    ldp q26, q27, [sp, #CTX_Q0 + 416]
    ldp q28, q29, [sp, #CTX_Q0 + 448]
    ldp q30, q31, [sp, #CTX_Q0 + 480]
    ldp x16, x17, [sp, #CTX_FPSR]
    msr fpsr, x16
    msr fpcr, x17
    ldp x0, x1, [sp, #CTX_X0 + 0]
    ldp x2, x3, [sp, #CTX_X0 + 16]
    ldp x4, x5, [sp, #CTX_X0 + 32]
    ldp x6, x7, [sp, #CTX_X0 + 48]
    ldp x8, x9, [sp, #CTX_X0 + 64]
    ldp x10, x11, [sp, #CTX_X0 + 80]
    ldp x12, x13, [sp, #CTX_X0 + 96]
    ldp x14, x15, [sp, #CTX_X0 + 112]
    ldp x18, x19, [sp, #CTX_X0 + 144]
    ldp x20, x21, [sp, #CTX_X0 + 160]
    ldp x22, x23, [sp, #CTX_X0 + 176]
    ldp x24, x25, [sp, #CTX_X0 + 192]
    ldp x26, x27, [sp, #CTX_X0 + 208]
    ldp x28, x29, [sp, #CTX_X0 + 224]
    ldr x30, [sp, #CTX_X30]

    # Only x16, x17 and the flags are left; the comparison clobbers the flags, so each path
    # restores them after it.
    ldr x16, [sp, #CTX_PC]
    ldr x17, .Lresume
    cmp x16, x17
    b.ne .Lredirected
    ldr x16, [sp, #CTX_NZCV]
    msr nzcv, x16
    ldp x16, x17, [sp, #CTX_X16]
    add sp, sp, #CTX_SIZE
    # Patched to `B resume`.
    udf #0x4444

.Lredirected:
    # x16 holds ctx.pc.
    ldr x17, [sp, #CTX_NZCV]
    msr nzcv, x17
    ldr x17, [sp, #CTX_X17]
    add sp, sp, #CTX_SIZE
    br x16

    .p2align 3
.Lcallback:
    .quad 0x1111111111111111
.Luser:
    .quad 0x2222222222222222
.Lresume:
    .quad 0x3333333333333333
