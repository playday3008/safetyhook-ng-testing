# Mid-hook stub, ARM32 EABI hard-float (ARMv7-A, VFPv3). One stub serves Linux and FreeBSD.
#
# Builds a shng::arm32::context on the stack, calls callback(context &, user) and resumes. The
# stub is copied to arbitrary memory, so it must stay position independent. Patched in place at
# install time: the words 0x11111111 (callback), 0x22222222 (user), 0x33333333 (resume address,
# the relocated original instructions, bit 0 clear) and 0x44444444 (nonzero when the CPU has 32
# D registers).
#
# Entries. The stub itself is A32 code. An A32 target's patch lands at offset 0. A Thumb
# target's patch lands, in Thumb state, on the Thumb entry: a 4-aligned T16 `BX pc`, which
# branches to Align(pc, 4) = its own address + 4 and, as bit 0 of that value is clear, switches
# to A32 there, reading and writing no general register. Each entry then pushes r0..r3 and puts
# the T bit of the state it came from (0 or 0x20) in r3, so the context records it in cpsr.
#
# Frame: AAPCS has no red zone and keeps sp only 4-aligned inside a function, so with the entry
# sp E the entry pushes r0..r3 to [E - 16, E), and the frame goes at the 8-aligned address A
# below that, so the callback is entered with sp 8-aligned:
#   [A, A + CTX_SIZE)             the context
#   [A + FRAME_RESUME_SP]         E - 4, which sp is loaded with just before the resume
#   [E - 4]                       after the callback: the resume address with the T bit in bit 0
# ctx.sp is E and is never restored from.
#
# Resume: every register is restored from the context, sp is loaded with E - 4, and
# `ldr pc, [sp], #4` (POP {pc}) loads ctx.pc, with bit 0 set when ctx.cpsr has the T bit, and
# leaves sp at E. A load of pc interworks on ARMv7, so the same instruction resumes in either
# state, whether or not the callback changed ctx.pc, and nothing is clobbered. The flags are
# restored with `msr APSR_nzcvqg`, which writes N, Z, C, V, Q and GE and nothing else.
#
# d16..d31 exist only on a CPU with 32 D registers (VFPv3-D32, or NEON). With the D32 word clear
# they are neither saved nor restored, and their context slots are zeroed. The assembler is told
# the FPU is VFPv3 (D32) so the instructions that touch them assemble; they run only behind the
# D32 word, reached by a branch rather than as conditional instructions, since a D16 CPU may
# raise UNDEFINED for a VSTM/VLDM naming d16..d31 even when its condition fails.

    .syntax unified
    .text

# context field offsets. tools/gen_stubs.py copies every CTX_* value into mid_stubs.inc and the
# tests check them against offsetof on the C++ type.
    .set CTX_R0, 0
    .set CTX_R4, 16
    .set CTX_SP, 52
    .set CTX_LR, 56
    .set CTX_PC, 60
    .set CTX_CPSR, 64
    .set CTX_FPSCR, 68
    .set CTX_D0, 72
    .set CTX_D16, 200
    .set CTX_SIZE, 328

# The hidden word above the context, and the whole frame, which keeps A 8-aligned.
    .set FRAME_RESUME_SP, CTX_SIZE
    .set FRAME_SIZE, CTX_SIZE + 8

    .if CTX_R4 != CTX_R0 + 4 * 4 || CTX_SP != CTX_R0 + 13 * 4 || CTX_LR != CTX_SP + 4
    .error "r0..r12, sp and lr must be consecutive"
    .endif
    .if CTX_PC != CTX_LR + 4 || CTX_CPSR != CTX_PC + 4 || CTX_FPSCR != CTX_CPSR + 4
    .error "pc, cpsr and fpscr must follow lr"
    .endif
    .if CTX_D0 != CTX_FPSCR + 4 || CTX_D0 % 8 != 0 || CTX_D16 != CTX_D0 + 16 * 8
    .error "d0..d15 must follow fpscr, 8-aligned"
    .endif
    .if CTX_SIZE != CTX_D16 + 16 * 8 || FRAME_SIZE % 8 != 0
    .error "d16..d31 must end the context, and the frame must keep sp 8-aligned"
    .endif

    .arm
    # A32 entry, offset 0.
    push {r0-r3}
    mov r3, #0
    b .Lcommon

    # Thumb entry, 4-aligned: `BX pc` reads pc as its address + 4.
    .p2align 2
    .thumb
    bx pc
    nop

    .arm
    # Reached from the Thumb entry, in A32 state.
    push {r0-r3}
    mov r3, #0x20

.Lcommon:
    # sp is E - 16 and [E - 16, E) holds r0..r3. Only r0..r3 are written before r4..r12 are
    # saved, and nothing writes the flags before they are.
    add r2, sp, #16
    sub r0, sp, #FRAME_SIZE
    bic r0, r0, #7
    mov sp, r0
    add r1, sp, #CTX_R4
    stm r1, {r4-r12}
    ldmdb r2, {r4-r7}
    stm sp, {r4-r7}
    str r2, [sp, #CTX_SP]
    str lr, [sp, #CTX_LR]
    sub r2, r2, #4
    str r2, [sp, #FRAME_RESUME_SP]
    ldr r4, .Lresume
    str r4, [sp, #CTX_PC]

    # cpsr: N, Z, C, V, Q and GE as MRS reads them, and the entry state's T bit.
    mrs r4, apsr
    and r5, r4, #0xF8000000
    and r4, r4, #0x000F0000
    orr r4, r4, r5
    orr r4, r4, r3
    str r4, [sp, #CTX_CPSR]

    vmrs r4, fpscr
    str r4, [sp, #CTX_FPSCR]
    add r4, sp, #CTX_D0
    vstmia r4!, {d0-d15}
    ldr r5, .Ld32
    cmp r5, #0
    beq .Ld16
    vstmia r4, {d16-d31}
    b .Lsaved
.Ld16:
    # d16..d31 read as zero.
    mov r6, #0
    mov r7, #0
    add r5, r4, #16 * 8
.Lzero:
    strd r6, r7, [r4], #8
    cmp r4, r5
    bne .Lzero
.Lsaved:

    # sp is A, 8-aligned. AAPCS makes the callee preserve sp, so it still points at the context
    # afterwards; everything else is reloaded from the frame.
    mov r0, sp
    ldr r1, .Luser
    ldr r4, .Lcallback
    blx r4

    add r4, sp, #CTX_D0
    vldmia r4!, {d0-d15}
    ldr r5, .Ld32
    cmp r5, #0
    beq .Lrestored
    vldmia r4, {d16-d31}
.Lrestored:
    ldr r4, [sp, #CTX_FPSCR]
    vmsr fpscr, r4

    # The resume address, with bit 0 from the T bit, goes to [E - 4].
    ldr r4, [sp, #CTX_PC]
    ldr r5, [sp, #CTX_CPSR]
    bic r4, r4, #1
    tst r5, #0x20
    orrne r4, r4, #1
    ldr r6, [sp, #FRAME_RESUME_SP]
    str r4, [r6]

    # Nothing below writes the flags.
    msr APSR_nzcvqg, r5
    ldr lr, [sp, #CTX_LR]
    ldm sp, {r0-r12}
    ldr sp, [sp, #FRAME_RESUME_SP]
    ldr pc, [sp], #4

    .p2align 2
.Lcallback:
    .word 0x11111111
.Luser:
    .word 0x22222222
.Lresume:
    .word 0x33333333
.Ld32:
    .word 0x44444444
