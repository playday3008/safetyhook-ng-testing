# Mid-hook stub, System V x86-64 ABI.
#
# Builds a shng::x86::context64 on the stack, calls callback(context &, user) and resumes.
# The stub is copied to arbitrary memory, so it must stay position independent; the three
# 64-bit immediates 0x1111.. (callback), 0x2222.. (user) and 0x3333.. (resume address) are
# patched in place at install time.
#
# Frame: the 128-byte red zone below the entry rsp (E) belongs to the interrupted code, so the
# stub first steps over it and builds the context downward from E - 128; rip sits at E - 136.
# trampoline_rsp defaults to &rip. Resume rules:
#   - trampoline_rsp unchanged: rip = ctx.rip, rsp = E (`pop rsp; ret 128`, which skips the
#     red zone again without writing to it). Changing ctx.rip, or writing through
#     trampoline_rsp (the same slot), redirects.
#   - trampoline_rsp changed to some slot S: rip = [S], rsp = S + 8 (`pop rsp; ret`), so
#     ctx.rip is ignored.

    .intel_syntax noprefix
    .text

# context64 field offsets. tools/gen_stubs.py copies every CTX_* value into mid_stubs.inc and
# the tests check them against offsetof on the C++ type.
    .set CTX_XMM0, 0
    .set CTX_RFLAGS, 256
    .set CTX_R15, 264
    .set CTX_R14, 272
    .set CTX_R13, 280
    .set CTX_R12, 288
    .set CTX_R11, 296
    .set CTX_R10, 304
    .set CTX_R9, 312
    .set CTX_R8, 320
    .set CTX_RDI, 328
    .set CTX_RSI, 336
    .set CTX_RDX, 344
    .set CTX_RCX, 352
    .set CTX_RBX, 360
    .set CTX_RAX, 368
    .set CTX_RBP, 376
    .set CTX_RSP, 384
    .set CTX_TRAMPOLINE_RSP, 392
    .set CTX_RIP, 400
    .set CTX_SIZE, 408

    .if CTX_RIP + 8 != CTX_SIZE
    .error "rip must be the last context field"
    .endif

# FRAME counts the bytes pushed so far; each step asserts that what it stored lands at the
# offset the layout above gives it, relative to the final context base.
    .set FRAME, 0

.macro check_at off
    .if CTX_SIZE - FRAME != \off
    .error "context layout does not match the push sequence"
    .endif
.endm

# Reserves an 8-byte field without touching flags (lea, not sub).
.macro reserve off
    lea rsp, [rsp - 8]
    .set FRAME, FRAME + 8
    check_at \off
.endm

.macro save reg, off
    push \reg
    .set FRAME, FRAME + 8
    check_at \off
.endm

.macro restore reg, off
    .if FRAME != \off
    .error "restore order does not match the context layout"
    .endif
    pop \reg
    .set FRAME, FRAME + 8
.endm

.macro restore_all
    mov rsp, rbx
    movups xmm0, [rsp + CTX_XMM0 + 0x00]
    movups xmm1, [rsp + CTX_XMM0 + 0x10]
    movups xmm2, [rsp + CTX_XMM0 + 0x20]
    movups xmm3, [rsp + CTX_XMM0 + 0x30]
    movups xmm4, [rsp + CTX_XMM0 + 0x40]
    movups xmm5, [rsp + CTX_XMM0 + 0x50]
    movups xmm6, [rsp + CTX_XMM0 + 0x60]
    movups xmm7, [rsp + CTX_XMM0 + 0x70]
    movups xmm8, [rsp + CTX_XMM0 + 0x80]
    movups xmm9, [rsp + CTX_XMM0 + 0x90]
    movups xmm10, [rsp + CTX_XMM0 + 0xa0]
    movups xmm11, [rsp + CTX_XMM0 + 0xb0]
    movups xmm12, [rsp + CTX_XMM0 + 0xc0]
    movups xmm13, [rsp + CTX_XMM0 + 0xd0]
    movups xmm14, [rsp + CTX_XMM0 + 0xe0]
    movups xmm15, [rsp + CTX_XMM0 + 0xf0]
    lea rsp, [rsp + CTX_RFLAGS]
    .set FRAME, CTX_RFLAGS
    # popfq also restores DF, which the cld above cleared for the callback.
    popfq
    .set FRAME, FRAME + 8
    restore r15, CTX_R15
    restore r14, CTX_R14
    restore r13, CTX_R13
    restore r12, CTX_R12
    restore r11, CTX_R11
    restore r10, CTX_R10
    restore r9, CTX_R9
    restore r8, CTX_R8
    restore rdi, CTX_RDI
    restore rsi, CTX_RSI
    restore rdx, CTX_RDX
    restore rcx, CTX_RCX
    restore rbx, CTX_RBX
    restore rax, CTX_RAX
    restore rbp, CTX_RBP
    # Step over the rsp field (read-only), then load trampoline_rsp.
    lea rsp, [rsp + 8]
    .set FRAME, FRAME + 8
    restore rsp, CTX_TRAMPOLINE_RSP
.endm

    lea rsp, [rsp - 128]

    # Save order, from E - 128 downward: rip, trampoline_rsp and rsp (filled in below), then the
    # GPRs, then rflags, then xmm15..xmm0. Nothing before pushfq may modify flags.
    reserve CTX_RIP
    reserve CTX_TRAMPOLINE_RSP
    reserve CTX_RSP
    save rbp, CTX_RBP
    save rax, CTX_RAX
    save rbx, CTX_RBX
    save rcx, CTX_RCX
    save rdx, CTX_RDX
    save rsi, CTX_RSI
    save rdi, CTX_RDI
    save r8, CTX_R8
    save r9, CTX_R9
    save r10, CTX_R10
    save r11, CTX_R11
    save r12, CTX_R12
    save r13, CTX_R13
    save r14, CTX_R14
    save r15, CTX_R15
    pushfq
    .set FRAME, FRAME + 8
    check_at CTX_RFLAGS
    lea rsp, [rsp - 256]
    .set FRAME, FRAME + 256
    check_at CTX_XMM0
    .if FRAME != CTX_SIZE
    .error "context size does not match the push sequence"
    .endif

    movups [rsp + CTX_XMM0 + 0x00], xmm0
    movups [rsp + CTX_XMM0 + 0x10], xmm1
    movups [rsp + CTX_XMM0 + 0x20], xmm2
    movups [rsp + CTX_XMM0 + 0x30], xmm3
    movups [rsp + CTX_XMM0 + 0x40], xmm4
    movups [rsp + CTX_XMM0 + 0x50], xmm5
    movups [rsp + CTX_XMM0 + 0x60], xmm6
    movups [rsp + CTX_XMM0 + 0x70], xmm7
    movups [rsp + CTX_XMM0 + 0x80], xmm8
    movups [rsp + CTX_XMM0 + 0x90], xmm9
    movups [rsp + CTX_XMM0 + 0xa0], xmm10
    movups [rsp + CTX_XMM0 + 0xb0], xmm11
    movups [rsp + CTX_XMM0 + 0xc0], xmm12
    movups [rsp + CTX_XMM0 + 0xd0], xmm13
    movups [rsp + CTX_XMM0 + 0xe0], xmm14
    movups [rsp + CTX_XMM0 + 0xf0], xmm15

    movabs rax, 0x3333333333333333
    mov [rsp + CTX_RIP], rax
    lea rax, [rsp + CTX_RIP]
    mov [rsp + CTX_TRAMPOLINE_RSP], rax
    lea rax, [rsp + CTX_SIZE + 128]
    mov [rsp + CTX_RSP], rax

    # rbx is callee-saved in SysV, so it keeps the context base across the call.
    mov rbx, rsp
    cld
    and rsp, -16
    mov rdi, rbx
    movabs rsi, 0x2222222222222222
    movabs rax, 0x1111111111111111
    call rax

    lea rax, [rbx + CTX_RIP]
    cmp rax, [rbx + CTX_TRAMPOLINE_RSP]
    jne .Lredirected
    restore_all
    ret 128
.Lredirected:
    restore_all
    ret
