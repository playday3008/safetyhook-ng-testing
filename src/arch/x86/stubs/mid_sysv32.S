# Mid-hook stub, System V i386 ABI (cdecl callback; the ABI wants esp 16-aligned at calls).
#
# Builds a shng::x86::context32 on the stack, calls callback(context &, user) and resumes.
# The stub is copied to arbitrary memory, so it must stay position independent; the three
# 32-bit immediates 0x11111111 (callback), 0x22222222 (user) and 0x33333333 (resume address)
# are patched in place at install time.
#
# Frame: the context is built downward from the entry esp (E), so its last field, eip, sits at
# E - 4. trampoline_esp defaults to &eip, which makes the resume `esp = trampoline_esp; ret`
# land on ctx.eip with esp == E again. A callback can redirect by changing ctx.eip, by writing
# through trampoline_esp, or by pointing trampoline_esp at another slot (eip = [slot],
# esp = slot + 4 on resume).

    .intel_syntax noprefix
    .text

# context32 field offsets. tools/gen_stubs.py copies every CTX_* value into mid_stubs.inc and
# the tests check them against offsetof on the C++ type.
    .set CTX_XMM0, 0
    .set CTX_EFLAGS, 128
    .set CTX_EDI, 132
    .set CTX_ESI, 136
    .set CTX_EDX, 140
    .set CTX_ECX, 144
    .set CTX_EBX, 148
    .set CTX_EAX, 152
    .set CTX_EBP, 156
    .set CTX_ESP, 160
    .set CTX_TRAMPOLINE_ESP, 164
    .set CTX_EIP, 168
    .set CTX_SIZE, 172

    .if CTX_EIP + 4 != CTX_SIZE
    .error "eip must be the last context field"
    .endif

# FRAME counts the bytes pushed so far; each step asserts that what it stored lands at the
# offset the layout above gives it, relative to the final context base.
    .set FRAME, 0

.macro check_at off
    .if CTX_SIZE - FRAME != \off
    .error "context layout does not match the push sequence"
    .endif
.endm

# Reserves a 4-byte field without touching flags (lea, not sub).
.macro reserve off
    lea esp, [esp - 4]
    .set FRAME, FRAME + 4
    check_at \off
.endm

.macro save reg, off
    push \reg
    .set FRAME, FRAME + 4
    check_at \off
.endm

.macro restore reg, off
    .if FRAME != \off
    .error "restore order does not match the context layout"
    .endif
    pop \reg
    .set FRAME, FRAME + 4
.endm

    # Save order, from E downward: eip, trampoline_esp and esp (filled in below), then the
    # GPRs, then eflags, then xmm7..xmm0. Nothing before pushfd may modify flags.
    reserve CTX_EIP
    reserve CTX_TRAMPOLINE_ESP
    reserve CTX_ESP
    save ebp, CTX_EBP
    save eax, CTX_EAX
    save ebx, CTX_EBX
    save ecx, CTX_ECX
    save edx, CTX_EDX
    save esi, CTX_ESI
    save edi, CTX_EDI
    pushfd
    .set FRAME, FRAME + 4
    check_at CTX_EFLAGS
    lea esp, [esp - 128]
    .set FRAME, FRAME + 128
    check_at CTX_XMM0
    .if FRAME != CTX_SIZE
    .error "context size does not match the push sequence"
    .endif

    movups [esp + CTX_XMM0 + 0x00], xmm0
    movups [esp + CTX_XMM0 + 0x10], xmm1
    movups [esp + CTX_XMM0 + 0x20], xmm2
    movups [esp + CTX_XMM0 + 0x30], xmm3
    movups [esp + CTX_XMM0 + 0x40], xmm4
    movups [esp + CTX_XMM0 + 0x50], xmm5
    movups [esp + CTX_XMM0 + 0x60], xmm6
    movups [esp + CTX_XMM0 + 0x70], xmm7

    mov eax, 0x33333333
    mov [esp + CTX_EIP], eax
    lea eax, [esp + CTX_EIP]
    mov [esp + CTX_TRAMPOLINE_ESP], eax
    lea eax, [esp + CTX_SIZE]
    mov [esp + CTX_ESP], eax

    # ebx is callee-saved in cdecl, so it keeps the context base across the call. Both
    # arguments go on the stack; the 8 bytes of padding leave esp 16-aligned at the call.
    mov ebx, esp
    cld
    and esp, -16
    lea esp, [esp - 8]
    push 0x22222222
    push ebx
    mov eax, 0x11111111
    call eax

    mov esp, ebx
    movups xmm0, [esp + CTX_XMM0 + 0x00]
    movups xmm1, [esp + CTX_XMM0 + 0x10]
    movups xmm2, [esp + CTX_XMM0 + 0x20]
    movups xmm3, [esp + CTX_XMM0 + 0x30]
    movups xmm4, [esp + CTX_XMM0 + 0x40]
    movups xmm5, [esp + CTX_XMM0 + 0x50]
    movups xmm6, [esp + CTX_XMM0 + 0x60]
    movups xmm7, [esp + CTX_XMM0 + 0x70]
    lea esp, [esp + CTX_EFLAGS]
    .set FRAME, CTX_EFLAGS
    # popfd also restores DF, which the cld above cleared for the callback.
    popfd
    .set FRAME, FRAME + 4
    restore edi, CTX_EDI
    restore esi, CTX_ESI
    restore edx, CTX_EDX
    restore ecx, CTX_ECX
    restore ebx, CTX_EBX
    restore eax, CTX_EAX
    restore ebp, CTX_EBP
    # Step over the esp field (read-only), then load trampoline_esp and return through it.
    lea esp, [esp + 4]
    .set FRAME, FRAME + 4
    restore esp, CTX_TRAMPOLINE_ESP
    ret
