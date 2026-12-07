# safetyhook-ng step 6 design: ARM32 (A32 and Thumb-2) on Linux and FreeBSD

Build-order step 6 from `2026-11-28-safetyhook-ng-design.md`. It adds 32-bit ARM, in both the A32 and the T32 (Thumb-2) instruction sets, to every hook type that steps 1-5 shipped on Linux and FreeBSD. Branch reach and register use follow the parent spec's "Branch reach and jump forms per architecture" section. Unlike ARM64 and RV64, ARM32 can load pc from memory, so every patch form, trampoline exit, thunk and stub resume in this step is clobber-free.

## Goals

- `SHNG_ARCH_ARM32` is supported on Linux (glibc and musl) and FreeBSD, for ARMv7-A and later, little-endian, hard-float EABI (`gnueabihf`).
- Both instruction sets are hookable in one process. A target, destination, call site or mid-hook address with bit 0 set is Thumb code, as the interworking convention gives it (`&func` of a Thumb function already has bit 0 set); bit 0 clear is A32.
- On ARM32 every hook type that is not PE-only works: inline_hook, mid_hook, vmt_hook, batch, pointer, GOT and call-site hooks, with every memory, thread, alloc and observer policy that exists for the OS.
- An ARM32 decoder backend (Capstone ARM, A32 and Thumb modes), encoders, relocator, inline planner, mid-hook stub and context.
- Tests:
  - Linux ARM32 runs natively in armv7 Podman containers under qemu-user: glibc (Debian trixie armhf) and musl (Alpine armv7).
  - FreeBSD ARM32 is cross-built on the host and its test binary runs as a 32-bit process in the FreeBSD 15.1 aarch64 VM that step 3 already uses (`COMPAT_FREEBSD32`).
  - The ARM32 decoder, encoders, relocator and inline planner are pure computation and run on every host preset, as the ARM64 and RV64 ones do.

## Non-goals

- ARMv6 and older, M-profile (Thumb-only cores), big-endian (BE8), the soft-float ABI (`gnueabi`, Debian armel), FDPIC.
- Windows on ARM32 (Windows has no supported ARM32 user mode for this library's targets).
- Hooking an address inside an IT block. An address cannot be told to lie inside an IT block without decoding backwards, so this is documented as unsupported, as hooking the middle of an instruction is.
- Literal pools that change after the hook is created (see the relocator's literal rule).
- A native FreeBSD armv7 kernel in the test matrix: FreeBSD publishes armv7 only as an SD-card image for real boards (`FreeBSD-15.1-RELEASE-arm-armv7-GENERICSD.img.xz`), with no `base.txz` and no image that boots on qemu's `virt` machine with firmware FreeBSD ships. The 32-bit binary runs under the arm64 kernel's freebsd32 layer instead, which is a documented gap.

## Decisions (controller calls under the standing goal; recorded for the user)

Reviewed with the user on 2026-12-07: no step 6 decision was changed.

### Instruction sets and the Thumb bit

- **State comes from bit 0.** The engine clears bit 0 to get the code address and keeps the state alongside it. `original()` returns the trampoline with bit 0 set for a Thumb target. Every jump the library emits that may change state is an interworking one (`LDR pc`, `BX`, `BLX`); `B`, `B.W` and `BL` are used only when the destination is in the same state.
- **Decoder.** `decode::isa` gains `arm` (A32) and `thumb` (T32), using Capstone's ARM module with `CS_MODE_ARM` or `CS_MODE_THUMB` per address. The planner chooses the mode from bit 0. As with AArch64 and RISC-V, the ARM module is also compiled on every host for test builds, and the system-Capstone probe gains a Capstone-6-only ARM name so that a Capstone 5 install fails with a clear "Capstone 6 is required" message only when ARM is actually needed.
- **pc reads.** A32 reads pc as the instruction address + 8. T32 reads it as + 4, word-aligned down (`Align(pc, 4)`) for literal loads, `ADR` and `BLX imm`. The relocator and encoders use these rules throughout.

### Patch forms

| Form | A32 | T32 |
|---|---|---|
| `jump_form::rel32` (short, the default) | `B imm24`, 4 bytes, +/-32 MiB | `B.W` (T4), 4 bytes, +/-16 MiB |
| `jump_form::abs_indirect` | `LDR pc, [pc, #-4]; .word dest`, 8 bytes, any address and state | `LDR.W pc, [pc, #0]; .word dest` with the literal word-aligned: 8 bytes at a 4-aligned target, 10 bytes (a leading 16-bit `NOP`, `BF00`) at a 2-mod-4 target |

- **Policies.** `patch::prefer_rel32` is `{rel32, abs_indirect}` on ARM32, like x64, since both forms are clobber-free. `patch::abs_only` is `{abs_indirect}`. `jump_form::hot_patch` stays x86-only and `patch::hot_patch_first` lists `{rel32, abs_indirect}`.
- **Options.** `allow_scratch_clobber` and `scratch_register` have no effect on ARM32 (nothing is clobbered) and their docs say so.
- **Destination.** The patch branches straight to the destination only with `rel32`, the destination in reach and in the target's state. Otherwise it branches to a thunk at the head of the trampoline that is `abs_indirect` in the target's state and loads the destination with its bit 0, so the thunk interworks. With no memory in `rel32` reach of the target, the patch itself is `abs_indirect` to the destination.
- **The jump back** from the trampoline to `target + stolen` is `B`/`B.W` when it reaches, else `abs_indirect` with bit 0 set for Thumb.
- **Padding.** A32 instructions are 4 bytes, so a stolen A32 range never exceeds the patch. In T32, any 2-byte remainder is filled with the 16-bit `NOP` (`BF00`).

### Relocator rules

All rules re-encode from the instruction bits; the decoder classifies. "Far form" means the clobber-free `abs_indirect` sequence of the instruction's state. A conditional instruction that needs a far form becomes the branch with the inverted condition around the unconditional far form, so a false condition never falls into a literal word. ip maps cover every emitted instruction boundary (4-byte steps in A32, 2-byte steps in T32); literal words get no entry. Each emitted instruction maps back to its original instruction's start, except where the original has already taken effect: the taken path maps to the branch target. The lr write and the far-form instructions of an expanded call map back to the original call, since its return address is the next relocated instruction, so nothing in the expansion runs after the callee returns, and re-running the original call rewrites lr with the same value.

- **Branches.**
  - A32 `B<c>` and T32 `B` (T1..T4): kept, re-encoded at the widest same-state form that reaches (16-bit T32 forms widen to 32-bit), else the far form.
  - `CBZ`/`CBNZ`: kept when the forward offset still fits, else the inverted `CBNZ`/`CBZ` skips over a `B.W` or the far form.
- **Calls.**
  - A32 `BL<c>`/`BLX imm` and T32 `BL`/`BLX imm`: kept when the target is in reach; otherwise:
    - `lr` is set to the return address in the caller's state (A32: `ADD lr, pc, #4`; T32: `ADR.W lr` to the return address plus 1);
    - then `LDR pc` loads the callee address with its state bit.
  - This writes only `lr`, which the call writes anyway.
- **Literal loads.** This covers `LDR`, `LDRB`, `LDRH`, `LDRSB`, `LDRSH`, `LDRD` and `VLDR` from `[pc, #imm]`, in either state.
  - The trampoline's literal pool gets a copy of the bytes the original literal held when the hook was created, read from the original bytes if the literal lies inside the stolen range.
  - The instruction is re-encoded with the same Rt (Rt, Rt2 for `LDRD`), condition and width, loading from that pool slot.
  - This needs no scratch register and also covers `LDR pc, =x`. Literal pools sit in read-only code, so the copy is exact for compiled code. A literal written after the hook is created is a documented non-goal.
- **Prefetch.** `PLD`/`PLI` `[pc, #imm]` is replaced by a `NOP` of the same length (a hint).
- **ADR.** `ADR`, and A32 `ADD`/`SUB rd, pc, #imm`: `LDR rd` from a pool slot holding the computed value. With rd = pc it is a computed jump, and becomes the far form to that value. A value inside the stolen range is `errc::unsupported_instruction`, as on ARM64, since those bytes hold the patch once the hook is enabled.
- **IT blocks (T32).** An `IT` in the stolen range and its whole block (up to four instructions) are stolen together, so the stolen range extends to the block's end. The block is copied verbatim and contiguously when none of its instructions is pc-relative; that keeps the ITSTATE of a thread stopped inside it valid after its pc is remapped. A pc-relative instruction inside an IT block is `errc::unsupported_instruction`.
- **PIC pairs.** A word literal `LDR rX, [pc, #imm]` (A32, T16 or T32.W; unconditional, outside an IT block) immediately followed by an ADD computing `rX = rX + pc` (T16 `ADD rX, pc`; A32 `ADD rX, pc, rX` or `ADD rX, rX, pc`, register form, no shift, no S, AL; rX != pc) becomes one `LDR rX` from a pool slot holding the literal plus the ADD's pc (its address + 4 in T32, not word-aligned as a literal load's base is; + 8 in A32), and the ADD emits nothing; both originals map to that load, as RV64 pairs AUIPC with its partner. A branch to the ADD is refused, and a partner LDR whose ADD lies past the stolen range is relocated as a plain literal load.
- **Anything else that reads pc as an operand** is `errc::unsupported_instruction`. Examples: register-form data processing, `LDR rt, [pc, rm]`, `TBB`/`TBH`, `MOV rd, pc`, and `ADD rd, pc` (T32) or `ADD rd, pc, rm` (A32) that is not the second half of a PIC pair.
- **Instructions that write pc** (`BX`, `POP {..., pc}`, `LDM` with pc, `MOV pc`, `LDR pc` not from a literal) are copied as is and end inline analysis.
- **Branches into the stolen range** are retargeted to their relocated copy. A branch into the middle of a stolen instruction is refused.

### Mid hooks

- **Patch.** The mid-hook patch is `rel32` to the stub when it reaches, else `abs_indirect`. Both are clobber-free, so an ARM32 mid hook never fails for reach and needs no option.
- **The stub** is A32 code, assembled offline by `tools/gen_stubs.py` with the clang integrated assembler (`--target=armv7a-linux-gnueabihf`) into a checked-in `.inc`, as on the other arches.
- **Thumb entry.** A Thumb target's patch lands on a short Thumb entry at offset 12 of the stub, right after the A32 entry. The entry records Thumb state and switches to A32 without touching a general register. The stub's own A32 entry records A32 state.
- **What it saves**, on an 8-byte-aligned frame below sp (AAPCS has no red zone):
  - r0..r12, sp (the value at the target), lr and pc;
  - the APSR flags (`MRS`), with the entry state as the T bit (bit 5) of the saved `cpsr`;
  - fpscr, d0..d15, and d16..d31 when the CPU has 32 D registers. The engine reads that once from `HWCAP_VFPD32` (`getauxval` on Linux, `elf_aux_info` on FreeBSD) and stores it in the stub's data words.
- **The call.** It aligns sp to 8 and calls `callback(context *, void *)` with `BLX`.
- **Restore and resume.** It restores everything and resumes at `ctx.pc` in the state given by `ctx.cpsr` bit 5, loading pc from memory on both the unchanged and the changed path. Nothing is clobbered on either path.
- **`shng::arm32::context`:**
  - Named `std::uint32_t` fields `r0`..`r15`. Each sits in an anonymous union with its alias where one exists: `ip` = r12, `sp` = r13, `lr` = r14, `pc` = r15. `pc` holds the code address with bit 0 clear.
  - `cpsr` (APSR flags plus the T bit).
  - `d0`..`d31`, each a union of `f64`, `f32[2]` and `u64`. d16..d31 read as zero and are not restored on a D16 CPU.
  - `fpscr`.
  - The layout the stub produces is checked with `static_assert`.

### Thread policies

- `linux_signal_stop` remaps `uc_mcontext.arm_pc` (the same name on glibc and musl). The T bit in `arm_cpsr` is left alone, because the trampoline copy runs in the original's state.
- `freebsd_signal_stop` remaps `uc_mcontext.__gregs[_REG_PC]` (the userland `mcontext_t` in `sys/arm/include/ucontext.h`; the freebsd32 kernel calls the same slot `mc_gregset[15]`), the same field under the native armv7 kernel and freebsd32 on arm64.
- **Thumb return under freebsd32.** An arm64 kernel cannot return a 32-bit thread to Thumb state from a signal handler. `set_mcontext32` refuses a saved CPSR whose bits outside `PSR_SETTABLE_32` (NZCV only) differ from those at the sigreturn, which the A32 `aarch32_sigcode` makes. `freebsd32_sigreturn` turns that refusal into a return of 0, and the trampoline then calls `exit(0)` (`sys/arm64/arm64/freebsd32_machdep.c`, releng/15.1 and main). So the freeze handler resumes a context in Thumb state with ITSTATE zero through a library-owned A32 stub, `ldr pc, [sp], #4`. It stores the resume address (pc | 1) one word below the interrupted sp, which is padding or alignment slack of the signal frame on both kernels, and sets sp to that word, pc to the stub and T to 0. Nothing else changes, flags included. This applies on every FreeBSD ARM32 kernel. A thread that takes the next freeze's signal before it has run the stub is delivered at the stub; the handler first puts that context back (pc from the slot, sp past it, T set), so the remap sees the real pc. The residual: a thread stopped inside an IT block cannot be resumed from user space, so its context is left alone, and under an arm64 kernel the process exits.

### Memory policies and the OS layer

- **`linux_raw_syscall`** gains an ARM32 path: `svc #0` with r7 = 125 (`mprotect`, EABI), r0..r2 the arguments, and r0 the result (negative errno). The implementer confirms from `arch/arm/kernel/entry-common.S` which registers the kernel preserves, and declares the rest as clobbers.
- **`freebsd_raw_syscall`** gains an ARM32 path. The implementer reads:
  - for the native armv7 kernel: `sys/arm/arm/syscall.c` and `sys/arm/include/` (releng/15.1);
  - for freebsd32 on arm64: `sys/arm64/arm64/freebsd32_machdep.c` and the AArch32 exception path;
  - which register carries the number, which carries the error indication (carry flag), and which carry the results.

  The asm operands follow the stricter of the two, as was done for amd64, arm64 and riscv64.
- **icache.**
  - **Linux:** `os::flush_icache` uses the ARM private `cacheflush` syscall (`0x0f0002`, flags 0) through `svc` directly, not libgcc's `__clear_cache`. The implementer cites the kernel path that shows it reaches every core: inner-shareable broadcast maintenance on ARMv7 with the multiprocessing extensions, and the compat path on an arm64 kernel. If the syscall fails, the fallback is `dsb ish; isb`: ARMv7 user mode has no instruction-cache maintenance (ICIMVAU is PL1 only), so all-core coherence then rests on the kernel.
  - **FreeBSD:** it uses `sysarch(ARM_SYNC_ICACHE, {addr, len})`. The implementer cites the native armv7 handler and the freebsd32 `sysarch` on arm64, and says whether each reaches every core.
  - If a call fails, the flush falls back to `dsb ish; isb`, as on Linux.
- **max_address.** It is the user-space limit the kernel enforces.
  - Linux: TASK_SIZE, which depends on the configured split (3G/1G by default) or is 4 GiB under an arm64 kernel. It is read off the highest mapping that is not the `[vectors]` page, rounded up to the next 1 GiB boundary and capped at 4 GiB, less a page. When the mappings cannot be read, it falls back to the x86 value.
  - FreeBSD: native `VM_MAXUSER_ADDRESS`, or the freebsd32 limit under arm64, chosen the same way from the vmmap walk.

  The implementer checks the rounding against the real layout in the container and in the VM.
- **ELF.** GOT hooks use `R_ARM_JUMP_SLOT` (22) and `R_ARM_GLOB_DAT` (21) only, over the ELF32 path that x86 already uses. `R_ARM_ABS32` marks data words (a function-pointer table in .data, `&sym + n`), and GNU ld and lld put GOT entries under GLOB_DAT, so ABS32 slots are not hooked.

### Call-site hooks

The sites are A32 `BL<c>`/`BLX imm` and T32 `BL`/`BLX imm`, each a single 4-byte instruction.

- **In-place re-encode.** When the new destination is in reach, the site is re-encoded in place. It is `BL` if the destination is in the site's state, else `BLX imm`. An A32 destination (bit 0 clear) must be 4-aligned, and a misaligned one fails with `errc::invalid_argument` before anything is allocated, so T32 `BLX imm` always reaches an aligned A32 destination in place when it is in reach.
- **Thunk.** Otherwise the site becomes `BL` to a near thunk (within `BL` reach) in the site's state, `abs_indirect` loading the destination with its bit 0. It clobbers nothing, since `BL` already wrote lr.
- **Thunk lifetime.** As on ARM64, the thunk is never freed once published. Resetting the hook retargets its literal with one aligned 4-byte store.
- **Disable.** A thread stopped on the thunk is remapped to the old target (bit 0 clear) when the old target is in the site's state, as on ARM64; across states it gets no map and runs the thunk's interworking `LDR pc` to whatever the literal holds, the destination or the retargeted old target, never back to the site, which may hold another hook's patch by then.

### Build and test infrastructure

- **Linux containers.** `tools/arm32-container.sh <preset> [debug|release] [ctest args]`, built on `tools/container-run.sh`, runs a preset in an armv7 Podman image under qemu-user. There are two images:
  - `localhost/shng-arm32-build`, from `tools/arm32.Containerfile` (Debian trixie armhf: gcc, clang, lld, clang-tools, cmake, ninja);
  - `localhost/shng-arm32-musl-build`, from `tools/arm32-musl.Containerfile` (Alpine armv7).

  The presets are `linux-arm32-gcc`, `linux-arm32-clang` (glibc) and `linux-arm32-musl-gcc`. Debian's armhf compilers default to Thumb-2, so the tests mark their own target functions `[[gnu::target("arm")]]` or `[[gnu::target("thumb")]]` and every hook-type test runs on both states.
- **FreeBSD ARM32.**
  - **Build:** cross-built on the host with clang and lld. A new toolchain file, `cmake/toolchains/freebsd-arm32.cmake`, targets `armv7-unknown-freebsd15.1-gnueabihf`. Preset `freebsd-arm32-clang`.
  - **Sysroot:** assembled from the official 15.1 arm64 `base.txz` (headers) and `lib32.txz` (the armv7 libraries the arm64 release ships for freebsd32), cached under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd/`.
  - **Missing headers:** if `base.txz` lacks the 32-bit ARM machine headers, the implementer extracts them from the official armv7 GENERICSD image with the aarch64 guest (`mdconfig` and a read-only mount) and says so.
  - **Running:** `tools/freebsd-vm.sh` gains an `armv7` mode that reuses the aarch64 VM and copies in and runs the 32-bit test binary, as the riscv64 mode does. The implementer checks that the VM's `-cpu` supports AArch32 at EL0.
- **CI.**
  - A `linux-arm32` job registers qemu-user and runs the glibc presets (Debug and Release) and the musl preset (Debug) in their containers.
  - The `freebsd` job gains an armv7 leg. The runner cross-builds with the same toolchain file and sysroot, and the vmactions aarch64 guest runs the binary. It excludes the 192-thread timing case like the other emulated legs, and runs Debug in full plus Release `memory|threads`. Both armv7 legs, Debug and Release, also exclude "signal_stop no deadlock with malloc-hammering threads", which took 41.9-73.8 s under TCG in the last full runs against its 30 s bound. The bound is unchanged.

### Process rule carried from steps 4 and 5

Code with inline asm, syscalls or signal handling is gated in Release as well as Debug, in the containers and in the VM. clang-tidy runs on ARM32-only sources with an ARM32 compile database.

## Verification

- **Host:** ARM32 decoder, encoder, relocator and inline-planner unit tests on every host preset, for both A32 and T32.
- **Containers:**
  - `linux-arm32-gcc`, `linux-arm32-clang` and `linux-arm32-musl-gcc`: full ctest, Debug and Release.
  - `-R threads --repeat until-fail:5` on one of them.
- **FreeBSD:** the full ARM32 test binary in the aarch64 VM, Debug and Release. The 192-thread case and the malloc-hammering case may be excluded under TCG, with the measured reason (malloc-hammering: 41.9-73.8 s against 30 s).
- **Existing matrix:** the full step 1..5 matrix stays green:
  - the Linux host x64/x86 presets;
  - the ARM64, RV64 and musl containers;
  - the FreeBSD amd64 VM.
- **Lint:** clang-format and clang-tidy clean, including the ARM32 target for ARM32-only sources.
