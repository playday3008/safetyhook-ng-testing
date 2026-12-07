# safetyhook-ng step 5 design: RV64 (Linux and FreeBSD), plus musl coverage

Build-order step 5 from `2026-11-28-safetyhook-ng-design.md`. It adds RV64 (RV64GC, little-endian, LP64D) to every hook type that steps 1-4 shipped on Linux and FreeBSD. Branch reach and register clobbering follow the parent spec's "Branch reach and jump forms per architecture" section. The step also closes a gap from the parent spec's goals: musl has never been built or tested, so it gets a container and a CI job here.

## Goals

- `SHNG_ARCH_RV64` is supported on Linux (glibc and musl) and FreeBSD.
- On RV64, every hook type that is not PE-only works: inline_hook, mid_hook, vmt_hook, batch, pointer, GOT and call-site hooks. Every memory, thread, alloc and observer policy that exists for the OS works.
- An RV64 decoder backend (Capstone RISCV), relocator, encoders, mid-hook stub and context.
- musl: the Linux x64 suite runs on Alpine.
- Tests:
  - Linux RV64 runs natively in a riscv64 Podman container under qemu-user, glibc (Debian) and musl (Alpine).
  - FreeBSD RV64 is cross-built on the host and its test binary runs in a FreeBSD 15.1 riscv64 VM under qemu-system (TCG).
  - The RV64 decoder, encoders, relocator and inline planner are pure computation and run on every host preset, as the ARM64 ones do.

## Non-goals

- RV32, RVE, big-endian.
- Zicfilp/Zicfiss (control-flow integrity). A target that starts with `lpad` (`AUIPC x0, imm`) is handled only because AUIPC with rd = x0 is copied as is; nothing else is done for CFI-enforced processes, and that is documented. No hardware or emulator in reach enforces it.
- Saving vector (RVV) state in the mid-hook context. RVV registers are caller-saved under the psABI, but a mid hook at an arbitrary address may interrupt live vector code; this is documented as the x86 context documents its limit.
- Vendor extensions (XThead, XSifive, XCV) beyond what Capstone decodes by default; an instruction Capstone cannot decode stops analysis with `errc::decode_failed` as on other arches.
- Windows (there is no Windows RV64).

## Decisions (controller calls under the standing goal; recorded for the user)

Reviewed with the user on 2026-12-07: t1 as the default inline-hook scratch register confirmed.

### Reach, scratch register and patch forms

RV64 has no direct branch with practical reach (`JAL` reaches +/-1 MiB, conditional branches +/-4 KiB) and no indirect branch without a register. So unlike ARM64, the default inline patch clobbers a register, under the same rule the parent spec gives for ARM64 veneers: only where the psABI makes it dead.

- **The scratch register is t1 (x6).** The psABI's `tail` pseudo-instruction is `AUIPC t1, hi; JALR x0, lo(t1)`, so every compiled tail call already clobbers t1 on the way into a function. t1 is therefore dead at every function entry under the psABI's call-clobber rules. A caller that GCC built with -fipa-ra (the default from -O2) may keep a caller-saved register live across a direct call to a locally binding callee whose clobbers it knows; any inline or call-site hook breaks such a caller on every architecture, because the destination may clobber the whole caller-saved set, so the t1 clobber adds nothing to it, and the inline_hook and call_site_hook docs state that limit once. t0 is not used (it is the alternate link register of `-msave-restore` millicode), and t2 is not used (GCC's static-chain register, and the Zicfilp landing-pad label).
- **`jump_form::rel32` on RV64** names the "medium" form: `AUIPC t1, hi; JALR x0, lo(t1)`, 8 bytes, +/-2 GiB, clobbering t1. For inline hooks it is the default and needs no opt-in, because inline hooks target function entries; the inline_hook docs say so on RV64. An inline hook on a non-entry address sets `options::scratch_register` (below), which then replaces t1 in the patch and is the only jump-back candidate: t3..t6 are not known dead there either. The trampoline must lie within +/-2 GiB of the target, as on x64, so `alloc::nearby` and `pool` work unchanged with a 2 GiB reach.
- **`jump_form::abs_indirect` on RV64**: `AUIPC t1, 0; LD t1, off(t1); JALR x0, 0(t1)`, then the smallest C.NOP/NOP pad that 8-aligns the literal, then `.quad dest`, at the target: 20 to 26 bytes depending on the target's alignment, any address, also clobbering only t1. It does not need `allow_scratch_clobber` either. `patch::abs_only` is available on RV64.
- **`jump_form::hot_patch`** stays x86-only. `patch::hot_patch_first` on RV64 lists only rel32.
- **Destination too far from the target** for rel32: as on x64, the trampoline starts with an absolute thunk to the destination (`AUIPC t1, 0; LD t1, 16(t1); JALR x0, 0(t1); pad; .quad dest`), and the patch jumps to the thunk.
- **The jump back** from the trampoline to `target + stolen` is `JAL x0` when it reaches (clobbering nothing), else the "medium" form through a scratch register R. R is the first of t1, t3, t4, t5, t6 that no stolen instruction references (reads or writes): such a register still holds its dead entry value at `target + stolen`. When every candidate is referenced, the hook fails with `errc::unsupported_instruction`. The same R serves every far-branch expansion in the relocated code (below). "Referenced" is a bit-level over-approximation computed from the instruction encoding (every rd/rs1/rs2 field position of the format, plus sp and ra for compressed forms that use them implicitly), so it never misses a use.
- **original()** returns the trampoline's relocated code entry; the trampoline does not start with `lpad` (CFI is a non-goal).
- **Patch padding.** Stealing whole instructions can leave the stolen range up to 2 bytes (with RVC) or up to 4 bytes longer than the patch. The rest is filled with `C.NOP` when the remainder is not a multiple of 4 (only possible when a compressed instruction was stolen, so RVC is present) and with `NOP` (`ADDI x0, x0, 0`) otherwise. The patch only needs 2-byte alignment; 32-bit instructions are 2-byte aligned under RVC.

### Mid hooks

Mid hooks target arbitrary addresses, where t1 may be live.

- **How the inline engine sees it.** A mid hook is an inner inline hook to its stub, as on the other arches. The inline engine's scratch register is t1 for inline hooks, `options::scratch_register` when set, and none for a mid hook without it. With no scratch register, RV64 `rel32` is `JAL x0` (4 bytes, +/-1 MiB) for the patch and the jump back alike, and every R-based relocation fails as stated below.
- **Default patch** at the target: `JAL x0, stub`, 4 bytes, no clobber. The stub (and its trampoline, allocated with it) must lie within +/-1 MiB of the target. Near memory at that distance is often unavailable; then the hook fails with the allocator's error, normally `errc::no_memory_in_range`, as on x64 and ARM64.
- **Opt-in long form.** A new field `options::scratch_register` (`std::uint8_t`, 0 = none, else the number of an x-register the user knows is dead at the target and after the stolen range; the library cannot check liveness, and rejects sp, gp and tp (2, 3, 4) and numbers above 31 with `errc::invalid_argument`) lets the patch use `AUIPC r, hi; JALR x0, lo(r)` (8 bytes, +/-2 GiB) and the jump back use the same register. `allow_scratch_clobber` keeps its ARM64 meaning and is ignored on RV64, where the inline rule above already covers entry hooks.
- **The stub** saves x1..x31, f0..f31 (64-bit, D extension), fcsr and pc on a 16-aligned frame below sp (the psABI has no red zone), calls `callback(context *, void *)`, restores everything, and resumes:
  - with `JAL x0, trampoline` when ctx.pc is unchanged (the trampoline is in the same allocation, so within reach), clobbering nothing;
  - through t1 when the callback changed ctx.pc. The changed path documents that t1 is clobbered, as ARM64 documents x16.
  - gp and tp are saved and restored but never written otherwise.
- **`shng::rv64::context`** holds named `std::uint64_t` fields `x0`..`x31` (x0 reads as 0), each in an anonymous union with its psABI name as a data member (`zero`, `ra`, `sp`, `gp`, `tp`, `t0`..`t6`, `s0`..`s11`, `fp` = s0, `a0`..`a7`), the same style as the ARM64 context's `x29`/`fp`; then `pc`, `f0`..`f31` as a 64-bit union (`f64`, `f32` low half, `u64`) with their psABI names (`ft0`..`ft11`, `fs0`..`fs11`, `fa0`..`fa7`) as union aliases, and `fcsr`. Registers are used as `ctx.a0`, never through accessor functions. The layout the stub produces is checked with `static_assert`. The stub is a `.S` source assembled by `tools/gen_stubs.py` with the clang integrated assembler (`--target=riscv64-linux-gnu -march=rv64gc`), into a checked-in `.inc`, as on the other arches.

### Relocator rules

All rules re-encode from the instruction bits; the decoder classifies. Compressed pc-relative instructions are first expanded to their 32-bit equivalent. R is the jump-back scratch register chosen above (inline hooks) or `options::scratch_register` (mid hooks); a mid hook without one cannot use any R-based expansion and fails with `errc::ip_relative_out_of_range` instead.

- `AUIPC rd, imm` with rd != x0: the value V = pc + (imm << 12) is rebuilt at the new address as `AUIPC rd, hi(V - pc'); ADDI rd, rd, lo(V - pc')` when V is within +/-2 GiB, else as `AUIPC rd, 0; LD rd, 12(rd)` aligned so the literal is 8-aligned, `JAL x0` over an 8-byte literal holding V. Both use only rd. A following `%pcrel_lo` partner (ADDI/LD/SD/JALR on rd) is not pc-relative and is copied as is, inside or outside the stolen range. The address the code uses is V plus its partner's low 12 bits, not V (an unrelaxed `call`, `tail` or `lla` is `AUIPC rd, 0` followed by its partner), so the check is on that address: when the partner is the instruction right after the AUIPC (in the stolen range or the first one past it) and its effective address lies inside the stolen range, the hook is refused, as ARM64 refuses an ADR value there. An AUIPC with no such partner is accepted.
- `AUIPC x0, imm` (a hint, and the Zicfilp `lpad` encoding): copied as is.
- `JAL rd, off` with rd != x0 (a call, or a millicode call through t0): kept when it reaches, else `AUIPC rd, hi; JALR rd, lo(rd)`, which uses only rd because rd receives the link anyway; beyond +/-2 GiB, `AUIPC rd, 0; LD rd, ...; JALR rd, 0(rd); .quad`. Clobber-free.
- `JAL x0, off` (`J`, `C.J`): kept when it reaches; else `AUIPC R, hi; JALR x0, lo(R)`; beyond +/-2 GiB the absolute literal form through R.
- `BEQ/BNE/BLT/BGE/BLTU/BGEU`, `C.BEQZ/C.BNEZ`: kept (as the 32-bit form) when the 12-bit field reaches; else the inverted branch skips over `JAL x0, target` while JAL reaches; else over the R form. Conditional targets are usually inside the function, so R is used only when no JAL can reach.
- `JALR`, `C.JR`, `C.JALR`: register-indirect, copied as is. `JALR x0` and `C.JR` end inline analysis.
- Any other instruction is not pc-relative and is copied as is (compressed ones stay 2 bytes).
- Branches into the stolen range are retargeted to their relocated copy, as on the other arches; a branch into the middle of a stolen instruction is refused.
- ip maps cover every emitted instruction boundary; literal words get no entry. Every emitted instruction maps back to its original instruction's start, except where the original has already taken effect: the taken path of an expanded conditional branch maps to the branch target, and the instructions after an expanded call's `JALR` map to the instruction after the call.
- A thread stopped inside the 8-byte patch on disable has run only an `AUIPC` into t1 (or R), which is dead, and is mapped back to the target.

### Decoder

`decode::isa::rv64` uses Capstone's RISCV module with `CS_MODE_RISCV64 | CS_MODE_RISCV_C | CS_MODE_RISCV_FD | CS_MODE_RISCV_A`, plus the bitmanip modes Capstone offers (Zba/Zbb/Zbs), since distributions build RV64GC and newer profiles use them. `insn` gains no new kind: AUIPC is `pc_rel_addr` (`reg` = rd), JAL is `rel_jump` or `rel_call` by rd, the branches are `cond_jump`, and `raw` holds the instruction word (the low 16 bits for a compressed one, with `length` 2). A new `insn` field `regs` (`std::uint32_t` bitmask over x0..x31) carries the over-approximated referenced registers. As with AArch64, the RISCV module is also compiled on every host for test builds.

### Thread policies

- `linux_signal_stop` remaps `uc_mcontext.__gregs[REG_PC]` (index 0, the same on glibc and musl).
- `freebsd_signal_stop` remaps `uc_mcontext.mc_gpregs.gp_sepc`.

### Memory policies and the OS layer

- `linux_raw_syscall` gains an RV64 path: `ecall` with a7 = 226 (`mprotect`, the generic syscall table), a0..a2 the arguments, a0 the result (negative errno). The kernel preserves every other register; the implementer confirms this against `arch/riscv/kernel/entry.S` and states it in the code.
- `freebsd_raw_syscall` gains an RV64 path: `ecall` with t0 = `SYS_mprotect` (74). The implementer reads `sys/riscv/riscv/trap.c` and `vm_machdep.c` (releng/15.1) for which registers carry the number, the error flag and the two return values, and declares exactly those as outputs or clobbers, as was done for amd64 and arm64.
- **icache.** On Linux, `os::flush_icache` uses the `riscv_flush_icache` syscall (259) with flags 0, which reaches every hart of the process (a local `FENCE.I` would not reach frozen threads on other harts); it does not rely on libgcc's or compiler-rt's `__clear_cache`, whose RV64 implementation depends on a libc symbol musl may not provide. On FreeBSD (releng/15.1) there is no system call for it: `sysarch` on riscv returns `ENOTSUP` for every request (`sys/riscv/riscv/sys_machdep.c`), and compiler-rt's `__clear_cache` has no FreeBSD riscv branch and reaches `compilerrt_abort()`, so `__builtin___clear_cache` would abort the process. `membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE)` runs `FENCE.I` only on the harts in the pmap's active set at the time of the call, which can leave out the hart a sleeping (frozen) thread last ran on, and `pmap_activate_sw` issues no `FENCE.I` when a thread is later switched back in. What does reach every hart is the pmap: `pmap_enter` calls `pmap_sync_icache` for every mapping it enters with `VM_PROT_EXECUTE`, which runs `FENCE.I` locally and, after a data fence, `sbi_remote_fence_i` on every other hart of the system (`sys/riscv/riscv/pmap.c`). So `os::flush_icache` on FreeBSD RV64 maps a fresh anonymous read-execute page, reads one byte of it so the fault enters it through `pmap_enter` with the entry's R|X protection, and unmaps it. It flushes the whole instruction cache of every hart whatever the range, at the cost of an mmap, a fault, an SBI round and a munmap per call. The limit is that it rests on how the riscv pmap enters executable mappings, not on a documented interface; if the page cannot be mapped, only the calling hart runs `FENCE.I`. `mprotect` does not help on its own: `pmap_protect` only removes permissions, and the sync on the write fault inside `posix_mprotect::write` comes before the bytes are written. `freebsd_procfs_mem` writes are synced by the kernel as well (`proc_rwmem` calls `vm_sync_icache` after writing to an executable page, `sys/kern/sys_process.c`), and the flush runs after them anyway.
- **max_address.** Linux RV64 uses Sv39 (user space below 2^38), Sv48 (below 2^47) or Sv57, and the kernel caps default mmap at Sv48 unless asked higher. So `max_address` is `min(1 << 47, bit_ceil(end of the highest mapping)) - page`, or `(1 << 38) - page` if the mappings cannot be read, the same shape as ARM64. FreeBSD RV64 is the same formula over the vmmap walk: `sys/riscv/include/vmparam.h` puts the end of user space at 2^38 under Sv39 (the default) and 2^47 under Sv48 (`vm.pmap.mode=1`), with the shared page just below it, and FreeBSD has no Sv57.
- **ELF.** GOT hooks use `R_RISCV_JUMP_SLOT` (5) and `R_RISCV_64` (2). The FreeBSD and Linux headers name them the same; the implementer checks.

### Call-site hooks

Call-site hooks on RV64 rewrite two site shapes:

- `JAL ra, off` (4 bytes): kept direct when the new destination is within +/-1 MiB, else the site is pointed at a near thunk (`AUIPC t1, 0; LD t1, 16(t1); JALR x0, 0(t1); pad; .quad dest`) within +/-1 MiB of the site. t1 is dead at the callee's entry under the psABI's call-clobber rules, so the thunk may use it. If no thunk fits within reach, the hook fails with the allocator's error, normally `errc::no_memory_in_range`. As on ARM64, the thunk is never freed once published, and resetting the hook retargets its literal with one aligned 8-byte store.
- `AUIPC ra, hi; JALR ra, lo(ra)` (the unrelaxed `call`, 8 bytes): re-encoded in place for a destination within +/-2 GiB, else pointed at a thunk as above (within 2 GiB). A thread frozen between the two words has run only the AUIPC into ra, which the JALR overwrites, so it is mapped back to the site.

### Build and test infrastructure

- **Linux containers.** `tools/rv64-container.sh <preset> [debug|release] [ctest args]`, like `tools/arm64-container.sh`, runs a preset in a riscv64 Podman image under qemu-user. Two images: `localhost/shng-rv64-build` from `tools/rv64.Containerfile` (Debian trixie: gcc, clang, lld, cmake, ninja) and `localhost/shng-rv64-musl-build` from `tools/rv64-musl.Containerfile` (Alpine). Presets `linux-rv64-gcc`, `linux-rv64-clang` (glibc) and `linux-rv64-musl-gcc`.
- **musl on x64.** `tools/musl-container.sh` and `tools/musl.Containerfile` (Alpine, native x86_64, no emulation) run presets `linux-x64-musl-gcc` and `linux-x64-musl-clang`. The x86 (i386) musl build is out of scope.
- **FreeBSD RV64.** Cross-built on the host: a toolchain file `cmake/toolchains/freebsd-rv64.cmake` targets `riscv64-unknown-freebsd15.1` with the host clang and lld against a sysroot extracted from the official `base.txz` for riscv64 15.1-RELEASE, cached under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd/`. Preset `freebsd-rv64-clang`. `tools/freebsd-vm.sh` gains a `riscv64` arch that boots the official `FreeBSD-15.1-RELEASE-riscv-riscv64-ufs.qcow2` image with the host's EDK2 RISC-V firmware under qemu-system-riscv64. There is no cloud-init image for riscv64, so the script provisions the guest once over the serial console (log in as root, add the ssh key, enable sshd, mount procfs), and later runs copy the cross-built test binary into the guest and run it directly (no cmake in the guest: Catch's own runner, plus each `add_test` aggregate's command line). Only official FreeBSD artifacts are downloaded.
- **CI.**
  - `linux-rv64`: an ubuntu runner registers qemu-user (binfmt) and runs the glibc and musl presets in their containers.
  - `linux-musl`: an Alpine container job on ubuntu, native x86_64.
  - The `freebsd` job gains a `{release: 15.1, arch: riscv64}` leg. The runner cross-builds with the same toolchain file and sysroot, and the vmactions guest runs the binary. That leg excludes the same 192-thread timing case as the aarch64 leg, for the same reason (emulated guest), and runs Debug in full plus Release `memory|threads`.

### Process rule carried from step 4

Code with inline asm, syscalls or signal handling is gated in Release as well as Debug, in the containers and in the VM.

## Verification

- Host: RV64 decoder, encoder, relocator and inline-planner unit tests on every host preset.
- Containers: `linux-rv64-gcc`, `linux-rv64-clang`, `linux-rv64-musl-gcc` full ctest, Debug and Release; `-R threads --repeat until-fail:5` on one of them; `linux-x64-musl-gcc` and `linux-x64-musl-clang` full ctest, Debug and Release.
- FreeBSD RV64 VM: the full test binary, Debug and Release (the 192-thread case may be excluded under TCG, with the measured reason).
- The full step-1..4 matrix stays green: Linux host x64/x86 presets, the ARM64 container, the FreeBSD amd64 VM.
- clang-format and clang-tidy clean, including the RV64 target for RV64-only sources.
