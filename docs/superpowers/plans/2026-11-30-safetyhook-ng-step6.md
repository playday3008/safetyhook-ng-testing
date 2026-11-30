# safetyhook-ng Step 6 Implementation Plan (ARM32: A32 and Thumb-2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring every non-PE hook type and policy to 32-bit ARM (ARMv7-A, hard-float EABI) on Linux (glibc and musl) and FreeBSD, for both A32 and Thumb-2 code.

**Architecture:** Each arch-specific piece gets an ARM32 counterpart behind `SHNG_ARCH_ARM32`, in `src/arch/arm32/` shaped like `src/arch/arm64/` and `src/arch/rv64/`. The pieces are decoder classification for two instruction sets, encoders, relocator, inline planner, mid-hook stub and context, thread-context pc, raw syscalls, icache flush, max_address and ELF relocation types. The instruction set of every address comes from its bit 0. The decoder, encoders, relocator and planner are pure computation and also build and run on every host test preset.

**Tech Stack:** As in step 1.
- Linux ARM32 runs in armv7 Podman images under qemu-user: Debian trixie armhf for glibc, Alpine armv7 for musl.
- FreeBSD ARM32 is cross-built on the host with clang and lld. The sysroot comes from the official arm64 15.1 `base.txz` and `lib32.txz`. Its test binary runs as a freebsd32 process in the step 3 aarch64 VM.

**Spec:** `docs/superpowers/specs/2026-11-30-safetyhook-ng-step6-design.md`. Parent specs:
- `2026-11-28-safetyhook-ng-design.md`;
- `2026-11-29-safetyhook-ng-step3-design.md` (ARM64 shapes);
- `2026-11-29-safetyhook-ng-step4-design.md` (FreeBSD);
- `2026-11-30-safetyhook-ng-step5-design.md` (the RV64 shapes, the cross-built FreeBSD VM flow and the container runner this step mirrors).

## Global Constraints

- Every step-1..5 global constraint applies:
  - C++23, `-fno-exceptions -fno-rtti` clean, no global constructors (`constinit`), all heap through the heap hook.
  - Allocate before freezing, free after. `M::prepare()` runs before freezing.
  - No heap use and no userspace lock while any thread is frozen; syscalls are allowed.
  - Every write to code is followed by an instruction-cache flush that reaches every core of the process.
  - IPs are remapped only when `fn` succeeded.
  - Shared POSIX code lives once under `src/os/posix/` and `src/policy/posix/`.
- On ARM32, generated code clobbers no register: patches, trampoline exits, thunks, call-site thunks and the mid-hook stub's resume all load pc from memory. Far calls in relocated code write only `lr`, which the call writes anyway.
- Bit 0 of a target, destination, site or mid-hook address selects Thumb. `original()` and thunks preserve it, and every state-changing jump is an interworking one.
- Linux, Windows and FreeBSD behaviour on x86/x64/ARM64/RV64 does not change. Every existing test passes unchanged, apart from moves and renames.
- Code with inline asm, syscalls or signal handling is gated in Release as well as Debug.
- clang-tidy runs on ARM32-only sources with an ARM32 compile database (`--target=armv7a-linux-gnueabihf` against the armhf image's sysroot is acceptable).
- Downloaded images, sysroots, overlays and keys live outside the repository, under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/`.
- ASCII only in code, comments, commits and docs. Conventional Commits. Never push.

## Review Focus

1. **Cross-state destinations.** A Thumb target hooked with an A32 destination (and the reverse) must reach the destination through an interworking thunk. `original()` must come back with bit 0 set for a Thumb target and run the relocated code in Thumb state. Covered in Task 4.
2. **T32 pc alignment.** Literal loads, `ADR` and `BLX imm` read `Align(pc, 4)`, so a T32 instruction at a 2-mod-4 address computes a different base than one at a 4-aligned address. The 10-byte `abs_indirect` patch is used at a 2-mod-4 target. Covered in Tasks 3 and 4 (both alignments).
3. **IT blocks.** An `IT` whose block crosses the patch boundary extends the stolen range to the block's end. A pc-relative instruction inside the block is `unsupported_instruction` with the target unpatched. A thread stopped inside a stolen IT block is remapped and keeps a valid ITSTATE. Covered in Tasks 3, 4 and 5.
4. **D16 CPUs.** With the stub's D32 flag clear, the mid-hook stub never touches d16..d31, and those context fields read as zero. Covered in Task 6 (a forced-flag test).
5. **Thread freezing under qemu-user.**
   - A thread stopped between the two halfwords of a T32 patch, or inside a 10-byte form, is remapped on disable.
   - `signal_stop` keeps the T bit.
   - The threads tests pass `--repeat until-fail:5`.

   Covered in Task 5.

---

### Task 1: ARM32 build environment

**Files:**
- Create: `tools/arm32-container.sh`, `tools/arm32.Containerfile`, `tools/arm32-musl.Containerfile`.
- Modify:
  - `include/safetyhook-ng/config.hpp`;
  - `cmake/deps/capstone.cmake`;
  - `CMakePresets.json`;
  - the tests that are arch-specific (guards only).

Details:
- **`config.hpp`.**
  - Admits `SHNG_ARCH_ARM32` with `SHNG_OS_LINUX` or `SHNG_OS_FREEBSD` only.
  - Has `#error` unless all of these hold: ARMv7-A or later (`__ARM_ARCH >= 7` and `__ARM_ARCH_PROFILE == 'A'`), the hard-float ABI (`__ARM_PCS_VFP`), and little-endian.
  - Until Tasks 3-6 land, inline, mid and call-site creation on ARM32 returns `errc::unsupported_instruction`. The decoder and the per-arch `#error` branches get ARM32 stubs. Every other hook type works.
- **`capstone.cmake`.**
  - Enables the ARM module for an ARM32 target and whenever `SHNG_BUILD_TESTS` is set.
  - The system-Capstone path probes a Capstone-6-only ARM name, the way it now probes RISC-V. It enables ARM only when it is needed, and fails with a clear "Capstone 6 is required for ARM32" message when it is needed and missing.
- **`tools/arm32-container.sh <preset> [debug|release] [ctest args]`** is built on `tools/container-run.sh`, with `--arch arm --variant v7`.
  - Images: `localhost/shng-arm32-build` from `tools/arm32.Containerfile` (Debian trixie armhf: cmake, ninja-build, g++, clang, lld, llvm, clang-tools, git, python3), and `localhost/shng-arm32-musl-build` from `tools/arm32-musl.Containerfile` (Alpine armv7) for `linux-arm32-musl-*`.
  - It accepts only `linux-arm32-*` presets and sets `SHNG_TEST_UNDER_QEMU=1`.
- **Presets** `linux-arm32-gcc`, `linux-arm32-clang` and `linux-arm32-musl-gcc`, with `SHNG_REQUIRE_PROCESSOR` matching the container's `uname -m` (state it in the report).

- [ ] `tools/arm32-container.sh linux-arm32-gcc debug` configures, builds and runs ctest. Every test that is not arch-specific passes. The same holds for `linux-arm32-musl-gcc`.
- [ ] The host presets (linux-x64-clang, linux-x64-gcc, linux-x86-gcc) still pass in full.
- [ ] Commit `build: add ARM32 presets and container runner`.

### Task 2: ARM32 decoder

**Files:**
- Modify: `src/decode/decoder.hpp`, `src/decode/capstone.cpp`, `include/safetyhook-ng/detail/insn.hpp`, `tests/test_decode.cpp` (ARM32 section).

**Interfaces:**
- **New ISAs:** `decode::isa::arm` and `decode::isa::thumb` (appended). On ARM32 `native_isa()` returns `arm`, and a helper `isa_for(std::uintptr_t address)` returns `thumb` for bit 0 set. Capstone modes are `CS_MODE_ARM` and `CS_MODE_THUMB`.
- **`raw`** holds the instruction: the A32 word; for T32 the first halfword in bits 15:0 and, for a 32-bit instruction, the second halfword in bits 31:16. `length` is 2 or 4.
- **`cond`** carries the condition field for A32 (every instruction) and for T32 `B<c>`; it is 14 (AL) when unconditional.
- **`reg`** is Rt for literal loads, Rd for `ADR`/`ADD pc` forms, and Rn for `CBZ`/`CBNZ`.
- **New `insn` fields:**
  - `bool thumb`;
  - `std::uint8_t it_mask` (nonzero only on an `IT` instruction: the number of instructions in its block, 1-4);
  - `std::uint8_t literal_size` (1, 2, 4 or 8 bytes read by a literal load; 0 otherwise).

ARM32 classification:

| Instruction | kind | Notes |
|---|---|---|
| A32 `B<c>`, T32 `B` (T1..T4) | rel_jump (AL) or cond_jump | `target` = destination; `ends_flow` for AL |
| A32 `BL<c>`, `BLX imm`; T32 `BL`, `BLX imm` | rel_call | `target` = destination with bit 0 set when the callee state is Thumb |
| `CBZ`, `CBNZ` | cond_jump | `reg` = Rn |
| `LDR*`/`LDRD`/`VLDR` `[pc, #imm]` | pc_rel_load | `target` = the literal's address; `literal_size`; `simd_literal` for `VLDR` |
| `PLD`/`PLI` `[pc, #imm]` | pc_rel_load | `literal_size` 0 |
| `ADR`, A32 `ADD`/`SUB rd, pc, #imm` | pc_rel_addr | `target` = the value; `ends_flow` when rd = pc |
| `IT` | plain | `it_mask` |
| Any other instruction reading pc as an operand | unsupported | |
| `BX`, `POP`/`LDM` with pc, `MOV pc`, non-literal `LDR pc` | indirect_branch or ret | `ends_flow` |
| Everything else | plain | |

- [ ] Host tests, one per row with real encodings in both A32 and T32, plus:
  - a 2-mod-4 T32 literal load computes its target from `Align(pc, 4)`;
  - a 16-bit T32 instruction decodes with length 2;
  - a 2-byte buffer holding the first half of a 32-bit T32 instruction fails without reading past it;
  - `isa_for` follows bit 0.
- [ ] Commit `feat(arm32): decode A32 and Thumb-2 instructions`.

### Task 3: ARM32 encoders and relocator

**Files:**
- Create: `src/arch/arm32/{jumps,relocate}.{hpp,cpp}` (compiled on every arch when `SHNG_BUILD_TESTS` is set, and on ARM32 always), `tests/test_arm32_relocate.cpp`.

**Interfaces (namespace `shng::detail::arm32`):**
- **Reach predicates:** `fits_b_a32(from, to)` (+/-32 MiB), `fits_b_t32(from, to)` (+/-16 MiB), `fits_bcond_t32(from, to)` (+/-1 MiB), `fits_bl(from, to, thumb)`.
- **Encoders:**
  - `encode_b(from, to, thumb)`;
  - `encode_bl(from, to, from_thumb, to_thumb)`, which gives BL or BLX imm and fails when T32 BLX needs a 4-aligned destination that is not;
  - `encode_abs_jump(at, to, thumb) -> std::span<const std::uint8_t>`, or a small fixed buffer type with its length: the A32 8-byte form, or the T32 8- or 10-byte form by the alignment of `at`. `to` carries its state in bit 0.
- **Constants:** `k_nop_a32`, `k_nop_t16`.
- **`relocate(std::span<const decode::insn>, std::uintptr_t dest, std::span<const std::uint8_t> literal_source) -> std::expected<relocated, error>`.**
  - `literal_source` lets the relocator read literal bytes: the original bytes for literals inside the stolen range, and a reader for those outside it. Choose the simplest shape that host tests can feed, and state it.
  - `relocated` has the same fields as the ARM64 one plus the literal pool. Size it for the worst-case expansion and state the per-instruction bound in the header.
- **Rules:** the spec's "Relocator rules" section, exactly, including IT blocks and the inverted-condition rule.

- [ ] Write host-run tests that relocate decoded encodings to a far `dest` and re-decode the output, for A32 and T32 at both alignments:
  - `B<c> far uses an inverted branch over the far form`. Check both paths.
  - `T32 16-bit B widens before going far`.
  - `CBZ far`.
  - `BL far writes lr with the caller state and loads pc`, A32 and T32. The T32 lr value has bit 0 set.
  - `BLX imm keeps the state change`.
  - `literal loads read a pool copy`: LDR, LDRH, LDRSB, LDRD and VLDR, with a literal inside and outside the stolen range, plus `LDR pc literal`.
  - `ADR becomes a pool value`, including the T32 2-mod-4 case, and `ADD pc, pc, #imm becomes a far jump`.
  - `PLD becomes NOP`.
  - `IT block copied verbatim`, and `pc-relative inside IT refused`.
  - `TBB refused`.
  - `internal branch retargeted`, and `branch into the middle of an instruction refused`.
  - `ip maps cover every 2-byte boundary in T32 and 4-byte in A32`.
- [ ] Commit `feat(arm32): add A32 and Thumb-2 encoders and relocator`.

### Task 4: ARM32 inline engine and Linux OS layer

**Files:**
- Create: `src/arch/arm32/inline_plan.{hpp,cpp}` (pure and host-tested), `tests/test_arm32_inline_plan.cpp`.
- Modify:
  - `src/engine/inline_engine.cpp`;
  - `include/safetyhook-ng/policy/patch.hpp`: ARM32 forms are `prefer_rel32` = `{rel32, abs_indirect}`, `abs_only` = `{abs_indirect}`, `hot_patch_first` = `{rel32, abs_indirect}`;
  - `include/safetyhook-ng/options.hpp`: note that `allow_scratch_clobber` and `scratch_register` have no effect on ARM32;
  - `include/safetyhook-ng/inline_hook.hpp`: the ARM32 paragraph, the Thumb bit and the IT-block limit;
  - `src/os/linux/os.cpp`: max_address per the spec, and flush_icache via the `cacheflush` syscall with a local fallback;
  - `tests/test_inline_hook.cpp` and `tests/test_os.cpp` (ARM32 cases).

Behaviour (spec "Patch forms"):
- **Analysis.** The planner analyzes in the target's state. It steals for `rel32` (4 bytes) or `abs_indirect` (8 or 10 bytes), extended to the end of an IT block, and pads T32 remainders with `BF00`.
- **Trampoline layout:**
  1. the interworking destination thunk, when the destination is out of `rel32` reach or in the other state;
  2. the relocated code, which is `original()`'s entry, with bit 0 set for Thumb;
  3. the literal pool;
  4. the jump back.
- **Disable.** Disable maps send a thread inside the patch back to the target.

- [ ] Host tests for `arm32::analyze`/`plan`:
  - patch bytes and trampoline layout for A32 and T32, with near and far destinations;
  - the 10-byte form at a 2-mod-4 target;
  - a cross-state destination going through the thunk;
  - IT extension.
- [ ] Container tests (glibc), in both states via `[[gnu::target("arm")]]` and `("thumb")`:
  - hooks a compiled function;
  - hooks a code_buffer function whose stolen bytes hold a literal load and an `ADR`;
  - a conditional branch in the stolen bytes, taken and not taken;
  - a Thumb target with an A32 destination and the reverse;
  - `abs_only` at a 2-mod-4 Thumb target;
  - trampoline allocation failure gives a clear error with the target unchanged;
  - `max_address` matches the formula on the container's layout;
  - pointer, VMT and GOT hooks work, with GOT relocation types per the spec.
- [ ] Commit `feat(arm32): hook functions on ARM32`.

### Task 5: ARM32 Linux thread and memory policies, call-site hooks

**Files:**
- Modify:
  - `src/policy/linux/signal_stop.cpp`: `uc_mcontext.arm_pc`;
  - `src/policy/linux/memory.cpp`: ARM32 `svc #0` mprotect with r7 = 125. Read `arch/arm/kernel/entry-common.S` and cite what the kernel preserves;
  - `src/os/posix/elf.cpp`: ARM relocation types;
  - `src/engine/call_site_engine.cpp`: ARM32 sites per the spec;
  - `tests/test_call_site_hook.cpp`, `tests/test_memory_policy_linux.cpp`, `tests/support/signal_stop_support.hpp` (ARM32 branches).

- [ ] Container tests:
  - the existing thread and memory tests pass with `-R threads --repeat until-fail:5`;
  - a Thumb thread spinning across a T32 patch's halfwords, and one inside a stolen IT block, are mapped back on disable with the T bit kept;
  - `linux_raw_syscall` passes in Debug and Release;
  - call-site hooks rewrite A32 and T32 `BL` and `BLX imm` sites, direct and through a thunk, including a cross-state destination and a T32 `BLX` to an unaligned A32 destination (through a thunk), and reset restores them.
- [ ] Full container suite on `linux-arm32-gcc`, `linux-arm32-clang` and `linux-arm32-musl-gcc`, Debug and Release.
- [ ] Commit `feat(arm32): freeze threads, protect memory and hook call sites on ARM32`.

### Task 6: ARM32 mid-hook stub and context

**Files:**
- Create: `include/safetyhook-ng/arch/arm32/context.hpp`, `src/arch/arm32/stubs/mid_eabihf.S`, `src/arch/arm32/stubs/mid_stubs.inc` (generated, committed), `tests/test_arm32_stubs.cpp` (layout static_asserts).
- Modify: `tools/gen_stubs.py` (armv7 target), `include/safetyhook-ng/context.hpp`, `include/safetyhook-ng/mid_hook.hpp` (ARM32 reach note: never fails for reach), `src/engine/mid_engine.cpp` (the D32 flag from `HWCAP_VFPD32`, the Thumb entry), `tests/test_mid_hook.cpp` (ARM32 section).

Contract: the spec's "Mid hooks" section.
- `ctx.pc` starts as the resume address with bit 0 clear, and `ctx.cpsr` bit 5 as the target's state. Resume loads pc from memory on both paths and clobbers nothing.
- `sp` is the entry value. Changing it has no effect, which is documented.

- [ ] Container tests, in both states:
  - modify r0 before resume, and read an argument register;
  - write d0 as a double;
  - redirect via `pc`, including into the other state by flipping `cpsr` bit 5;
  - every GPR round-trips after a pc redirect and when pc is unchanged;
  - a capturing lambda;
  - the observer kind;
  - with the D32 flag forced clear, d16..d31 are untouched and read as zero.
- [ ] The CI stubs check (`gen_stubs.py` regenerate and diff) passes for all arches.
- [ ] Commit `feat(arm32): add the ARM32 mid-hook stub`.

### Task 7: FreeBSD ARM32

**Files:**
- Create: `cmake/toolchains/freebsd-arm32.cmake`.
- Modify:
  - `src/os/freebsd/os.cpp`: max_address per the spec, and icache via `sysarch(ARM_SYNC_ICACHE)` with a local fallback;
  - `src/policy/freebsd/memory.cpp`: the ARM32 `svc` trap with the registers the kernel sources show;
  - `src/policy/freebsd/signal_stop.cpp`: `mc_gregset[_REG_PC]`;
  - `tools/freebsd-vm.sh`: an `armv7` mode that reuses the aarch64 VM, assembles the sysroot and copies in and runs the binary;
  - `CMakePresets.json`: `freebsd-arm32-clang`;
  - `include/safetyhook-ng/policy/memory_freebsd.hpp` (doc).

Details:
- **Read first.** In freebsd-src releng/15.1, read the following before writing the trap, and cite each in the report:
  - `sys/arm/arm/syscall.c` and `sys/arm/arm/exception.S`, the native ABI;
  - the freebsd32 AArch32 syscall and signal paths on arm64: `sys/arm64/arm64/freebsd32_machdep.c`, `trap.c`, `exception.S`;
  - both `sysarch` implementations for `ARM_SYNC_ICACHE`;
  - the user-space limits (`VM_MAXUSER_ADDRESS` for armv7, the freebsd32 limit on arm64).
- **Sysroot.** It is assembled from `https://download.freebsd.org/releases/arm64/aarch64/15.1-RELEASE/base.txz` (headers) and `lib32.txz` (armv7 libraries, crt objects), checksum-verified and cached.
  - If the ARM machine headers are missing, extract `/usr/include` from `FreeBSD-15.1-RELEASE-arm-armv7-GENERICSD.img.xz` with the aarch64 guest, mounting it read-only.
  - The toolchain file uses the host clang and lld with `--target=armv7-unknown-freebsd15.1-gnueabihf` and `--sysroot`.
- **Running.** `tools/freebsd-vm.sh armv7 freebsd-arm32-clang [debug|release] [catch args]` boots the existing aarch64 VM, checks that `-cpu` supports AArch32 EL0 (switch to a CPU model that does if `max` does not, aarch64 legs unchanged otherwise), copies the binary and its GOT-test DSOs at the mirrored path, and runs it plus each `add_test` aggregate's command line.

- [ ] The FreeBSD ARM32 test binary passes in Debug and Release (`memory` and `threads` at least in Release). The 192-thread case may fail under TCG; report the measured time and do not change its bound.
- [ ] `tools/freebsd-vm.sh aarch64 freebsd-arm64-clang debug` still passes in full.
- [ ] Commit `feat(freebsd): support ARM32 on FreeBSD`.

### Task 8: CI, module and documentation

**Files:**
- Modify:
  - `.github/workflows/build.yml`;
  - `module/safetyhook-ng.cppm`: ARM32 names `shng::arm32::context`, and `patch::abs_only` on ARM32;
  - `tests/consumer/noexcept_consumer.cpp`: an ARM32 arm that instantiates the `abs_only` inline hook and a Thumb-target mid hook;
  - `tests/consumer/module_consumer.cpp`: ARM32 asserts;
  - the parent design doc's platform, policy and branch-reach tables.

Details:
- **`linux-arm32` job:** registers qemu-user binfmt with the same pinned action as `linux-rv64`, and runs `linux-arm32-gcc` and `linux-arm32-clang` (Debug and Release) and `linux-arm32-musl-gcc` (Debug) in their images.
- **`freebsd` job:** an armv7 leg that cross-builds on the runner with the same toolchain file and sysroot, and runs the binary in the vmactions aarch64 guest. It excludes the 192-thread case by name, with the same comment as the other emulated legs, and runs Debug in full plus Release `memory|threads`.
- **Validation:** check the YAML with `python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))'` and actionlint.

- [ ] The noexcept and module consumers build and pass in the ARM32 glibc container.
- [ ] Commit `ci: build and test ARM32`.

## Execution notes

Tasks run sequentially. Tasks 1-6 build on each other, and Task 7 needs Tasks 1-6. Container runs under qemu-user are slow: run focused ctest subsets while iterating, and the full suite once per task. Run the ARM32, RV64 and ARM64 containers and the VMs one at a time.
