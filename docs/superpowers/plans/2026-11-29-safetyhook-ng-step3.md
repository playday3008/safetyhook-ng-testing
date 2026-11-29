# safetyhook-ng Step 3 Implementation Plan (ARM64)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring every step-1/2 hook type and policy to AArch64 on Linux and Windows.

**Architecture:** Each arch-specific piece gets an ARM64 counterpart behind `SHNG_ARCH_ARM64`: decoder classification, the relocator and encoders, the jump forms and thunks, the mid-hook stub and context, the thread-context IP field, and the raw syscall. The pure-computation parts (decoder, encoders, relocator) also build and run on x86/x64 test hosts.

**Tech Stack:** As in step 1. Linux ARM64 runs inside the aarch64 Podman image `localhost/shng-arm64-build` (Fedora 44, clang 22, gcc 16, cmake 4.3) under qemu-user. Windows ARM64 cross-builds with clang-cl and msvc-wine's arm64 libraries.

**Spec:** `docs/superpowers/specs/2026-11-29-safetyhook-ng-step3-design.md`. Parent specs: `2026-11-28-safetyhook-ng-design.md` and `2026-11-29-safetyhook-ng-step2-design.md`.

## Global Constraints

- Every step-1 and step-2 global constraint applies, including the later rulings:
  - Windows default threads = `win_suspend_all<>`.
  - `alloc::nearby`.
  - `lock_timeout_ms`.
  - Misaligned 4-byte slot words allowed on x86/x64 only.
  - Allocate before freezing, free after.
  - `M::prepare()` runs before freezing.
- On ARM64, no generated code may clobber a register unless the step-3 spec allows it explicitly. The allowed cases are x16 in thunks and veneers that leave the function, and x16/x17 behind `options::allow_scratch_clobber`.
- Every write to code is followed by an instruction-cache flush, which is mandatory on ARM64.
- Inline-hook trampolines put `BTI jc` (`D50324DF`) at original()'s entry, after the destination thunk when there is one, since original() is reached through `BLR`. Mid-hook stubs begin with `BTI j` (`D503249F`).

## Review Focus

1. **A function whose stolen bytes contain `ADRP`/`ADR`/`LDR literal`** (common in ARM64 prologues). The relocated code must compute the same values and clobber nothing. Covered in Task 3, executed in Task 5.
2. **A conditional branch inside the stolen bytes whose target lies outside the trampoline's reach.** The relocator must use the inverted-skip form, and taken and not-taken must both behave correctly. Covered in Task 3.
3. **Trampoline allocation fails within +/-128 MiB.** This must surface as a clear `no_memory_in_range` / `ip_relative_out_of_range` with the target unpatched, never a silent far form. Covered in Task 4.
4. **A mid-hook callback that changes `ctx.pc`.** The stub must resume at the new pc, and with `pc` unchanged it must clobber nothing (all 31 GPRs and q0-q31 round-trip). Covered in Task 6.
5. **Thread freezing on ARM64 Linux under qemu.** `signal_stop` must remap `pc`. The threads tests must pass `--repeat until-fail:5` in the container. Covered in Task 7.

---

### Task 1: ARM64 build environment

**Files:**
- Create: `tools/arm64-container.sh`, `cmake/toolchains/msvc-wine-clang-cl-arm64.cmake`.
- Modify: `CMakePresets.json`, `cmake/deps/capstone.cmake`, `include/safetyhook-ng/config.hpp`, `.github/workflows/build.yml`.

Details:
- `config.hpp` accepts `SHNG_ARCH_ARM64` with `SHNG_OS_WINDOWS` or `SHNG_OS_LINUX`. The library compiles on ARM64, but arch-specific features are unimplemented: inline/mid/call-site creation returns `errc::unsupported_instruction` until Tasks 3-6.
- `capstone.cmake` enables `CAPSTONE_AARCH64_SUPPORT` when the target is aarch64/ARM64, or when `SHNG_BUILD_TESTS` is set on any host.
- `tools/arm64-container.sh <preset> [debug|release] [ctest-args...]` runs `podman run --rm --arch arm64 -v "$repo":/src:Z -w /src localhost/shng-arm64-build`. Inside, it configures, builds and runs ctest for `<preset>` in `build/<preset>`. If the image is missing, it builds it from `tools/arm64.Containerfile` (Fedora 44 plus cmake, ninja-build, clang, lld, llvm, gcc-c++, libstdc++-devel, git, python3).
- Presets:
  - `linux-arm64-gcc` and `linux-arm64-clang`, native configure inside the container.
  - `wine-arm64`, msvc-wine clang-cl arm64, build only. Its test preset is marked disabled or skipped with a comment.
- CI jobs:
  - `ubuntu-24.04-arm` running linux-arm64-gcc and linux-arm64-clang, Debug and Release.
  - `windows-11-arm` running a ClangCL ARM64 preset `windows-arm64`.

- [ ] `tools/arm64-container.sh linux-arm64-gcc debug` configures, builds and runs ctest. All existing tests that are not arch-specific pass. Arch-specific tests are compiled out on ARM64 with `#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)` guards plus a SKIP note where a whole file is x86-only.
- [ ] The `wine-arm64` build succeeds.
- [ ] Commit `build: add ARM64 presets, container runner and CI jobs`.

### Task 2: AArch64 decoder

**Files:**
- Modify: `src/decode/decoder.hpp`, `src/decode/capstone.cpp`, `include/safetyhook-ng/detail/insn.hpp`, `tests/test_decode.cpp` (new section).

New in the decoder:
- `isa::aarch64`.
- `kind` gains `pc_rel_addr` (ADR/ADRP) and `pc_rel_load` (LDR/LDRSW/PRFM literal; SIMD literal flagged through `insn.simd_literal`). Both are appended.
- `insn` gains a `std::uint32_t raw` field (the 4-byte word, little-endian) and `std::uint8_t reg` (Rd/Rt for ADR/ADRP/LDR literal; Rt for CBZ/TBZ). Existing fields keep their x86 meaning.

AArch64 classification:

| Instruction | kind | Notes |
|---|---|---|
| B | rel_jump | |
| BL | rel_call | |
| B.cond | cond_jump | `cond` = cc |
| CBZ/CBNZ, TBZ/TBNZ | cond_jump | Extra fields: `raw`, `reg` |
| ADR/ADRP | pc_rel_addr | `target` = computed value |
| LDR literal, LDRSW, PRFM | pc_rel_load | `target` = address |
| BR/BLR | indirect_branch | |
| RET | ret | |
| Everything else | plain | |

`ends_flow` is true for B, BR and RET. It is false for BL and BLR, which return.

- [ ] Write a table test that decodes AArch64 words on every host, using the AArch64 module from Task 1, and checks kind, target, reg and cond for each row above, plus a malformed word.
- [ ] Commit `feat(arm64): classify AArch64 instructions in the decoder`.

### Task 3: ARM64 encoders and relocator

**Files:**
- Create: `src/arch/arm64/{jumps,relocate}.{hpp,cpp}` (compiled on every arch when `SHNG_BUILD_TESTS` is set, and on ARM64 always), `tests/test_arm64_relocate.cpp`.

**Interfaces:**
- `shng::detail::arm64`:
  - `fits_b26(from, to)`, `fits_imm19`, `fits_imm14`
  - `encode_b(from, to)`, `encode_bl`
  - `encode_abs_branch(to) -> std::array<std::uint32_t, 4>` (`LDR x16,#8; BR x16; .quad`)
  - `encode_abs_call`
  - `relocated relocate(std::span<const decode::insn>, std::uintptr_t dest, bool allow_scratch_clobber)`
- The result type is the same as x86's (`code`, `size`, `maps`, `back_maps`, capacity sized for the worst-case 20-byte expansions).
- Rules follow spec section "Relocator rules" exactly.

- [ ] Write host-run tests, each relocating decoded words to a far `dest` and re-decoding the output:
  - `B in reach stays direct`
  - `B out of reach becomes literal branch`
  - `BL far keeps return path`
  - `B.cond far uses inverted skip`, both the encoding and the inverted condition
  - `CBZ/TBZ far`
  - `ADRP keeps the page value`
  - `ADR value`
  - `LDR X literal uses only Xt`, with no x16/x17 in the output
  - `LDR Q literal needs allow_scratch_clobber`, giving `unsupported_instruction` when false and using x17 when true
  - `PRFM literal becomes NOP`
  - `internal branch retargeted`
  - `ip maps cover every boundary`
- [ ] Commit `feat(arm64): add AArch64 encoders and relocator`.

### Task 4: ARM64 inline engine

**Files:**
- Modify: `src/engine/inline_engine.cpp`, `include/safetyhook-ng/detail/engine.hpp`, `include/safetyhook-ng/options.hpp` (`bool allow_scratch_clobber = false;` with docs), `include/safetyhook-ng/policy/patch.hpp` (ARM64 forms: `prefer_rel32` = `{rel32}`; `abs_only` = `{abs_indirect}`, effective only with `allow_scratch_clobber`).
- Add ARM64 cases to `tests/test_inline_hook.cpp`.

Behaviour:
- The trampoline range is +/-128 MiB minus the slot size around the target (B reach for both the patch and the jump back), with no further intersection: the relocator turns every out-of-reach PC-relative form into an absolute or skip form. abs_indirect may place it anywhere.
- The trampoline layout is the thunk if the destination is beyond `b26` reach of the target, then `BTI jc` (original()'s entry), then the relocated code, then `B target+stolen`. The target patch is `B dest` when dest is in `b26` reach, else `B thunk`.
- `abs_indirect` without `allow_scratch_clobber` returns `errc::ip_relative_out_of_range`.
- `call_site_hook` on ARM64 rewrites `B`/`BL` imm26 sites (`analyze_call_site` accepts rel_jump/rel_call on aarch64), with a near thunk when needed.
- `eat_hook`'s ARM64 thunk is `LDR x16,#8; BR x16; .quad`, with the target at +8 and retargeted atomically.

- [ ] Write the tests, which execute in the container (Task 1 runner):
  - hooks a compiled function
  - hooks a code_buffer function whose prologue has `ADRP + ADD` and `LDR literal`
  - conditional branch in the stolen bytes
  - far allocation failure gives a clear error with the target unchanged
  - call_site B/BL
  - EAT and GOT/pointer hooks work unchanged (GOT on Linux ARM64: `R_AARCH64_JUMP_SLOT` / `GLOB_DAT` / `RELA`)
- [ ] Commit `feat(arm64): hook functions on AArch64`.

### Task 5: ARM64 thread policies and memory policies

**Files:**
- `src/policy/linux/signal_stop.cpp`: `uc_mcontext.pc`.
- `src/policy/windows/suspend_all.cpp`: `CONTEXT.Pc`.
- `src/policy/windows/trap.cpp`: on ARM64, delegate to `win_suspend_all` and document it.
- `src/policy/linux/memory.cpp`: aarch64 raw `svc #0`, x8 = 226, plus `#else #error`.
- `src/os/linux/os.cpp`: `max_address` = `min(1 << 48, bit_ceil(highest mapping end)) - page` on aarch64, `(1 << 48) - page` if the maps cannot be read.
- Elf relocation types for aarch64 in `src/os/linux/elf.cpp`.

- [ ] Tests:
  - The existing thread and memory tests pass in the container, with `-R threads --repeat until-fail:5`.
  - A raw-syscall test on aarch64.
- [ ] Commit `feat(arm64): freeze threads and protect memory on AArch64`.

### Task 6: ARM64 mid-hook stub and context

**Files:**
- Create: `include/safetyhook-ng/arch/arm64/context.hpp`, `src/arch/arm64/stubs/mid_aapcs64.S`.
- Modify: `tools/gen_stubs.py` (aarch64 target, 64-bit markers, plus a `slot_resume_b` offset for the patched direct `B`), `src/arch/arm64/stubs/mid_stubs.inc` (generated, committed), `src/engine/mid_engine.cpp`, `include/safetyhook-ng/mid_hook.hpp`, `tests/test_mid_hook.cpp` (ARM64 section), `tests/test_x86_stubs.cpp` (or a new `test_arm64_stubs.cpp` for the layout static_asserts).

Contract: see the spec's "Mid-hook stub and context" decision. `ctx.pc` starts as the resume address. If it is unchanged, the stub resumes with the patched `B` and clobbers nothing. If it changed, the stub resumes through x16, which is documented as clobbered. `sp` is the entry value, and changing it has no effect (documented). x18 is preserved.

- [ ] Tests, in the container:
  - modify x0 before resume
  - read an argument register
  - write `q0`
  - redirect via `pc`
  - every GPR except x16 round-trips after a pc redirect, and every GPR (including x16) round-trips when pc is unchanged
  - capturing lambda
  - observer kind
- [ ] Commit `feat(arm64): add the AArch64 mid-hook stub`.

### Task 7: Integration

- [ ] Run the full x86/x64 matrix: 14 configs plus stubs check (all arches), format, tidy and export check.
- [ ] Run the container on `linux-arm64-gcc` and `linux-arm64-clang`, Debug and Release.
- [ ] Build `wine-arm64`.
- [ ] Update the module and umbrella for ARM64 names (`shng::arm64::context`, `options::allow_scratch_clobber`), plus the docs and the noexcept consumer.
- [ ] Commit `build: expose ARM64 support in the module and consumers`.

## Execution notes

Tasks run sequentially, since each builds on the previous one. Container runs are slow under qemu. Run focused ctest subsets while iterating, and the full suite once per task.
