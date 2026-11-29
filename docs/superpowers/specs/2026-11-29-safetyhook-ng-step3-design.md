# safetyhook-ng step 3 design: ARM64 (Windows and Linux)

Build-order step 3 from `2026-11-28-safetyhook-ng-design.md`. It adds AArch64 to every hook type that steps 1 and 2 shipped for x86/x64. Branch reach and register clobbering follow the parent spec's "Branch reach and jump forms per architecture" section.

## Goals

- `SHNG_ARCH_ARM64` is supported on Windows and Linux.
- The following work on ARM64:
  - inline_hook, mid_hook, vmt_hook, batch
  - pointer, IAT/EAT, GOT and call-site hooks
  - every memory, thread, alloc and observer policy
- An ARM64 decoder backend (Capstone AArch64) and an ARM64 relocator.
- An ARM64 mid-hook stub and context.
- Tests:
  - Linux ARM64 runs natively in an aarch64 Podman container under qemu-user.
  - Windows ARM64 is cross-built with clang-cl and msvc-wine. It cannot be run on this host (build only); CI runs it on `windows-11-arm`.

## Non-goals

- ARM64EC and ARM64X (parent spec non-goal).
- Pointer authentication (arm64e is Apple-only).
- BTI-guarded executables beyond what the parent spec lists. An inline-hook trampoline puts `BTI jc` (`D50324DF`) at original()'s entry, after the destination thunk when there is one, because user code reaches original() through `BLR`; mid-hook stubs begin with `BTI j`. Returning into guarded code uses a direct `B`.
- Apple platforms.

## Decisions (controller calls under the standing goal; recorded for the user)

- **Reach and patch forms.**
  - **Target side:** the patch is `B imm26`, 4 bytes, +/-128 MiB, branching into the trampoline. That is the default form, named by `jump_form::rel32`, documented per arch as the "short direct branch".
  - **Return side:** the jump back from the trampoline to `target + stolen` must also be a direct `B`. So the trampoline must lie within +/-128 MiB of the target for every form, which makes `alloc::nearby` / `pool` mandatory in practice.
  - **Trampoline layout:** `[LDR x16, #8; BR x16; .quad dest, only if dest is beyond B reach of the target][BTI jc][relocated code][B target+stolen]`. The target patch is `B dest` when dest is within B reach of the target, else `B` to the thunk. original() returns the address of the `BTI jc`.
  - **Destination too far from the target:** the thunk at the start of the trampoline does `LDR x16, #8; BR x16; .quad dest`. Clobbering x16 is allowed there: the thunk only runs on entry into the destination, so it is the AAPCS64 IP0 veneer case for inline hooks. Mid-hook stubs are always near.
  - **`jump_form::abs_indirect`** (16 bytes, `LDR x16, #8; BR x16; .quad dest` at the target, as the x64 absolute form jumps straight to the destination) exists on ARM64 only behind `options::allow_scratch_clobber = true`, which is new and false by default. With it set, the trampoline may be allocated anywhere, and the jump back uses `LDR x16 / BR x16` when the trampoline is beyond B reach. Without it, `abs_indirect` reports `errc::ip_relative_out_of_range` on ARM64.
  - **`jump_form::hot_patch`** stays x86-only.
- **Relocator rules**, all re-encoded from the instruction bits. The decoder classifies; the relocator re-encodes:
  - `B` / `BL imm26`: keep direct if reachable. Otherwise `B` becomes `LDR x16, #8; BR x16; .quad` and `BL` becomes `LDR x16, #12; BLR x16; B #12; .quad`. The x16 clobber is acceptable here because control is leaving the function, as with a veneer.
  - `B.cond`/`BC.cond`, `CBZ/CBNZ` (imm19) and `TBZ/TBNZ` (imm14) use three tiers:
    1. Keep the direct form if the field still reaches.
    2. Otherwise, while a `B imm26` placed after it reaches, use the inverted condition to skip 8 bytes over `B target`. Nothing is clobbered.
    3. Only beyond +/-128 MiB, use the inverted condition to skip 20 bytes over `LDR x16, #8; BR x16; .quad target`. Conditional targets are usually inside the same function, where x16 may be live, so this clobber is confined to targets no `B` can reach.

    `B.AL`/`B.NV` become `B target` when it reaches, else the literal branch.
  - `ADR` / `ADRP Xd`: `LDR Xd, #8; B #12; .quad value`. Uses only Xd, so nothing extra is clobbered.
  - `LDR Wt/Xt/LDRSW (literal)`: `LDR Xt, #12; LDR{W,X,SW} t, [Xt]; B #12; .quad address`. Uses only Xt.
  - `LDR St/Dt/Qt (literal)`: needs a GPR scratch. It is relocated through x17 only when `allow_scratch_clobber` is set. Otherwise it returns `errc::unsupported_instruction`.
  - `PRFM (literal)`: becomes `NOP`, since it is only a hint.
  - Anything else PC-relative: `errc::unsupported_instruction`.
  - Every instruction is 4 bytes, and ip maps cover every emitted instruction boundary, as on x86.
- **Decoder.** `decode::isa::aarch64` uses Capstone's AArch64 module. On test builds the AArch64 module is also compiled on x86/x64 hosts. That lets the relocator and encoders, which are pure computation, be unit-tested on the host. Execution tests run in the container.
- **Mid-hook stub and context.** `shng::arm64::context` holds:
  - `x0`..`x30`, with `fp` = x29 and `lr` = x30 as aliases
  - `sp`, `pc` and `nzcv`
  - `fpsr`/`fpcr`
  - `q0`..`q31`, as a 128-bit union like `xmm`

  The stub:
  1. Saves everything on a 16-aligned frame and calls `callback(context *, void *)`.
  2. Restores everything.
  3. If `ctx.pc` is unchanged, resumes with a patched direct `B trampoline`, so no register is clobbered.
  4. If the callback changed `ctx.pc`, resumes through `x16`. The changed path documents that x16 is clobbered.

  There is no red zone on AArch64 (AAPCS64), and x18 is saved and restored untouched (it is the Windows TEB register).
- **Thread policies.**
  - `linux_signal_stop` remaps `uc_mcontext.pc`.
  - `win_suspend_all` remaps `CONTEXT.Pc`.
  - `win_trap` delegates to `win_suspend_all` on ARM64, because its VEH/TEB logic is x86-specific. This is documented.
- **Memory policies.**
  - `linux_raw_syscall` gains an AArch64 path: `svc #0` with `x8 = 226` (`mprotect`). A `#else #error` for unknown arches closes the deferred step-1 finding.
  - Page sizes may be 16 or 64 KiB on Linux ARM64. `os::info()` already uses `sysconf`, and allocation granularity follows the page size.
  - `max_address` on AArch64 Linux is `min(1 << 48, bit_ceil(end of the highest mapping in /proc/self/maps)) - page`, or `(1 << 48) - page` if the maps cannot be read. A kernel with `VA_BITS=39` (some 4 KiB-page configurations, such as the Raspberry Pi ones) has a `TASK_SIZE` of `2^39`, and the stack sits just under it.
  - On Windows ARM64 `max_address` comes from `GetSystemInfo` as before.
- **Call-site hooks** on ARM64 rewrite `B` / `BL imm26` sites. A destination out of reach goes through a near thunk, as on x64. The thunk is `LDR x16, #8; BR x16; .quad dest`; once published it is never freed, and resetting the hook retargets its literal to the old target with one aligned 8-byte store, so a later hook chained to it reaches the original. The x64 thunk keeps jumping to the destination.
- **The EAT thunk** on ARM64 is `LDR x16, #8; BR x16; .quad` at a 16-aligned address, retargeted atomically on reset as on x64.
- **Build.**
  - Presets `linux-arm64-gcc` and `linux-arm64-clang` run natively inside the container image `localhost/shng-arm64-build`.
  - A script `tools/arm64-container.sh` mounts the repo and runs a preset.
  - `wine-arm64` cross-builds Windows ARM64 with clang-cl against msvc-wine's arm64 libraries. It is build-only, and its test preset is disabled.
  - CI adds `ubuntu-24.04-arm` (linux-arm64) and `windows-11-arm` (ClangCL arm64) jobs.

## Verification

- Host tests:
  - decoder tables for AArch64
  - relocator and encoder unit tests on every x86/x64 preset
- Container:
  - `linux-arm64-gcc` and `linux-arm64-clang` full ctest, Debug and Release
  - `-R threads --repeat until-fail:5`
- `wine-arm64` builds cleanly.
- The full step-1/2 matrix stays green.
