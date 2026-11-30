# safetyhook-ng Step 5 Implementation Plan (RV64 and musl)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring every non-PE hook type and policy to RV64 on Linux (glibc and musl) and FreeBSD, and run the Linux suite on musl.

**Architecture:** Each arch-specific piece gets an RV64 counterpart behind `SHNG_ARCH_RV64`, in `src/arch/rv64/` shaped like `src/arch/arm64/`: decoder classification, encoders, relocator, inline planner, mid-hook stub and context, thread-context pc, raw syscalls, icache flush, max_address and ELF relocation types. The decoder, encoders, relocator and planner are pure computation and also build and run on every host test preset.

**Tech Stack:** As in step 1. Linux RV64 runs in riscv64 Podman images under qemu-user (Debian trixie for glibc, Alpine for musl). x64 musl runs in a native Alpine image. FreeBSD RV64 is cross-built on the host with clang and lld against the official riscv64 `base.txz`, and its test binary runs in the official 15.1 riscv64 VM image under qemu-system-riscv64 with the host's EDK2 RISC-V firmware.

**Spec:** `docs/superpowers/specs/2026-11-30-safetyhook-ng-step5-design.md`. Parent specs: `2026-11-28-safetyhook-ng-design.md`, `2026-11-29-safetyhook-ng-step3-design.md` (the ARM64 shapes this step mirrors) and `2026-11-29-safetyhook-ng-step4-design.md` (FreeBSD).

## Global Constraints

- Every step-1..4 global constraint applies:
  - C++23, `-fno-exceptions -fno-rtti` clean, no global constructors (`constinit`), all heap through the heap hook.
  - Allocate before freezing, free after. `M::prepare()` runs before freezing.
  - No heap use and no userspace lock while any thread is frozen; syscalls are allowed.
  - Every write to code is followed by an instruction-cache flush that reaches every hart of the process.
  - IPs are remapped only when `fn` succeeded.
  - Shared POSIX code lives once under `src/os/posix/` and `src/policy/posix/`.
- On RV64, generated code clobbers no register except: t1 in the inline patch, the destination thunk and call-site thunks (dead at function entry per the psABI `tail` sequence); the jump-back register R chosen by the spec's rule; `options::scratch_register` when the user sets it; t1 on the mid-hook stub's changed-pc resume path.
- Linux, Windows and FreeBSD behaviour on x86/x64/ARM64 does not change. Every existing test passes unchanged, apart from moves and renames.
- Code with inline asm, syscalls or signal handling is gated in Release as well as Debug.
- Downloaded images, sysroots, overlays and keys live outside the repository, under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/`.
- ASCII only in code, comments, commits and docs. Conventional Commits. Never push.

## Review Focus

1. **An `AUIPC` stolen without its `%pcrel_lo` partner** (the partner lies just past the stolen range). The relocated AUIPC must leave rd holding exactly the original value, so the partner, running in the original code, computes the same address. Covered in Task 3 (unit) and Task 4 (executed).
2. **Compressed instructions in the stolen range**, leaving a 2-byte remainder and a 2-byte-aligned target. The patch must be padded with `C.NOP`, and every 2-byte boundary must have an ip map. Covered in Tasks 3 and 4.
3. **Every jump-back candidate (t1, t3..t6) referenced by the stolen instructions.** The hook must fail with `unsupported_instruction` and leave the target unpatched. Covered in Task 4.
4. **A mid hook with no free memory within +/-1 MiB.** Without `scratch_register` it must fail with `ip_relative_out_of_range` and leave the target unpatched; with `scratch_register` it must succeed and clobber only that register. Covered in Task 6.
5. **Thread freezing on RV64 under qemu-user**, including a thread stopped between the patch's AUIPC and JALR on disable. `signal_stop` must remap pc, and the threads tests must pass `--repeat until-fail:5`. Covered in Task 5.

---

### Task 1: RV64 build environment

**Files:**
- Create: `tools/rv64-container.sh`, `tools/rv64.Containerfile`.
- Modify: `include/safetyhook-ng/config.hpp`, `cmake/deps/capstone.cmake`, `CMakePresets.json`, the tests that are x86- or ARM64-specific (guards only).

Details:
- `config.hpp` admits `SHNG_ARCH_RV64` with `SHNG_OS_LINUX` or `SHNG_OS_FREEBSD` (not Windows). Until Tasks 3-6 land, inline/mid/call-site creation on RV64 returns `errc::unsupported_instruction`, the decoder's `native_isa()` and the per-arch `#error` branches get RV64 stubs, and every other hook type works.
- `capstone.cmake` sets `CAPSTONE_RISCV_SUPPORT` for an RV64 target and, like AArch64, whenever `SHNG_BUILD_TESTS` is set. `SHNG_SYSTEM_CAPSTONE` checks for `CS_ARCH_RISCV` on an RV64 target the way it checks AArch64.
- `tools/rv64-container.sh <preset> [debug|release] [ctest args]` mirrors `tools/arm64-container.sh` with `--arch riscv64` and image `localhost/shng-rv64-build` from `tools/rv64.Containerfile` (Debian trixie: cmake, ninja-build, g++, clang, lld, llvm, git, python3). It sets `SHNG_TEST_UNDER_QEMU=1` as the ARM64 runner does.
- Presets `linux-rv64-gcc` and `linux-rv64-clang`, native inside the container, with `SHNG_REQUIRE_PROCESSOR` `^riscv64$` in the same shape as the arm64 presets.
- If trixie's compilers or cmake are too old for the project (C++23 `std::expected`, the module preset is not needed here), use Debian testing or Ubuntu 26.04 and say which in the report.

- [ ] `tools/rv64-container.sh linux-rv64-gcc debug` configures, builds and runs ctest; every test that is not arch-specific passes, and arch-specific tests are compiled out with guards.
- [ ] The host presets (linux-x64-clang, linux-x64-gcc, linux-x86-gcc) still pass in full.
- [ ] Commit `build: add RV64 presets and container runner`.

### Task 2: RISC-V decoder

**Files:**
- Modify: `src/decode/decoder.hpp`, `src/decode/capstone.cpp`, `include/safetyhook-ng/detail/insn.hpp`, `tests/test_decode.cpp` (RV64 section).

**Interfaces:**
- Produces: `decode::isa::rv64` (appended), `native_isa()` returns it on RV64. Capstone mode `CS_MODE_RISCV64 | CS_MODE_RISCV_C | CS_MODE_RISCV_FD | CS_MODE_RISCV_A` plus the Zba/Zbb/Zbs modes.
- `insn` gains `std::uint32_t regs` (bitmask over x0..x31). On RV64 `raw` holds the instruction word (the low 16 bits for a compressed one) and `length` is 2 or 4. `reg` is rd for AUIPC, JAL and JALR, and rs1 for C.BEQZ/C.BNEZ.

RV64 classification:

| Instruction | kind | Notes |
|---|---|---|
| AUIPC | pc_rel_addr | `target` = pc + (imm << 12), `reg` = rd (x0 for hints and `lpad`) |
| JAL, C.J | rel_jump when rd = x0, else rel_call | `target` = destination; `ends_flow` for rd = x0 |
| BEQ/BNE/BLT/BGE/BLTU/BGEU, C.BEQZ/C.BNEZ | cond_jump | `target` = destination |
| JALR, C.JR, C.JALR | indirect_branch, or ret for `JALR x0, 0(ra)` | `ends_flow` for rd = x0 |
| Everything else | plain | |

`regs` is the bit-level over-approximation the spec defines: every rd/rs1/rs2 field position of the instruction's format (rs3 too for R4), plus sp and ra for compressed forms that use them implicitly. It is computed from `raw`, not from Capstone's operand list.

- [ ] Host tests, one per row above with real encodings, plus: a compressed instruction decodes with length 2; `regs` of `C.ADDI16SP`, `C.SDSP` and `C.JALR` include sp or ra as appropriate; `AUIPC x0, 0` decodes as pc_rel_addr with `reg` 0; a 2-byte buffer holding the first half of a 32-bit instruction fails without reading past it.
- [ ] Commit `feat(rv64): decode RISC-V instructions`.

### Task 3: RV64 encoders and relocator

**Files:**
- Create: `src/arch/rv64/{jumps,relocate}.{hpp,cpp}` (compiled on every arch when `SHNG_BUILD_TESTS` is set, and on RV64 always), `tests/test_rv64_relocate.cpp`.

**Interfaces (namespace `shng::detail::rv64`):**
- `fits_jal(from, to)` (+/-1 MiB), `fits_branch(from, to)` (+/-4 KiB), `fits_pcrel32(from, to)` (+/-2 GiB, accounting for the sign-extended low 12 bits).
- `encode_jal(from, to, rd)`, `encode_auipc_jalr(from, to, reg, link_rd) -> std::array<std::uint32_t, 2>`, `encode_abs_jump(reg, to)` (the 24-byte `AUIPC reg, 0; LD reg, 16(reg); JALR x0, 0(reg); NOP; .quad`, literal 8-aligned when the sequence starts 8-aligned), `k_nop`, `k_c_nop`.
- `pick_scratch(std::span<const decode::insn>, std::uint8_t preferred) -> std::uint8_t` (0 when none is free): preferred first (t1 for inline hooks, `scratch_register` when set), then t3..t6, skipping any register in the union of `regs`.
- `relocate(std::span<const decode::insn>, std::uintptr_t dest, std::uint8_t scratch) -> std::expected<relocated, error>`, `scratch` 0 meaning none. `relocated` has the same fields as the ARM64 one, sized for RV64's worst-case expansion (state the per-instruction bound in the header).
- Rules: the spec's "Relocator rules" section, exactly.

- [ ] Write host-run tests that relocate decoded encodings to a far `dest` and re-decode the output:
  - `AUIPC near is rebuilt as AUIPC+ADDI` (value identical, only rd written)
  - `AUIPC far uses an 8-aligned literal`
  - `AUIPC x0 is copied`
  - `JAL ra far keeps the return path through ra only`
  - `JAL x0 far uses the scratch register`, and fails with `ip_relative_out_of_range` when scratch is 0
  - `branch far uses inverted skip over JAL`, then `over the scratch form` beyond JAL reach; both the inverted condition and the taken/not-taken targets are checked
  - `C.BEQZ and C.J are expanded`
  - `compressed plain instructions stay 2 bytes`
  - `internal branch retargeted`, `branch into the middle of an instruction refused`
  - `AUIPC value inside the stolen range refused`
  - `ip maps cover every 2-byte boundary`
  - `pick_scratch skips referenced registers` and returns 0 when t1 and t3..t6 are all referenced
- [ ] Commit `feat(rv64): add RISC-V encoders and relocator`.

### Task 4: RV64 inline engine and Linux OS layer

**Files:**
- Create: `src/arch/rv64/inline_plan.{hpp,cpp}` (pure, host-tested like `src/arch/arm64/inline_plan.*`).
- Modify: `src/engine/inline_engine.cpp`, `include/safetyhook-ng/options.hpp` (`std::uint8_t scratch_register = 0;` with docs), `include/safetyhook-ng/policy/patch.hpp` (RV64 forms: `prefer_rel32` = `{rel32}`, `abs_only` = `{abs_indirect}`, `hot_patch_first` = `{rel32}`), `include/safetyhook-ng/inline_hook.hpp` (the RV64 entry-point note), `src/os/linux/os.cpp` (max_address, flush_icache via syscall 259 with flags 0), `tests/test_inline_hook.cpp` and `tests/test_os.cpp` (RV64 cases), a new `tests/test_rv64_inline_plan.cpp`.

Behaviour (spec "Reach, scratch register and patch forms"):
- rel32 patch `AUIPC t1; JALR x0, t1` (or `scratch_register`), 8 bytes; JAL x0 (4 bytes) when the engine has no scratch register (mid hooks, Task 6). abs_indirect is the 24-byte form. The trampoline range for rel32 is +/-2 GiB minus the trampoline size around the stolen range (+/-1 MiB without a scratch register); abs_indirect places it anywhere.
- Trampoline: the destination thunk when dest is out of the patch's reach, then the relocated code (original()'s entry), then the jump back through R. Patch padding per the spec.
- Disable maps send a thread inside the patch back to the target.
- `scratch_register` 2, 3, 4 or above 31 gives `errc::invalid_argument`.

- [ ] Host tests for `rv64::analyze`/`plan`: the patch bytes and trampoline layout for a near and a far destination; R chosen past a referenced t1; all candidates referenced gives `unsupported_instruction`; a 2-byte remainder padded with C.NOP.
- [ ] Container tests: hooks a compiled function; hooks a code_buffer function whose stolen bytes hold an AUIPC whose partner lies after the stolen range; a conditional branch in the stolen bytes, both taken and not taken; compressed instructions in the stolen range; trampoline allocation failure gives a clear error with the target unchanged; `max_address` matches the formula; pointer, VMT and GOT hooks work unchanged (GOT relocation types per the spec).
- [ ] Commit `feat(rv64): hook functions on RISC-V`.

### Task 5: RV64 Linux thread and memory policies, call-site hooks

**Files:**
- Modify: `src/policy/linux/signal_stop.cpp` (`uc_mcontext.__gregs[REG_PC]`), `src/policy/linux/memory.cpp` (RV64 `ecall` mprotect with a7 = 226; read `arch/riscv/kernel/entry.S` and cite what the kernel preserves), `src/os/posix/elf.cpp` (RV64 relocation types), `src/engine/call_site_engine.cpp` (RV64 sites per the spec), `tests/test_call_site_hook.cpp`, `tests/test_memory_policy_linux.cpp`, `tests/support/signal_stop_support.hpp` (RV64 branches).

- [ ] Container tests: the existing thread and memory tests pass, `-R threads --repeat until-fail:5`; a thread spinning on the patch's AUIPC/JALR pair is mapped back on disable; `linux_raw_syscall` passes in Debug and Release; call-site hooks rewrite a `JAL ra` site (direct and through a thunk) and an `AUIPC ra; JALR ra` pair, and reset restores them.
- [ ] Full container suite on `linux-rv64-gcc` and `linux-rv64-clang`, Debug and Release.
- [ ] Commit `feat(rv64): freeze threads, protect memory and hook call sites on RISC-V`.

### Task 6: RV64 mid-hook stub and context

**Files:**
- Create: `include/safetyhook-ng/arch/rv64/context.hpp`, `src/arch/rv64/stubs/mid_lp64d.S`, `src/arch/rv64/stubs/mid_stubs.inc` (generated, committed), `tests/test_rv64_stubs.cpp` (layout static_asserts).
- Modify: `tools/gen_stubs.py` (riscv64 target), `include/safetyhook-ng/context.hpp`, `include/safetyhook-ng/mid_hook.hpp` (RV64 reach: +/-1 MiB without a scratch register, +/-2 GiB with one), `src/engine/mid_engine.cpp`, `tests/test_mid_hook.cpp` (RV64 section).

Contract: the spec's "Mid hooks" section. `ctx.pc` starts as the resume address; unchanged, the stub resumes with `JAL x0, trampoline` and clobbers nothing; changed, it resumes through t1, documented as clobbered. `sp` is the entry value and changing it has no effect (documented). gp and tp are preserved.

- [ ] Container tests: modify a0 before resume; read an argument register; write f0 as a double; redirect via `pc`; every GPR except t1 round-trips after a pc redirect and every GPR round-trips when pc is unchanged; capturing lambda; observer kind; no near memory without `scratch_register` gives `ip_relative_out_of_range` with the target unchanged, and with `scratch_register` the hook works and only that register changes.
- [ ] The CI stubs check (`gen_stubs.py` regenerate and diff) passes for all arches.
- [ ] Commit `feat(rv64): add the RISC-V mid-hook stub`.

### Task 7: musl

**Files:**
- Create: `tools/musl-container.sh`, `tools/musl.Containerfile` (Alpine, native x86_64), `tools/rv64-musl.Containerfile` (Alpine riscv64).
- Modify: `tools/rv64-container.sh` (an image switch for the musl variant, or a second script; implementer's call, said in the report), `CMakePresets.json` (`linux-x64-musl-gcc`, `linux-x64-musl-clang`, `linux-rv64-musl-gcc`).

Details:
- Fix whatever musl exposes in library or tests (for example a glibc-only header, `REG_PC` naming, or `/proc` parsing assumptions), within the existing structure. Every fix keeps glibc behaviour identical.
- If a test depends on glibc-only behaviour that musl does not have, skip it on musl with a message naming the difference, and list each such skip in the report.

- [ ] `tools/musl-container.sh linux-x64-musl-gcc` and `linux-x64-musl-clang`, Debug and Release, full ctest.
- [ ] `tools/rv64-container.sh linux-rv64-musl-gcc` (musl image), Debug and Release, full ctest.
- [ ] Commit `build: build and test on musl`.

### Task 8: FreeBSD RV64

**Files:**
- Create: `cmake/toolchains/freebsd-rv64.cmake`.
- Modify: `src/os/freebsd/os.cpp` (max_address per the spec, icache), `src/policy/freebsd/memory.cpp` (RV64 `ecall` trap with the registers the kernel source shows), `src/policy/freebsd/signal_stop.cpp` (`gp_sepc`), `tools/freebsd-vm.sh` (`riscv64` arch, serial-console provisioning, sysroot fetch, copy-and-run mode), `CMakePresets.json` (`freebsd-rv64-clang`), `include/safetyhook-ng/policy/memory_freebsd.hpp` (doc).

Details:
- Read in freebsd-src releng/15.1, before writing the trap: `sys/riscv/riscv/trap.c` (`cpu_fetch_syscall_args`), `sys/riscv/riscv/vm_machdep.c` (`cpu_set_syscall_retval`), `sys/riscv/riscv/exception.S` (what is restored on return), `sys/riscv/include/vmparam.h`. Cite them in the report. For the icache, read compiler-rt's `__clear_cache` for FreeBSD riscv and the `sysarch` interface (`sys/riscv/include/sysarch.h`); if no mechanism reaches every hart, stop and report (the spec says it is amended first).
- The sysroot is extracted from `https://download.freebsd.org/releases/riscv/riscv64/15.1-RELEASE/base.txz` into the cache, verified against the release's checksum file. The toolchain file uses the host clang and lld with `--target=riscv64-unknown-freebsd15.1` and `--sysroot`.
- `tools/freebsd-vm.sh riscv64 freebsd-rv64-clang [debug|release] [catch args]` boots `FreeBSD-15.1-RELEASE-riscv-riscv64-ufs.qcow2` (checksum-verified, cached) with EDK2 RISC-V pflash firmware found on the host (resolve the path, do not hardcode one distro's), provisions once over the serial console (root login, ssh key, sshd, procfs mount), cross-builds on the host, copies the test binary and runs it, plus each `add_test` aggregate's command line.

- [ ] The riscv64 VM boots and is provisioned by the script from a clean cache.
- [ ] The FreeBSD RV64 test binary passes in Debug and Release (`memory` and `threads` at least in Release). The 192-thread timing case may fail under TCG; report the measured elapsed time and do not change its bound.
- [ ] `tools/freebsd-vm.sh amd64 freebsd-x64-clang debug` still passes in full.
- [ ] Commit `feat(freebsd): support RV64 on FreeBSD`.

### Task 9: CI, module and documentation

**Files:**
- Modify: `.github/workflows/build.yml`, `module/safetyhook-ng.cppm` (RV64 names: `shng::rv64::context`, `options::scratch_register`), `tests/consumer/noexcept_consumer.cpp` (RV64 instantiations), the parent design doc's platform and policy tables.

Details:
- `linux-rv64` job: an ubuntu runner registers qemu-user binfmt (pin the action to a release tag) and runs `linux-rv64-gcc` and `linux-rv64-clang` (Debug and Release) and `linux-rv64-musl-gcc` (Debug) in their images.
- `linux-musl` job: `linux-x64-musl-gcc` and `linux-x64-musl-clang`, Debug and Release, in the Alpine image or an `alpine` container job.
- `freebsd` job: a `{release: 15.1, arch: riscv64}` leg that cross-builds on the runner with the same toolchain file and sysroot and runs the binary in the vmactions guest; it excludes the 192-thread case by name with the same comment as the aarch64 leg, and runs Debug in full plus Release `memory|threads`.
- Validate the YAML with `python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))'` and actionlint if installed.

- [ ] The noexcept and module consumers build in the RV64 container.
- [ ] Commit `ci: build and test RV64 and musl`.

## Execution notes

Tasks run sequentially. Tasks 1-6 build on each other; Task 7 needs only Task 1 and the Linux code paths, and Task 8 needs Tasks 1-6. Container runs under qemu-user are slow; run focused ctest subsets while iterating and the full suite once per task.
