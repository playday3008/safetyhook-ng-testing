# safetyhook-ng step 7 (breakpoint hooks) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `shng::breakpoint_hook`, a hook that enters a mid-hook-style callback through a software trap or a hardware execute breakpoint, on every supported OS and architecture.

**Architecture:** A pure planner per architecture decodes the target instruction, relocates it alone into an out-of-line slot that ends in a way back (direct branch, clobber-free absolute form, or a return trap), and picks the trap encoding. A process-wide handler (POSIX signal handler or Windows VEH) looks the trap up in a constinit lock-free registry, converts the OS's saved context to `shng::context`, runs the callback, converts back and resumes at the slot or wherever the callback redirected. Hardware breakpoints arm debug registers per thread (Linux perf events, Windows thread contexts) and resume through the same slot.

**Tech Stack:** C++23, CMake presets, Capstone 6 (existing decoder), Catch2, Podman containers under qemu-user, FreeBSD VMs, Wine.

**Spec:** `docs/superpowers/specs/2026-12-05-safetyhook-ng-step7-design.md` (parent: `docs/superpowers/specs/2026-11-28-safetyhook-ng-design.md`).

## Global Constraints

- Every step-1..6 global constraint applies:
  - C++23, `-fno-exceptions -fno-rtti` clean, no global constructors (`constinit`), all heap through the heap hook.
  - Allocate before freezing, free after. `M::prepare()` runs before freezing.
  - No heap use and no userspace lock while any thread is frozen; syscalls are allowed.
  - Every write to code is followed by an instruction-cache flush that reaches every core of the process.
  - IPs are remapped only when `fn` succeeded.
  - Shared POSIX code lives once under `src/os/posix/` and `src/policy/posix/`.
  - Code with inline asm, syscalls or signal handling is gated in Release as well as Debug.
  - Linux, Windows and FreeBSD behaviour of every existing hook type does not change. Every existing test passes unchanged, apart from moves and renames.
  - ASCII only in code, comments, commits and docs. Conventional Commits. Never push.
- The trap handler takes no lock and touches no heap; it reads only the constinit registry and the hook records it points to.
- Registry capacity: `k_max_breakpoints = 256` software breakpoints per process; beyond that `errc::not_enough_space`.
- POSIX handler flags: `SA_SIGINFO | SA_ONSTACK | SA_NODEFER` on `SIGTRAP` (and `SIGILL` on ARM32), chaining to the replaced action for every trap that is not ours. Windows: `AddVectoredExceptionHandler(1, ...)`.
- Linux hardware events: `PERF_TYPE_BREAKPOINT`, `HW_BREAKPOINT_X`, `bp_len = sizeof(long)`, `exclude_kernel = exclude_hv = 1`, `sigtrap = 1`, `remove_on_exec = 1`, `inherit = 1`, `inherit_thread = 1`, recognised by `si_code == TRAP_PERF` and `si_perf_data`.
- Error mapping: hardware breakpoint unavailable -> `errc::not_supported` (errno in `os_code` where there is one); no free slot -> `errc::not_enough_space`; second breakpoint hook on a target already registered -> `errc::invalid_argument`.
- `errc::not_supported` and `patch_kind::breakpoint` are appended at the end of their enums.
- Nothing is ever clobbered by a breakpoint hook: the slot's way back is a direct branch, the x64 `FF 25` / ARM32 `LDR pc` absolute form, or a return trap.
- The callback contract is exactly the mid-hook one (`shng::context`, pc redirect, x86 `trampoline_rsp`/`trampoline_esp`, sp never restored from); the callback types are `shng::mid_fn` and `shng::mid_user_fn`.

## Review Focus

1. **Hit during disable or destroy.** A thread that traps while another thread disables or resets the hook must run the hooked instruction exactly once and never resume into freed memory (stale-trap retry, in-flight count). Covered in Task 2 (`stale trap retries the restored instruction`, `reset waits for an in-flight callback`).
2. **Nested breakpoints.** A callback that executes another breakpoint (the same hook recursively or a second hook) must have both callbacks run, which needs `SA_NODEFER`. Covered in Task 2 (`breakpoint inside a breakpoint callback`).
3. **Duplicate target.** A second breakpoint hook on an address already holding one must fail with `errc::invalid_argument` and leave the first working, rather than relocate the trap byte. Covered in Task 2 (`second breakpoint on the same target is refused`).
4. **Foreign traps.** A `SIGTRAP`/`SIGILL` (or Windows breakpoint exception) that is not ours must reach the handler that was installed before ours, including after our handler is installed. Covered in Task 2 (POSIX) and Task 3 (Windows) (`foreign trap reaches the previous handler`).
5. **FreeBSD ARM32 Thumb resume.** Returning from the trap handler into Thumb code under freebsd32 hits the kernel bug step 6 worked around; the breakpoint handler must go through the same `unwind_return`/`prepare_return` path or every Thumb breakpoint exits the process. Covered in Task 7 (`Thumb breakpoint resumes under freebsd32`).

---

### Task 1: API surface and x86/x64 breakpoint planner

**Files:**
- Create: `include/safetyhook-ng/breakpoint_hook.hpp` (types and the class declaration only; create returns `errc::not_supported` until Task 2), `src/arch/x86/breakpoint.{hpp,cpp}`, `src/engine/breakpoint_engine.cpp`, `tests/test_breakpoint_plan.cpp`.
- Modify: `include/safetyhook-ng/error.hpp` and `src/engine/error.cpp` (`errc::not_supported`, `to_string` "not_supported"), `include/safetyhook-ng/policy/observer.hpp` (`patch_kind::breakpoint`), `include/safetyhook-ng/detail/engine.hpp` (planner declarations), `include/safetyhook-ng.hpp` (umbrella), CMake source lists.

**Interfaces:**
- Produces:
  - `enum class breakpoint_kind : std::uint8_t { software, hardware };` in `shng`.
  - `template<policy_pack Policies = default_policies> class breakpoint_hook;` with `static create(void *target, mid_fn, const options & = {}, breakpoint_kind = breakpoint_kind::software)`, `create(void *, mid_user_fn, void *user, const options & = {}, breakpoint_kind = ...)`, `template<class F> create(void *, F &&, const options & = {}, breakpoint_kind = ...)`; `target()`, `kind()`, `original_bytes()`, `enable()`, `disable()`, `enabled()`, `refresh()`, `reset()`, `explicit operator bool`.
  - `struct detail::breakpoint_analysis { std::uintptr_t target; decode::insn insn; std::size_t trap_size; alloc::near_range slot_range; std::size_t slot_size; };`
  - `SHNG_API auto detail::analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error>;`
  - `struct detail::breakpoint_plan { std::uintptr_t trap_address; std::size_t trap_size; std::array<std::uint8_t, 4> trap; std::array<std::uint8_t, 4> original; std::array<std::uint8_t, 128> slot; std::size_t slot_size; std::uintptr_t slot_entry; std::uintptr_t resume; std::uintptr_t return_trap; std::array<threads::ip_map, 16> back_maps; std::uint8_t back_count; };` (`slot_entry` carries bit 0 for a Thumb target; `return_trap` is 0 when the slot ends in a branch; `resume` is `target + length`.)
  - `SHNG_API auto detail::plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot) -> std::expected<breakpoint_plan, error>;`

- [ ] **Step 1: Write the failing host tests** in `tests/test_breakpoint_plan.cpp` (tag `[breakpoint]`), run on every host preset with byte buffers as targets:
  - `x64 breakpoint trap is int3 over the first byte`: `trap_size == 1`, `trap[0] == 0xCC`, `original[0]` equals the target's first byte.
  - `x64 slot copies a plain instruction and jumps back with rel32`: slot decodes as the original instruction, then `E9` to `target + length`; `return_trap == 0`.
  - `x64 slot relocates rip-relative and rel32 call`: a `mov rax, [rip+disp]` and a `call rel32` target relocated to a slot 1 GiB away still address the same absolute target (decode the slot).
  - `x64 slot falls back to FF 25 when rel32 does not reach`: slot beyond 2 GiB with a plain instruction ends in `FF 25 00 00 00 00` + absolute `target + length`.
  - `x86 slot jumps back with rel32` (x86 host build only, or x86 mode through the arch-neutral x86 planner if it is mode-parameterised).
  - `back_maps cover the slot`: every instruction boundary in the slot maps to the target (the copy) or `target + length` (the jump back).
  - `analyze_breakpoint rejects null`: `errc::invalid_argument`.
- [ ] **Step 2: Run** `cmake --build --preset linux-x64-clang-debug && ctest --preset linux-x64-clang-debug -R breakpoint`. Expected: FAIL (link error, planner missing).
- [ ] **Step 3: Implement** `analyze_breakpoint`/`plan_breakpoint` for x86/x64 in `src/arch/x86/breakpoint.cpp`, reusing the x86 relocator and jump encoders for a one-instruction span; dispatch from `src/engine/breakpoint_engine.cpp` (other arches return `errc::not_supported` until their tasks). Add `errc::not_supported`, `patch_kind::breakpoint`, the header skeleton.
- [ ] **Step 4: Run** host x64-clang and x86-gcc Debug. Expected: all pass.
- [ ] **Step 5: Commit** `feat: add the breakpoint hook API and x86 planner`.

### Task 2: POSIX software breakpoints on Linux x86/x64

**Files:**
- Create: `src/engine/breakpoint_registry.{hpp,cpp}` (constinit registry, in-flight counts), `src/os/posix/breakpoint_signal.{hpp,cpp}` (handler install, chaining, dispatch, stale-trap retry), `src/os/linux/breakpoint_context_x86.cpp` (ucontext <-> `x86::context64`/`context32`, including xmm from `fpregs`/the i386 FXSR area), `tests/test_breakpoint_hook.cpp`.
- Modify: `include/safetyhook-ng/breakpoint_hook.hpp` (full software implementation), CMake lists.

**Interfaces:**
- Consumes: Task 1 planner; `Policies::alloc`, `Policies::memory`, `Policies::threads::run_frozen`, `Policies::observer`.
- Produces (internal, used by Tasks 3-8):
  - `struct detail::bp::record { mid_user_fn fn; void *user; std::uintptr_t trap_address; std::uintptr_t slot_entry; std::uintptr_t resume; std::uintptr_t return_trap; std::atomic<std::uint32_t> active; breakpoint_kind kind; /* hw fields added in Task 8 */ };`
  - `SHNG_API auto detail::bp::publish(record &) -> std::expected<void, error>;` (`errc::not_enough_space` when full, `errc::invalid_argument` when the trap address is taken), `SHNG_API void detail::bp::retract(record &);`, `SHNG_API void detail::bp::wait_idle(const record &);`, `SHNG_API auto detail::bp::inside_own_callback(const record &) -> bool;`.
  - `SHNG_API auto detail::bp::ensure_handler() -> std::expected<void, error>;`
  - Per OS/arch context conversion: `void detail::bp::load(const native_context &, context &, std::uintptr_t slot_entry);` and `void detail::bp::store(const context &, native_context &);` where `native_context` is `ucontext_t` on POSIX and `CONTEXT` on Windows.
  - `auto detail::bp::dispatch(record &, native_context &) -> void;` (shared: load, count, call, store, resume rules incl. `trampoline_rsp`).

- [ ] **Step 1: Write the failing tests** in `tests/test_breakpoint_hook.cpp` (`[breakpoint]`), on a `noinline` target function and on code_buffer functions:
  - `breakpoint callback runs and the function still returns its value`.
  - `callback reads arguments and changes the return path` (x64: rdi/rsi read, `rax` set after redirecting `rip` to a `ret`-only buffer).
  - `callback writes an xmm register the target then reads`.
  - `trampoline_rsp = rsp at the entry returns to the caller`.
  - `slot runs a rip-relative load and a relative call correctly`.
  - `second breakpoint on the same target is refused` (`errc::invalid_argument`, first still fires).
  - `breakpoint inside a breakpoint callback` (nested: both callbacks run, counts 1 each).
  - `foreign trap reaches the previous handler` (a SIGTRAP handler installed before the first hook receives `raise(SIGTRAP)` and an `int3` in a code buffer that is not ours, after a hook exists).
  - `stale trap retries the restored instruction` (worker loop over the target while the main thread enables/disables 200 times; the worker's computed result is exact and no crash).
  - `reset waits for an in-flight callback` (callback blocks on a latch; reset from another thread returns only after the latch opens; slot freed after).
  - `reset from inside the callback leaks instead of deadlocking` (returns; hook empty afterwards; a later hit of the target runs normally).
  - `observer sees the trap bytes with patch_kind::breakpoint`.
  - `256 breakpoints, then not_enough_space`.
  - `threads::none and the default policy both work`.
- [ ] **Step 2: Run** host x64 Debug `-R breakpoint`. Expected: FAIL.
- [ ] **Step 3: Implement** the registry, handler and Linux x86/x64 conversion; `breakpoint_hook` software create/enable/disable/reset per the spec ("Enable and disable", "In-flight callbacks", "Stale traps"). Linux reports `rip` after `int3`; normalise to the trap address.
- [ ] **Step 4: Run** host `linux-x64-clang`, `linux-x64-gcc`, `linux-x86-gcc` Debug and Release, and `tools/musl-container.sh` musl x64 Debug: all pass, `-R breakpoint --repeat until-fail:5` on x64 Debug.
- [ ] **Step 5: Commit** `feat: add software breakpoint hooks on Linux x86`.

### Task 3: Windows software breakpoints (x86/x64)

**Files:**
- Create: `src/os/windows/breakpoint_veh.cpp`, `src/os/windows/breakpoint_context_x86.cpp` (CONTEXT <-> context; x86 xmm from `ExtendedRegisters`).
- Modify: `tests/test_breakpoint_hook.cpp` (Windows branches: VEH foreign-exception test instead of sigaction), CMake lists.

**Interfaces:**
- Consumes: Task 2 registry, `dispatch`, `load`/`store` contract.

- [ ] **Step 1: Make the Task 2 tests build for Windows**, replacing the POSIX-only foreign-trap test with `foreign breakpoint reaches a later VEH and SEH` (an `__debugbreak()` in a `__try` reaches the `__except` filter when no hook owns it).
- [ ] **Step 2: Run** `wine-x64` and `wine-x86` Debug presets `-R breakpoint`. Expected: FAIL.
- [ ] **Step 3: Implement** the VEH dispatcher (`EXCEPTION_BREAKPOINT`; determine and document from Wine and the Windows docs whether `ExceptionAddress`/`Rip` point at or after the `CC` on x86 and x64) and the conversion.
- [ ] **Step 4: Run** `wine-x64` and `wine-x86` Debug and Release: all pass; host Linux presets unchanged.
- [ ] **Step 5: Commit** `feat: add software breakpoint hooks on Windows`.

### Task 4: ARM64 software breakpoints (Linux, Windows build)

**Files:**
- Create: `src/arch/arm64/breakpoint.{hpp,cpp}`, `src/os/linux/breakpoint_context_arm64.cpp` (gpregs, sp, pc, nzcv from pstate; q0-q31/fpsr/fpcr from the `fpsimd_context` record in `__reserved`), `src/os/windows/breakpoint_context_arm64.cpp`.
- Modify: `src/os/windows/breakpoint_veh.cpp` (ARM64 exception code), `tests/test_breakpoint_plan.cpp`, `tests/test_breakpoint_hook.cpp`.

- [ ] **Step 1: Write the failing tests:**
  - plan (host): `arm64 trap is BRK with the step-7 immediate`; `arm64 slot ends in B when it reaches`; `arm64 slot ends in the return trap beyond B reach` (`return_trap == slot + 4 * n`, its encoding is BRK with the return immediate); `arm64 slot relocates ADRP, LDR literal, B.cond and BL` (decode the slot).
  - hook (container): the Task 2 list, plus `return trap resumes after the instruction` with the slot forced out of B reach (a user allocator placing it far away).
- [ ] **Step 2: Run** host `-R breakpoint` and `tools/arm64-container.sh linux-arm64-gcc debug -R breakpoint`. Expected: FAIL.
- [ ] **Step 3: Implement.** Pick both BRK immediates after reading Linux `arch/arm64/kernel/debug-monitors.c`/`traps.c` (`brk_handler`, the kernel-claimed immediates) and the Windows ARM64 exception mapping for BRK immediates; cite them in a comment. Windows ARM64 compiles (the windows-arm64 preset builds) but is not run.
- [ ] **Step 4: Run** ARM64 containers gcc and clang, Debug and Release: all pass; host presets unchanged.
- [ ] **Step 5: Commit** `feat(arm64): add software breakpoint hooks`.

### Task 5: RV64 software breakpoints (Linux)

**Files:**
- Create: `src/arch/rv64/breakpoint.{hpp,cpp}`, `src/os/linux/breakpoint_context_rv64.cpp` (`__gregs`, `__fpregs.__d`).
- Modify: plan and hook tests.

- [ ] **Step 1: Write the failing tests:** plan: `rv64 trap is EBREAK over a 32-bit instruction`; `rv64 trap is C.EBREAK over a compressed instruction`; `rv64 slot ends in JAL when it reaches, else the return trap`; `rv64 slot relocates AUIPC pairs and branches`. Hook: the Task 2 list plus the forced return-trap case and a compressed target.
- [ ] **Step 2: Run** host `-R breakpoint` and `tools/rv64-container.sh linux-rv64-gcc debug -R breakpoint`. Expected: FAIL.
- [ ] **Step 3: Implement.** The return trap needs an encoding the handler can tell from a user `EBREAK`: use the registry's `return_trap` address match (RV64 EBREAK has no immediate) and say so in a comment. The RV64 4-byte trap at a 2-mod-4 address is written inside the freeze (spec "Enable and disable").
- [ ] **Step 4: Run** RV64 gcc and clang containers, Debug and Release, and `rv64-musl` Debug: all pass.
- [ ] **Step 5: Commit** `feat(rv64): add software breakpoint hooks`.

### Task 6: ARM32 software breakpoints (Linux)

**Files:**
- Create: `src/arch/arm32/breakpoint.{hpp,cpp}`, `src/os/linux/breakpoint_context_arm32.cpp` (`arm_r0..arm_pc`, `arm_cpsr`; VFP from the `vfp_sigframe` record in `uc_regspace`, d16-d31 per `HWCAP_VFPD32`).
- Modify: `src/os/posix/breakpoint_signal.cpp` (also `SIGILL` on ARM32), plan and hook tests.

- [ ] **Step 1: Write the failing tests:** plan: `a32 trap is the step-7 UDF`; `t32 trap is the 16-bit UDF over the first halfword of a 32-bit instruction`; `IT instruction is refused`; `slot ends in B/B.W, else LDR pc, in the target's state` (both T32 alignments); `slot relocates a literal load and ADR`. Hook (containers): the Task 2 list in both states (`[[gnu::target("arm")]]`/`("thumb")`), plus `redirect into the other state by flipping cpsr bit 5`.
- [ ] **Step 2: Run** host `-R breakpoint` and `tools/arm32-container.sh linux-arm32-gcc debug -R breakpoint`. Expected: FAIL.
- [ ] **Step 3: Implement.** Pick the UDF immediates after reading Linux `arch/arm/kernel/traps.c` (`register_undef_hook` users: ptrace, uprobes, kgdb) and FreeBSD `sys/arm/arm/undefined.c`; cite them.
- [ ] **Step 4: Run** `linux-arm32-gcc`, `linux-arm32-clang` Debug and Release, `linux-arm32-musl-gcc` Debug: all pass.
- [ ] **Step 5: Commit** `feat(arm32): add software breakpoint hooks`.

### Task 7: FreeBSD software breakpoints

**Files:**
- Create: `src/os/freebsd/breakpoint_context_{x86,arm64,arm32,rv64}.cpp` (amd64 `mc_*` + `mc_fpstate` xmm; i386 `mc_*` + `mc_fpstate` xmm; arm64 `mc_gpregs`/`mc_fpregs`; armv7 `__gregs` + `mc_vfp_ptr`/`mc_vfp_size`; riscv `mc_gpregs`/`mc_fpregs`).
- Modify: `src/os/posix/breakpoint_signal.cpp` (call `freeze::unwind_return` first and `freeze::prepare_return` last on FreeBSD ARM32, exactly as the stop signal does), tests.

- [ ] **Step 1: Make the hook tests build for FreeBSD**, and add `Thumb breakpoint resumes under freebsd32` (a Thumb target hit 100 times from a worker; process alive, counts exact).
- [ ] **Step 2: Run** `tools/freebsd-vm.sh amd64 ...` for x64 and x86, `aarch64` for ARM64 and `armv7`, `riscv64`: Expected FAIL (build or runtime).
- [ ] **Step 3: Implement** the conversions and the FreeBSD ARM32 return path.
- [ ] **Step 4: Run** each VM mode Debug in full and Release `-R breakpoint|memory|threads` (timing exclusions as before): all pass.
- [ ] **Step 5: Commit** `feat(freebsd): add software breakpoint hooks`.

### Task 8: Linux hardware breakpoints

**Files:**
- Create: `src/os/linux/breakpoint_perf.cpp` (per-thread events, listing threads as the signal freeze does, fd bookkeeping in fixed arrays).
- Modify: `breakpoint_hook.hpp` (hardware kind), `src/os/posix/breakpoint_signal.cpp` (`TRAP_PERF` dispatch), `detail::bp::record` (event fds), FreeBSD (`errc::not_supported`), tests.

**Interfaces:**
- Produces: `SHNG_API auto detail::bp::hw_arm(record &) -> std::expected<void, error>;`, `SHNG_API void detail::bp::hw_disarm(record &);`, `SHNG_API auto detail::bp::hw_refresh(record &) -> std::expected<void, error>;` (Linux: no-op success).

- [ ] **Step 1: Write the failing tests** (`[breakpoint][hardware]`), each skipped with the errno when the first `create(..., breakpoint_kind::hardware)` returns `errc::not_supported` on Linux x86/x64, and asserting `errc::not_supported` on FreeBSD:
  - `hardware breakpoint runs the callback without writing code` (`original_bytes().empty()`, target bytes unchanged).
  - `hardware breakpoint fires on a thread created after the hook` (inheritance).
  - `hardware breakpoint on a thread that existed before the hook`.
  - `fifth hardware breakpoint is not_enough_space` (x86: four DRs).
  - `disable stops the hardware breakpoint; enable restarts it`.
  - the register, redirect and nested cases from Task 2.
- [ ] **Step 2: Run** host x64 Debug `-R hardware`. Expected: FAIL.
- [ ] **Step 3: Implement** per the spec's Linux hardware section.
- [ ] **Step 4: Run** host x64 and x86 Debug and Release; ARM64, RV64 and ARM32 containers `-R hardware` (expect the not_supported assertion path under qemu-user, and say which errno each gave); FreeBSD amd64 `-R hardware`.
- [ ] **Step 5: Commit** `feat(linux): add hardware breakpoint hooks`.

### Task 9: Windows hardware breakpoints

**Files:**
- Create: `src/os/windows/breakpoint_dr.cpp` (slot choice, per-thread arm/disarm through Suspend/Get/SetThreadContext, helper thread for the caller's own registers).
- Modify: `src/os/windows/breakpoint_veh.cpp` (`EXCEPTION_SINGLE_STEP`, DR6), tests.

- [ ] **Step 1: Make the Task 8 tests build for Windows**, replacing inheritance with `refresh re-arms a thread created after the hook` and adding `thread created after the hook is not armed before refresh`.
- [ ] **Step 2: Run** `wine-x64` and `wine-x86` Debug `-R hardware`. Expected: FAIL, or every case skipped with the measured reason if Wine does not support debug registers in SetThreadContext (then say so and keep the tests).
- [ ] **Step 3: Implement** per the spec; for ARM64 decide from the Windows SDK headers and documentation whether `Bvr`/`Bcr` can be set and implement or return `errc::not_supported`, documenting which.
- [ ] **Step 4: Run** wine presets Debug and Release; windows-arm64 builds.
- [ ] **Step 5: Commit** `feat(windows): add hardware breakpoint hooks`.

### Task 10: Easy API, module, CI and documentation

**Files:**
- Modify: `include/safetyhook-ng/easy.hpp` (`hook_breakpoint`), `module/safetyhook-ng.cppm` (export `breakpoint_hook`, `breakpoint_kind`, `hook_breakpoint`, `errc::not_supported` is already in the enum), `tests/consumer/{noexcept_consumer,module_consumer}.cpp` (instantiate a software and a hardware breakpoint hook), `.github/workflows/build.yml` (nothing new unless a job lacks the breakpoint tests; Linux CI runners may refuse perf events: the hardware tests skip with the reason), parent design doc's hook-type list and policy table (breakpoint row).

- [ ] **Step 1: Add** `easy breakpoint hook` test: `shng::hook_breakpoint(fn, [&](shng::context &){ ++hits; })` fires once per call.
- [ ] **Step 2: Run** host x64 Debug, `linux-x64-clang-module` and `linux-arm32-clang-module` consumers, `wine-x64` Debug consumers: pass.
- [ ] **Step 3: Validate** the YAML and actionlint (container) if build.yml changed.
- [ ] **Step 4: Commit** `feat: export breakpoint hooks from the easy API and the module`.

## Execution notes

Tasks run in order; 2-7 build on 1-2, 9 on 8. Container and VM runs are slow and must run one at a time (the `:Z` mount clash): focused `-R breakpoint` while iterating, the full suite once per task.
