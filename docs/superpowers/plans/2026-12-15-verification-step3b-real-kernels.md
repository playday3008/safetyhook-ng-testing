# Verification step 3b: failures found on real kernels Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the Linux guest CI rows green for the right reasons: fix the real-kernel and test defects the guests found, and give the failures that come from QEMU's models an environment-side answer, each confirmed before it is applied.

**Architecture:** Three test or library fixes (the ARMv7 watchpoint test, the BTI guard test, Alpine's refusal of forced `/proc/self/mem` writes), one reasoning-only real-ARMv7 fix in the POSIX hardware hit path, and two environment changes in `tools/linux-vm.sh` (an exact-name exclusion for QEMU's missing AArch32 address-mismatch breakpoints, and a guest TCG mode for cross-vCPU code modification), each preceded by a check that proves the cause. The remaining emulator comments outside the breakpoint code go too.

**Tech Stack:** C++23, Catch2 v3.15.1, CMake presets, bash; `tools/linux-vm.sh` guests (arm32-glibc, arm32-musl, arm64-glibc, arm64-musl, rv64-glibc, rv64-musl), `tools/cross-container.sh`, `tools/freebsd-vm.sh`, QEMU 11.1.3.

**Spec:** `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`, step 3, "Found on real kernels (step 2)" and the step 3a record (the TCG stale-translation item filed for 3b). Grounding notes: `.superpowers/step3-grounding/real-kernel.md` and `.superpowers/step3-grounding/carry-over-from-3a.md` (git-ignored, local).

## CI run 49425639982 (after 3a), what is red and who owns it

| Rows | Failure | Owner |
|---|---|---|
| 12 arm32 rows | 4 hardware cases miss every hit after the first (QEMU has no AArch32 address-mismatch breakpoints); `breakpoint.hooks`/`.thumb` aggregates fail on them | Tasks 4-5 |
| 12 arm32 rows | "a foreign perf SIGTRAP reaches the previous handler past a hardware hook": EINVAL for a store-only watchpoint on ARMv7 debug | Task 1 |
| arm32-musl-clang shared | `breakpoint.hooks` timed out once at 1200 s after normally taking about 100 s | Task 5 |
| arm32-gcc shared | `threads.linux`, "signal_stop stops threads that are being created": `ran_during_write == 0` was 4 | plan 3c (POSIX freezing) |
| 6 rv64-musl and 6 arm32-musl rows | `/proc/self/mem` write tests and `example.policies`: EIO on Alpine kernels | Task 3 |
| rv64-clang shared, 3 rv64-musl rows | "a hook's own trap in flight is retried and never passed on": TCG stale translation | Task 6 |

Windows, FreeBSD, x86/x64 and arm64 native rows were green, including the un-skipped Windows hardware reset-from-callback case.

## Rulings

1. **ARM32 hardware re-arm is QEMU's model, confirmed before it is excluded.** The library has no re-arm path on Linux; the kernel re-arms through an address-mismatch breakpoint, which QEMU logs as unimplemented. Task 5 confirms with `-d unimp` and by running the ARM32 binary as a compat task on the arm64-glibc guest (arm64's kernel re-arms by single step, which QEMU implements), then excludes exactly the affected case names on the arm32 guests in `tools/linux-vm.sh`. The tests detect nothing; the exclusion is environment configuration, like `$slow` in `tools/freebsd-guest-test.sh`.
2. **A hardware callback that leaves pc on the target resumes through the slot on Linux, as on Windows (Task 4).** On a real ARMv7 kernel the mismatch step fires at the signal handler's first instruction and re-arms before sigreturn, so such a callback would trap again at once and loop (reasoning from `arch/arm/kernel/hw_breakpoint.c`, unverifiable on free hardware). The spec allows an arm32 library fix when reasoning shows a real-kernel bug; this is one. The fix applies on every Linux architecture, where the slot is already the normal resume path.
3. **Alpine's refusal is reported, never worked around.** On a kernel with `CONFIG_PROC_MEM_FORCE_PTRACE` (or `NO_FORCE`), a `linux_proc_self_mem` write to a mapped page without write permission fails with `errc::not_supported`, `os_code = EIO`. The policy never changes protection to get around it. Tests branch on an independent probe of the kernel property and assert the documented outcome on both kinds of kernel; nothing SKIPs.
4. **TCG cross-vCPU code modification gets an environment answer only after a reproducer outside the library shows it (Task 6).** If the minimal two-thread reproducer reproduces in the guests, the guests switch to the TCG mode that does not show it, as measured; if it does not reproduce, the library's own write and flush path is suspect and the task stops for a ruling. Tests keep failing on the first miss.
5. **`maps.hpp` keeps its source order** (`/proc/self` first, `/proc/thread-self` when self cannot be opened or lists nothing); it is correct on real kernels, so only the emulator justification goes.
6. **QEMU issue drafts, not filings.** Task 6 writes two issue drafts (AArch32 address-mismatch breakpoints; cross-vCPU stale translation) for the owner to file; nothing is sent to an external service.

## Global Constraints

- No `#ifdef`, runtime check, timeout or tolerance in `src/` or `include/` chosen because an emulator misbehaves; no emulator mention in `src/` or `include/`. Tests never detect an emulator (Wine's guards are the only exception).
- A failure seen only under TCG is reproduced on a faithful environment, or shown to come from the emulator by a check outside the library, before anything changes; then the test or the environment changes, never the library.
- Test knobs: `SHNG_TEST_REQUIRE_HARDWARE` (exactly `1` turns a hardware SKIP into a failure) and `SHNG_TEST_TIME_SCALE` (`test::time_scale()`, positive integer, default 1; timing bounds only). Nothing else.
- An exclusion in a run script names exact test cases, never a tag or pattern that would also drop new cases.
- Commits directly on `main`, Conventional Commits, written as the owner, no attribution trailers. Never push.
- ASCII only. Comments only where logic is not self-evident, present tense, no history. West const. `clang-format --dry-run --Werror` and the project clang-tidy clean on touched `src/` and `include/` files; on test files, judge the lines you add.
- Scripts: bash files stay `shellcheck` clean; POSIX sh files `shellcheck -s sh` clean.
- Guests: build with `tools/cross-container.sh <preset> debug`, run with `tools/linux-vm.sh <guest> <preset> debug [ctest-args]`, stop with `tools/linux-vm.sh <guest> --stop`. Local qemu changes for a check (such as `-d unimp`) are not committed. Never touch libvirt domains or containers named `stack_*`. win11 and the FreeBSD amd64 VM share host port 2222.
- Never `pgrep -f` in a wait loop; all waits bounded.

## Review Focus

1. A `linux_proc_self_mem` write that fails for a reason other than the kernel's refusal (unmapped page, I/O mapping) must still be `errc::failed_to_write` on every kernel. Pinned in Task 3 ("unmapped page" section).
2. A hardware callback that changes pc to somewhere other than the target must still resume where it said. Pinned in Task 4.
3. The arm32 exclusion must not drop a hardware case that works under QEMU, including any added later. Pinned in Task 5 (exact names, and the run lists the cases it still runs).
4. A guest TCG mode change must not push a CI guest job past its 180-minute timeout. Pinned in Task 6 (measured job time).
5. The `/proc/self/mem` probe must not leave a mapping or descriptor behind, and must run before any freeze. Pinned in Task 3.

---

### Task 1: ARMv7 accepts the foreign watchpoint test's event

**Files:**
- Modify: `tests/test_breakpoint_hook.cpp` ("a foreign perf SIGTRAP reaches the previous handler past a hardware hook", the `open_raw_breakpoint(..., HW_BREAKPOINT_W, ...)` call)

- [ ] **Step 1:** Change `HW_BREAKPOINT_W` to `HW_BREAKPOINT_RW` in that case only (ARMv7 debug refuses a store-only default-handler watchpoint with EINVAL in `hw_breakpoint_arch_parse()`; RW is accepted on every architecture, and the test only stores to the watched word, so it still fires once). Before the `REQUIRE(fd >= 0)`, capture errno and `INFO` it with `std::strerror`.
- [ ] **Step 2: Verify.** Fails first on `tools/linux-vm.sh arm32-glibc linux-arm32-gcc debug -R "a foreign perf SIGTRAP reaches the previous handler"` at the base commit with EINVAL in the INFO line (record it); passes after on arm32-glibc and arm32-musl; passes on native linux-x64-gcc and linux-x86-gcc and on the arm64-glibc guest.
- [ ] **Step 3: Commit** `test: open the foreign perf watchpoint for read and write so ARMv7 debug accepts it`.

### Task 2: The BTI guard test calls code with a landing pad

**Files:**
- Modify: `tests/test_memory_policy_linux.cpp` (`#ifdef SHNG_ARCH_ARM64` block; TEMPLATE_TEST_CASE "protect, restore and write keep the BTI guard of a code page")

- [ ] **Step 1:** Add `k_bti_ret {0x5F, 0x24, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6}` (`bti c; ret`) and `k_bti_nop_ret {0x5F, 0x24, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6}` (`bti c; nop; ret`) as `constexpr std::array<std::uint8_t, N>`. The test uses `make_code(k_bti_ret)`, writes `k_bti_nop_ret`, and checks with `memcmp` that the write landed before it calls the code.
- [ ] **Step 2: Verify.** At the base commit the case dies with SIGILL on `tools/linux-vm.sh arm64-glibc linux-arm64-gcc debug -R "keep the BTI guard"` (record it); after, the `posix_mprotect` and `linux_raw_syscall` instances pass on arm64-glibc and arm64-musl, and the `linux_proc_self_mem` instance passes on arm64-glibc (on arm64-musl it is Task 3's refused branch).
- [ ] **Step 3: Commit** `test: give the BTI guard test's code a landing pad`.

### Task 3: Report a kernel that refuses forced /proc/self/mem writes

**Files:**
- Modify: `src/policy/linux/memory.cpp` (`linux_proc_self_mem::prepare`, `::write`), `include/shng/policy/memory_linux.hpp` (contract of `linux_proc_self_mem` and its `write`)
- Create: `tests/support/proc_mem.hpp`
- Modify: `tests/test_memory_policy_linux.cpp`, `tests/test_inline_hook.cpp` (`check_pad_hook`), `examples/12_policies.cpp`

**Interfaces:**
- Produces (memory.cpp, anonymous namespace): `enum class mem_force : std::uint8_t { unknown, allowed, refused };`, `constinit std::atomic<mem_force> g_force {mem_force::unknown};`, `auto forced_writes(int fd) -> mem_force;` (probes once: an anonymous private `PROT_READ` page, `pwrite` of one byte through `fd`; 1 written gives `allowed`, EIO gives `refused`, anything else leaves `unknown`; unmaps on every path).
- Produces (tests): `namespace shng::test { auto kernel_forces_proc_mem_writes() -> bool; }` in `tests/support/proc_mem.hpp`, Linux only, an independent raw probe (`open("/proc/self/mem", O_RDWR | O_CLOEXEC)`, an anonymous `PROT_READ` page, `pwrite` 1 byte, close and unmap; `REQUIRE(errno == EIO)` when it fails; function-static cache).

- [ ] **Step 1: Failing tests.**
  - New TEST_CASE "proc_self_mem refuses a read-only page only where the kernel forbids forced writes" with SECTIONs "read-only page" (allowed kernel: write succeeds, content changed, protection unchanged; refusing kernel: `errc::not_supported`, `os_code == EIO`, content unchanged), "writable page" (succeeds on both), "unmapped page" (an allocated-then-freed page: `errc::failed_to_write` on both kernels).
  - In the `linux_proc_self_mem` instances of "memory policy writes RX code and restores protection", "proc_self_mem writes without changing protection", "prepare then protect and write succeed" and "protect, restore and write keep the BTI guard of a code page": on a refusing kernel assert, through a local helper `void check_refused_write(std::uintptr_t at, std::span<const std::uint8_t> old)`: the write fails, `not_supported`, `EIO`, the bytes are the old ones, the protection is still RX, and calling the code runs the old bytes. Otherwise the current assertions.
  - `check_pad_hook`: `const bool guarded = guard_bti(code);` and when the policy's memory is `linux_proc_self_mem`, the page is guarded and the kernel refuses: `REQUIRE_FALSE(h)`, `not_supported`, `EIO`, bytes unchanged, the function still returns 43.
  - These fail first on the Alpine guests (today `failed_to_write`).
- [ ] **Step 2: Implement.** `prepare()` calls `forced_writes(fd)` after the descriptor opens, so the probe runs before any freeze. `write()` maps an error from `mem_fd::write` with `os_code == EIO` to `make_error(errc::not_supported, e.address, EIO)` only when `forced_writes(fd) == mem_force::refused` and `os::query(e.address)` shows a mapped page without `access::write`; every other failure stays as it is. `mem_fd` is unchanged (FreeBSD shares it). The header contract names `CONFIG_PROC_MEM_FORCE_PTRACE` and `CONFIG_PROC_MEM_NO_FORCE`, the boot parameter `proc_mem.force_override`, that writes to writable pages still work, and that the policy never changes protection to get around the refusal.
- [ ] **Step 3: Example.** `examples/12_policies.cpp` treats `errc::not_supported` from the `linux_proc_self_mem` pack like the existing FreeBSD procfs skip and prints `linux_proc_self_mem: skipped, this kernel refuses forced writes through /proc/self/mem`; the last line stays `ok`.
- [ ] **Step 4: Verify.** Refused branch: arm32-musl, arm64-musl, rv64-musl guests (`-R "proc_self_mem|memory policy|BTI|landing pad|example.policies"` plus the full ctest of one preset). Allowed branch: native linux-x64-gcc full ctest, arm64-glibc and rv64-glibc guests. Confirm no new `/proc/self/maps` mapping or descriptor stays after the probe (count `/proc/self/fd` and maps lines around `prepare()` in a focused check, report it).
- [ ] **Step 5: Commit** `fix(linux): report a kernel that refuses forced writes through /proc/self/mem`.

### Task 4: A hardware callback that leaves pc on the target resumes through the slot on Linux

**Files:**
- Modify: `src/os/posix/breakpoint_signal.cpp` (`run()`), `include/shng/breakpoint_hook.hpp` (the paragraph on a callback that resumes at the target, which still calls ARM "not verified")
- Test: `tests/test_breakpoint_hook.cpp` ("a hardware breakpoint callback that resumes at the target runs it once", now inside the x86/x64-only block)

- [ ] **Step 1: Test.** Move the case out of the `#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)` block so it builds wherever hardware hooks exist, and fix its comment to describe the contract on every OS. Add a SECTION or sibling case where the callback sets pc to a different valid address (for example a second function) and assert it resumes there and the target's hook is not re-entered.
- [ ] **Step 2: Implement.** In `run()`, under `#if defined(SHNG_OS_LINUX) && defined(SHNG_HAS_HARDWARE_BREAKPOINTS)`, after `dispatch(r, uc)`: if `r.kind == breakpoint_kind::hardware && freeze::ip(uc) == r.trap_address`, `freeze::set_ip(uc, r.slot_entry)`. Check that ARM32 `freeze::set_ip` turns bit 0 of the slot entry into CPSR.T the way `dispatch`'s store does; fix it in this task if it does not. Update the header paragraph: on every OS a callback that leaves pc on the target runs the instruction from its copy in the slot.
- [ ] **Step 3: Verify.** Native linux-x64-gcc and linux-x86-gcc (passes before and after: RF); arm64-glibc and arm64-musl guests; arm32 guests: the moved case fails under QEMU for the re-arm reason (second call `calls == 1`), which Task 5 confirms and excludes; record its output. FreeBSD amd64 VM if win11 is shut off (hardware hooks there use the same handler; skip and say so if the case does not build on FreeBSD).
- [ ] **Step 4: Commit** `fix(linux): resume a hardware callback that leaves pc on the target through the slot`.

### Task 5: Confirm QEMU's missing AArch32 mismatch breakpoints, then exclude exactly what they break

**Files:**
- Modify: `tools/linux-vm.sh` (arm32-glibc and arm32-musl guests: the ctest command built near `ctest_cmd`)
- Create (git-ignored, local): `.superpowers/step3-grounding/qemu-issue-arm32-mismatch.md`

- [ ] **Step 1: Confirm on QEMU.** Add `-d unimp -D <file>` to the arm32 guest's qemu line locally (not committed), run "hardware breakpoint runs the callback without writing code", and record whether `arm: address mismatch breakpoint types not implemented` appears at the first hit.
- [ ] **Step 2: Confirm the library half on another kernel.** On the arm64-glibc guest (compat: `32-bit EL0 Support`), add armhf (`dpkg --add-architecture armhf; apt-get install libc6:armhf libstdc++6:armhf`) at runtime, not in the committed provisioning, and run the linux-arm32-gcc test binary for the four failing cases, Task 4's moved case and "a foreign perf SIGTRAP reaches the previous handler past a hardware hook", plain and with `SHNG_TEST_BREAKPOINT_THUMB=1`. Expected: all pass. If any fails there, stop and report: the exclusion is not justified for it.
- [ ] **Step 3: Find the aggregate hang.** CI run 49425639982's arm32-musl-clang shared `breakpoint.hooks` hit its 1200 s TIMEOUT once (it normally takes about 100 s); its last output was the trampoline_rsp failure. On the arm32-musl guest, run the `[breakpoint]` aggregate with `--durations yes` (or a reporter that names each case as it starts) with `--repeat until-fail:10` and the CI time scale, and identify the case that hangs. If it is one of the re-arm cases, it joins the exclusion; if not, stop and report it with the case name.
- [ ] **Step 4: Exclude exactly.** In `tools/linux-vm.sh`, for the arm32 guests only, a bash array `rearm_cases` holding the exact names confirmed in Steps 1-3 (the four re-arm cases, Task 4's moved case, and the hang if Step 3 put it there), with a comment that QEMU does not implement AArch32 address-mismatch breakpoints, which the Linux ARM32 kernel uses to re-arm a hardware breakpoint after a hit, so these cases miss every hit after the first there. The ctest command gets `-E` with an anchored alternation of those names and of `breakpoint\.hooks(\.thumb)?`; then the script runs the two aggregates itself in the guest as `safetyhook-ng.tests "[breakpoint]" ~"<name>"...` (the second with `SHNG_TEST_BREAKPOINT_THUMB=1`), accumulating the exit status with ctest's, and prints the excluded names so the log shows them. `tools/ci-preset.sh` needs no change if it calls `linux-vm.sh`; check.
- [ ] **Step 5: QEMU issue draft.** Write `.superpowers/step3-grounding/qemu-issue-arm32-mismatch.md`: QEMU version, the LOG_UNIMP line, the kernel mechanism (`enable_single_step()` / `disable_single_step()` in `arch/arm/kernel/hw_breakpoint.c`), a minimal reproducer (a perf execute breakpoint hit twice from user space), and the result of a search of existing QEMU issues for the gap (state that the search was made and what it found, or that it could not be made).
- [ ] **Step 6: Verify.** `tools/linux-vm.sh arm32-glibc linux-arm32-gcc debug` and `arm32-musl linux-arm32-musl-gcc debug`: full ctest green except the 3c-owned "signal_stop stops threads that are being created" if it fails; the log lists the excluded names and the aggregates' own runs pass. `shellcheck tools/linux-vm.sh` clean.
- [ ] **Step 7: Commit** `ci: leave out the ARM32 hardware cases QEMU cannot re-arm in the arm32 guests` (body: the confirmation results of Steps 1-3).

### Task 6: Cross-vCPU stale translation: reproduce outside the library, then pick the guest TCG mode

**Files:**
- Create (git-ignored, local): `.superpowers/step3-grounding/tcg-smc/` (reproducer source, results, `qemu-issue-tcg-smc.md`)
- Modify (only if Step 3 says so): `tools/linux-vm.sh` (qemu lines of the affected guests), `tools/freebsd-vm.sh` (riscv64 and aarch64 qemu lines), `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md` (Step 4 note on the FreeBSD vmactions rows)

- [ ] **Step 1: Reproducer.** A standalone C program, no library code: thread A spins on a small code buffer whose first instruction branches to itself (`j .` on RV64, `b .` on AArch64) and falls through to a return when patched; thread B waits until A is spinning, writes the NOP over the branch, and makes it visible the documented way for the architecture (RV64 Linux: `__riscv_flush_icache` / `riscv_flush_icache(start, end, 0)`; AArch64: `__builtin___clear_cache`), then waits a bounded time (scaled, at least 20 s) for A to return; repeated N times per run. It prints the iteration that stuck and A's pc (via a signal) when it does.
- [ ] **Step 2: Run it.** rv64-glibc and arm64-musl guests, 1000 iterations each, idle host and with the host loaded; record stuck counts. Then, in the same guests with the qemu line changed locally to `-accel tcg,thread=single` (keeping `-smp 4`), the same runs. Outcomes:
  - Stuck under MTTCG, never under `thread=single`: the emulator. Continue.
  - Never stuck under MTTCG: the reproducer does not show it, so the library's write and flush path (`os::flush_icache` on RV64 Linux and FreeBSD, the test's `poke`) is suspect; stop and report with the data.
- [ ] **Step 3: Measure and decide.** With `thread=single`, run one CI-equivalent guest job locally (`tools/ci-preset.sh linux-rv64-gcc` for one link form, Debug and Release, `SHNG_TEST_TIME_SCALE=4`) and the two library cases that showed it ("a return trap resumes from the thread's own entry, not the slot" and "a hook's own trap in flight is retried and never passed on", `--repeat until-fail:200`). Apply `thread=single` to every guest of `tools/linux-vm.sh` and to the riscv64 and aarch64 guests of `tools/freebsd-vm.sh` if both library cases pass all repetitions and the job time projects under the CI job's 180-minute timeout at the step 2 runner slowdown (about 3x); otherwise stop and report the numbers. The comment at the qemu lines states that multi-threaded TCG can keep running a stale translation of code another vCPU rewrote. The FreeBSD aarch64 and riscv64 CI rows run under vmactions, which takes no qemu flags: record in the spec's step 4 section that they stay on multi-threaded TCG and that moving them to `tools/freebsd-vm.sh` is the remedy if they turn red for this cause.
- [ ] **Step 4: QEMU issue draft.** `qemu-issue-tcg-smc.md`: QEMU version, architectures, the reproducer, the stuck rates under both modes, and the result of a search of existing QEMU issues.
- [ ] **Step 5: Verify.** If applied: the rv64-glibc and rv64-musl guests' full ctest for one preset each (green except Task 3-owned items already fixed and 3c-owned items), the arm64-musl guest's registry cases, the FreeBSD riscv64 guest's return-trap case `--repeat until-fail:100`. `shellcheck` clean.
- [ ] **Step 6: Commit** (only if applied) `ci: run the TCG guests with single-threaded TCG so code another vCPU rewrites is seen`.

### Task 7: Remaining emulator comments outside the breakpoint code

**Files:**
- Modify: `src/os/linux/maps.hpp` (comments at the vectors page, the `k_maps` source order, and `bti_guard`), `include/shng/policy/memory_posix.hpp` (the `protect` doc's qemu-user sentence)

- [ ] **Step 1:** Reword without the emulator: the vectors page comment names the ARM kernel and the arm64 compat layer only; the source-order comment says `/proc/self` comes first because every kernel has it, and `/proc/thread-self` (Linux 3.17) is read when self cannot be opened or lists nothing, as once the leader is a zombie (keep the order, ruling 5); `bti_guard` and `protect` drop the qemu-user sentences (a kernel without smaps, or one that lists no `bt` flag, reads every mapping as unguarded: keep that if the code does it). Leave `threads_linux.hpp` and `signal_freeze.cpp` to plan 3c.
- [ ] **Step 2: Verify.** `git grep -n -i qemu -- src include` lists only `threads_linux.hpp` and `signal_freeze.cpp`; clang-format clean; linux-x64-gcc Debug builds.
- [ ] **Step 3: Commit** `docs: drop the emulator from the Linux maps and BTI comments`.

### Task 8: Record step 3b in the spec

**Files:**
- Modify: `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`

- [ ] **Step 1:** In step 3's "Found on real kernels" items and the 3a record of the TCG item, mark what this plan closed by commit subject, record rulings 1-6 where they differ from the spec text, the confirmation results of Task 5, the reproducer results and the decision of Task 6, and that the arm32 "being created" failure and the remaining qemu comments in `threads_linux.hpp` and `signal_freeze.cpp` belong to plan 3c. Correct the spec's arm32 `:5180` inference (the watchpoint was refused for being store-only on ARMv7 debug, not for slot exhaustion).
- [ ] **Step 2: Verify.** ASCII only; paragraphs not hard-wrapped; every cited subject exists in `git log`.
- [ ] **Step 3: Commit** `docs: record step 3b`.
