# Faithful verification and CI

## Intent

A green CI run should mean the library is correct on the kernels and hardware it targets. Today several targets are tested only under qemu-user or TCG, and both distort kernel behavior. That has pushed code and tests toward accommodating the emulator (`SHNG_TEST_UNDER_QEMU`, `let_probe_land()`, relaxed or skipped tests). The owner does not want any fix in the code that is only needed to satisfy an emulator.

A review of d5a0ebe..ec7c82c (two independent multi-agent passes, Opus and Fable, each finding checked by a skeptic) found real defects, among them several that only an emulator exposed but that also exist on real kernels. This design covers fixing those findings, standing up environments that can verify the fixes faithfully, and reshaping CI so every target runs on a real kernel.

## Goals

- Every supported target runs its tests on a real kernel of that OS and architecture in CI: natively, in KVM, or in a full-system TCG VM.
- The microarchitectural class (icache coherence, weak memory ordering, timing, debug registers) is covered on real silicon wherever a free option exists.
- No code path, constant or comment in `src/` or `include/` exists only for an emulator. Tests do not detect emulators.
- The review findings below are fixed, each verified in an environment faithful for the class of the bug.
- Hardware breakpoint tests actually run in CI where the platform supports them, and fail rather than skip there.

## Non-goals

- Self-hosted runners or bought hardware. The owner has no resources to self-host.
- Native armv7 hardware. No free option exists, so armv7 stays covered at the kernel-ABI level only (TCG, and freebsd32/compat on arm64).
- Windows ARM64 hardware breakpoints. That is the next feature, after this work, starting with a probe job on the runner.
- Entry-safe patch publication (trap first, tail, then first instruction) across all architectures. It would close the remaining freeze holes at the write itself, but it is a separate design.

## Anti-goals

- Any `#ifdef`, runtime check, timeout or tolerance in the library chosen because an emulator misbehaves.
- A test that detects an emulator and changes what it asserts. One sanctioned exception: Wine. It is never used in CI and never the reference for a fix; it stays a fast local smoke test for the msvc-wine presets, and `under_wine()` SKIPs remain only for Wine-specific hangs. Real Windows (CI and the win11 VM) runs every test.
- A test that SKIPs on CI where the feature is expected to work.
- Treating a failure seen only under TCG or Wine as a library bug before it is reproduced on KVM or real hardware.

## Constraints

- GitHub-hosted runners (public repo, free) plus free external services. Concrete facts the design rests on, from the environment research (December 2026):
  - x64 runners give KVM to x86-64 guests only. aarch64, armv7 and riscv64 guests run under TCG.
  - `ubuntu-26.04-arm` is native arm64 (Cobalt 100 / Neoverse N2, plus some Neoverse V3 hosts). GitHub ended AArch32 user space on hosted runners on 2026-12-08, so arm32 cannot run natively there.
  - Neoverse N2 and V1 report `CTR_EL0.DIC=IDC=1`, so the arm64 runners cannot catch a missing icache flush.
  - RISE RISC-V runners (`ubuntu-24.04-riscv`) are a GitHub App, free for open-source repos: Scaleway EM-RV1 bare metal (TH1520, C910 cores), vendor kernel 5.10, thin capacity, Ubuntu 24.04 userland (glibc 2.39).
  - Ubuntu kernels default to `perf_event_paranoid=4`, which refuses all unprivileged perf. Rootless podman's default seccomp profile returns EPERM for `perf_event_open` without `CAP_PERFMON`. Together these make every Linux hardware-breakpoint test SKIP in CI today (184/184 on x64, 152/152 on arm64, 144 on arm32 in run 48965375655).
  - Windows x86/x64 runners already run the hardware hooks on real Windows (Hyper-V): 160 executions each passed in that run.
- Local host: Fedora, 16 cores, 86 GB RAM, KVM, qemu-system for x86_64/aarch64/riscv64, libvirt/virt-manager, about 160 GB free on /home. The win11 libvirt domain already exists.
- GCC Compile Farm accounts are free for FOSS developers and give SSH to real hardware: cfarm94 (VisionFive 2, U74, Alpine musl, kernel 7.3), cfarm95 (BPI-F3, SpacemiT X60, Debian 13), cfarm424-426 (Altra N1 arm64), cfarm427 (FreeBSD 16.0 arm64), cfarm430 (FreeBSD 16.0 amd64). These are for manual verification, not CI.
- Project rules as usual: commits written as the owner, Conventional Commits, ASCII only, no comments that explain past bugs, never push.

## Fidelity classes

| Class | What it covers | Faithful environments | Not faithful |
|---|---|---|---|
| Kernel ABI | signal codes and frames, ucontext/CONTEXT layouts, `/proc`, `perf_event_open`, ptrace, sysarch, `thr_kill`, VEH dispatch, Get/SetThreadContext | native, KVM, full-system TCG | qemu-user (no perf, cacheflush and `riscv_flush_icache` are no-ops, vfork is fork, `/proc/self/task`, `status` and `mem` are the host's, SigBlk is the host mask, its own sigframes), Wine |
| Microarchitecture | icache coherence, weak ordering, timing, debug-register pass-through | native or KVM on matching silicon | any TCG (coherent fetch, TSO host, 10-50x timing), Wine |

Rule: a failure seen only in a non-faithful environment for its class is reproduced in a faithful one before any library change. If it cannot be reproduced there, the library is not changed; the test or the environment is.

## Approaches

**A. Full-system everywhere (picked).** Stop running tests under qemu-user. Linux arm32 and rv64 run in qemu-system VMs on x64 runners, the way FreeBSD already does. Linux rv64 also runs on RISE hardware. arm64 stays native. `SHNG_TEST_UNDER_QEMU` and `let_probe_land()` are deleted. Cost: VM images to cache and boot, and slower jobs; user code under TCG runs at roughly qemu-user speed, so the cost is mostly boot.

**B. Tiered labels.** Tag tests pure / kernel / hardware, run only pure tests under qemu-user and the rest in VMs and natively. Faster feedback, but a taxonomy to maintain forever and qemu-user kept in the loop.

The owner picked A because it removes the whole emulator-accommodation category, which is the point of the work.

## Order

1. Cheap CI fixes that are wrong regardless of approach.
2. Local verification environments, ending with the Linux arm32 and rv64 CI jobs moved from qemu-user onto `tools/linux-vm.sh` guests. This move comes before step 3 so that step 3's removal of the qemu-user accommodations never leaves CI running tests under qemu-user without them. Tests that qemu-user used to SKIP now run on a real kernel; if they fail there, that is a real failure for step 3, not a reason to restore the SKIP.
3. Library and test fixes from the review, each verified in a faithful environment.
4. The rest of the CI redesign: RISE, cleanup of the qemu-user scripts, time scale.

Each step lands as its own commits and is pushed by the owner before the next starts, so CI shows each step's effect.

## Step 1: cheap CI fixes

- FreeBSD riscv64 "Error listing tests" is SIGILL: Ubuntu's clang 22 defaults every riscv64 triple to RVA23. Pin `-march=rv64gc -mabi=lp64d` in `cmake/toolchains/freebsd-rv64.cmake`, and the same in `linux-cross.cmake`'s clang branch for the Bootlin rv64 musl preset. Correct the "Unchanged: FreeBSD" line in the toolchain-versions spec.
- FreeBSD armv7 "VM not ready after 3600 s": `tools/freebsd-vm.sh` boots `-cpu max`, which hangs with Ubuntu 26.04's edk2 2025.11 (LPA2). Boot a model without FEAT_LPA2 that still has AArch32 EL0 (`cortex-a72` or `neoverse-n1`). Upload the serial log as an artifact on failure.
- `tools/freebsd-guest-test.sh` stops at the first failing preset; accumulate a status instead. It also never runs the examples for armv7; run them, with every example printing one fixed last line that the script checks.
- `tests/test_got_hook_elf.cpp:244` assumes dlsym and data relocations agree, which i386 FreeBSD does not do. Capture `const auto word = *fn_word;`, require `*past == word + 1` and that calling `word` as `pid_t (*)()` returns `real_pid()`; after hooking check `*fn_word == word` and `*past == word + 1` instead of comparing them to `real`. Keep `hook->original() == real`, a JUMP_SLOT value that agrees with dlsym on every loader. `elf.cpp` stays.
- Hardware breakpoints in Linux CI: `sudo sysctl -w kernel.perf_event_paranoid=2` on Linux runners, `--cap-add=CAP_PERFMON` in `tools/container-run.sh`, and a CI environment switch (`SHNG_TEST_REQUIRE_HARDWARE=1`) that turns `require_hardware()`'s SKIP into a failure on jobs expected to support perf breakpoints: Linux x86, x64 and arm64 now, and Linux arm32 once it runs in a qemu-system guest (step 2). On arm32 the debug registers are QEMU's model and no free ARMv7 silicon can confirm a failure, so a failure seen only there is treated as unconfirmed: analyzed, reported upstream if it traces to QEMU's model, and fixed in the library only if reasoning shows a real-kernel bug.
- `tests/test_breakpoint_hook.cpp:2779`: the hardware reset-from-callback test is SKIPped on every Windows build for a Wine-only hang. Use the runtime Wine check so it runs on real Windows.
- Log `lscpu` and, on arm64, `CTR_EL0` in each native job so a result can be tied to a core.
- `cancel-in-progress` cancels pushes to main; limit it to pull requests.
- Give vmactions jobs `cpu: 4` (the input exists at the pinned SHA).

## Step 2: local verification environments

- One script per OS family drives both local runs and CI, so what is verified locally is what CI runs: the existing `tools/freebsd-vm.sh`, and a new `tools/linux-vm.sh` that mirrors it (same cache layout under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/`, same reuse of a running VM, same exit-code contract, cross-build on the host and run in the guest).
- `tools/linux-vm.sh` targets: arm32, arm64 and rv64, each in a glibc guest and a musl guest, every guest running its distribution's own kernel. x86/x64 Linux needs no VM locally (host plus podman); optional KVM guests for older kernels (5.10, 5.15) are welcome but not required.
- Recommended guests (research of 2026-12-12; image serials pinned, checksums verified):

| Guest | Image | Boot | qemu |
|---|---|---|---|
| arm32 glibc | Ubuntu 26.04 armhf cloud image plus its unpacked kernel and initrd | direct `-kernel`/`-initrd`, cloud-init NoCloud seed | `qemu-system-arm -M virt -cpu cortex-a15` (LPAE kernel) |
| arm32 musl | Alpine 3.25 armv7 netboot (vmlinuz-lts, initramfs-lts, modloop-lts), diskless, `ssh_key=` and `pkgs=` on the cmdline | direct `-kernel`/`-initrd` | `qemu-system-arm -M virt,highmem=off -cpu cortex-a15`, virtio-mmio devices (`virtio-net-device`, `virtio-blk-device`): its kernel has no PCI host driver for virt |
| arm64 glibc | Ubuntu 26.04 arm64 cloud image | edk2 | `qemu-system-aarch64 -M virt -cpu neoverse-n2` (no LPA2; same breakpoint counts as the runners) |
| arm64 musl | Alpine 3.25 aarch64 cloud-init qcow2 | edk2 | same |
| rv64 glibc | Debian riscv64 (forky) image, RV64GC userland, glibc 2.43 | edk2 pflash, as `freebsd-vm.sh` | `qemu-system-riscv64 -M virt -cpu rv64` |
| rv64 musl | Alpine 3.25 riscv64 standard ISO, diskless; kernel unpacked to a raw Image | direct `-kernel`/`-initrd`, OpenSBI | `qemu-system-riscv64 -M virt -cpu rv64` |

  Ubuntu guests match the Ubuntu 26.04 cross sysroot (glibc 2.43, libstdc++ 16). Every guest kernel checked has PERF_EVENTS, PROC_FS and SCHED_INFO; the arm kernels have HAVE_HW_BREAKPOINT, and QEMU's cortex-a15 models the v7.1 debug registers (6 BRPs, 4 WRPs). Guests get cmake (for ctest), rsync and `kernel.perf_event_paranoid=2` at provisioning.
- Tests run with ctest inside the guest: the host cross-builds, rsyncs the source tree and the build tree into the guest at the same absolute paths (mtimes preserved, build tree writable, since Catch's PRE_TEST discovery writes there), and runs `ctest --preset`. The toolchain files no longer set `CMAKE_CROSSCOMPILING_EMULATOR`, so neither add_test lines nor Catch's executor name qemu-user. The FreeBSD riscv64 and armv7 paths move to the same ctest-in-guest model: their add_test parser drops ENVIRONMENT, TIMEOUT and SKIP_RETURN_CODE, so `breakpoint.hooks.thumb` on FreeBSD armv7 runs the A32 suite twice and never tests Thumb, and the examples are skipped.
- Windows stays on the existing win11 libvirt domain over SSH.
- Persistent libvirt domains are used only where interactive debugging needs one; the scripts stay the reference.
- Disk budget: keep the sum of images and overlays under about 100 GB.
- The owner requests a GCC Compile Farm account. Until it exists, microarchitecture-class fixes are verified by reasoning plus whatever the arm64 runner shows, and are marked as such in the commit message.

## Step 3: library and test fixes

Findings from the review, by area. Findings marked plausible are fixed only once reproduced in a faithful environment or traced concretely in the code; otherwise they are dropped and the plan records why. Severity: important (introduced in the range), pre-existing, nit. Where both review passes found the same thing it is marked (both).

### Breakpoint dispatch

- important (both): `is_two_byte_int3_at` (2984c3b) passes a hook's own stale trap when the restored instruction starts with `03` after a `CD` byte. Record the hook's original first byte, and the byte before the trap address when on the same page, in the record and in the tombstone. Pass as a two-byte INT 3 only when the bytes now there differ from what the hook saw, or the state is unknown. Replace the test that hooks inside a real `CD 03` with one that writes `CD 03` over a tombstone whose hook saw other bytes, and add one that a stale trap on an `xx CD | 03` layout is still resumed.
- pre-existing (both): `let_probe_land()` waits out the settle deadline on real kernels for a qemu-user delivery quirk. Delete it; rely on `release_signal()`'s SIG_IGN, which is correct on Linux and FreeBSD.
- pre-existing: `retry_stale`'s once-per-state rule misfires with nested signal frames on one thread. Key the record on the trapped stack pointer as well.
- pre-existing: a `fork()` child inherits in-flight registry state (`active`, `users`, the writer lock). Add a `pthread_atfork` child handler that resets state belonging to threads that no longer exist; take the writer lock in prepare.
- pre-existing: the next publish erases a destroyed hook's tombstone once the registry is nearly full. Keep tombstones in their own small ring that publish does not clear.
- pre-existing: the POSIX handler reads the trap address without checking it is readable. Read it fault-free (`process_vm_readv` on the own pid on Linux; an equivalent on FreeBSD) and pass on when unreadable.

- observed in CI after step 1 (run 49105693295, each once, not yet reproduced): linux-x86-gcc, `reset_from_callback_while_another_runs` (test_breakpoint_hook.cpp:2792) saw a callback run after the hook had reset (`calls == after`: 3 == 2), the same family as the Windows hang and the Linux x64 failure below; windows-x86-clang-cl, "settle called between the handler and the landing fails at once" (test_breakpoint_registry.cpp:807) got `late == false`; FreeBSD riscv64 under TCG, "a return trap resumes from the thread's own entry, not the slot" (test_breakpoint_registry.cpp:1295) timed out in `wait_for(done)`. Reproduce each before deciding whether it is the library, the test or TCG speed.

### Windows debug registers and freezing

- important: `foreign_use()` treats an enabled debug register holding 0 as foreign, so the 63d3dcf context keeps it and the slot stays blocked on that thread. Apply the same "enabled and nonzero and not ours" rule as `is_own_dr_hit`.
- important: the `is_own_dr_hit` fallback claims a foreign trap-flag single step that lands on a hook address. Accept the fallback only for a (thread, address) pair that a freeze actually rewrote, recorded when arm/disarm/refresh wrote a thread whose captured IP was that address.
- important (both, different angles): `thread_ended()` resolves `NtQueryInformationThread` lazily inside a freeze (loader lock), and treats the Terminated flag as "runs no user code again". On NT a cross-thread `TerminateThread` sets the flag in the terminator's context before the exit APC is queued, and the target keeps executing user code until that APC lands (unbounded in principle). Only a signaled handle proves it is gone. Rule: resolve the export before any freeze. Skip a thread only when its handle is signaled. When a call on a thread fails and it is marked terminated, wait on its handle within the remaining freeze budget (never INFINITE: a debugger or a driver can hold exit), and fail with `thread_freeze_failed` if it does not signal. The terminator may itself be among the frozen threads, so the flag can be set with no APC queued yet; the bounded wait turns that into a failure, not a hang. Fix the `thread.hpp` contract comment to match.
- pre-existing (observed on native Windows 11 x86 during step 1: "a toggled hardware hook's own trap never reaches a later handler" failed 2 of 4 runs with `6 == 5`, Dr6 0x0): `is_own_dr_hit` vetoes the library's own register at the hit address when a freeze left Dr6 cleared. Do not veto with a register that holds the address when that address is ours in that slot; update the registry test that encodes the current rule.
- pre-existing, top priority (observed during step 1): "reset from a hardware callback with default policies while another thread calls the target" hangs on native Windows 11 (win11 KVM VM), x64 and x86 Debug, every run. It also failed once on Linux x64 (native, 1 of 4 full `ctest -j8` runs on the owner's host), so it is not Windows-only. Its SKIP covers all of Windows until this is fixed. First run it on the GitHub Windows runner to tell a library bug from a KVM debug-register quirk, then find the root cause and remove the SKIP.
- pre-existing: `win_trap` lets an installer fault make the page executable for every thread before the patch is written. Treat it as "page cannot be trapped" and rerun as `win_suspend_all`, as for excluded pages.
- pre-existing: `win_trap` teardown removes the VEH at exit in an executable while other threads still run. Register teardown only when not part of the executable, as `breakpoint_veh.cpp` does.
- pre-existing: `retry_if_executable()` continues execution for any execute fault on a now-executable page, taking it from another copy of the library. Continue only for pages this copy trapped recently.
- pre-existing: `win_suspend_all` misses a thread created by the kernel or another process after the last enumeration. Re-enumerate once after `fn` and report a new thread as a freeze failure, and document the residual window.
- nit: a retired address stays ours forever in `dr_slot`, swallowing a foreign breakpoint later set on it in the same slot. Bound the retired list's lifetime.

### POSIX freezing

- pre-existing (both): the 5 ms block grace runs on the freezer's wall clock, so a creator descheduled inside `pthread_create` is abandoned and its child runs unsignalled during the write. This is the rv64 CI failure, widened by qemu-user but real on any kernel. Replace the clock with a classification of each slot that was blocked when found:
  - libc-internal block, never abandoned (waits until the `freeze_timeout_ms` deadline, then `thread_freeze_failed`): glibc, signal 33 (SIGSETXID) in the mask, which only `internal_signal_block_all` sets and the public mask APIs strip; musl, signal 33 or 34 in the mask (`__block_all_sigs`; not 32, which musl's SIGEV_THREAD timer helper keeps blocked for life); FreeBSD, SIGCANCEL (32) in `ki_sigmask`. This also covers `posix_spawn`, `_Fork`, `abort` and the glibc thread-exit path.
  - any other blocked slot, on every libc: keep waiting while the thread is in state R or D, or while its CPU time advanced since the last poll; abandonable once it is in S or T with CPU time unchanged over two consecutive polls, or once it has consumed a threshold of CPU time (about 10 ms; at least two stat ticks on FreeBSD) while continuously blocked. Settle collectively, as now. A `sigwaitinfo` thread is still abandoned at once.
  - Linux CPU time comes from the thread's CPU clock (`clock_gettime` on the per-thread CPUCLOCK_SCHED id, as `pthread_getcpuclockid` builds it), the state from `/proc/self/task/<tid>/stat`, which `signal_stop.cpp` already parses. FreeBSD uses `ki_stat`, `ki_oncpu` and `ki_runtime` from the kinfo_proc it already reads.
- pre-existing: a thread inside `posix_spawn`/`system`/`popen` reads as blocked and is abandoned while its CLONE_VM child runs. Covered by the libc-internal class above (both glibc and musl block those signals there).
- pre-existing: a thread abandoned as blocked, or starved in the handler's prologue across a retry, resumes with no remap. Keep the completed freeze's maps reachable (immutable, tagged with the generation) while any of its slots is still blocked, and apply the remap without parking when the late signal arrives.
- pre-existing (both): only the innermost signal context is remapped. The removal half is narrowed by the trampoline quarantine (see hooks and relocation). The install half has no kernel interface to fix; document it in the policy contract next to the blocked-thread risk, and fail the freeze when a parked thread shows a detectable nested frame (`SS_ONSTACK`, or a `uc_sigmask` beyond the thread's baseline) and the maps are non-empty.
- pre-existing: the freezing thread calls cancellation points while threads are parked. Disable cancellation for the duration of `run()` on Linux and FreeBSD.
- pre-existing: the stop handler lacks `SA_ONSTACK`. Add it.
- nit: claiming a SIG_DFL real-time signal and flushing it with SIG_IGN discards instances queued for `sigwaitinfo`/`signalfd`. Skip signals that any thread has blocked (a sign of a sigwait consumer) when choosing the stop signal, or document it.

### Hooks and relocation

- pre-existing: `mid_hook::reset` frees the stub and destroys the callable while a thread may still be inside. Count threads in the stub (increment at entry, decrement before the final branch). `reset()` waits for zero for at most `freeze_timeout_ms` after disable and leaks the stub, trampoline and callable on timeout, or when called from the hook's own callback, the same rule `breakpoint_hook` documents. Destroy the callable only at zero.
- Quarantine, for every hook that frees a trampoline or stub at reset (inline, mid and any other user of `P::alloc::free`): the engine does not free it at reset but puts it on a quarantine list, and frees it once a later freeze sees no thread's IP inside it. This lives in the engine; the alloc policy contract does not change. A thread whose outer signal frame was interrupted inside the trampoline is not visible to that check and stays a documented residual risk. Hook/unhook loops must not exhaust near-allocation reach: quarantined blocks are reclaimed on the next freeze, and an allocation that fails for lack of near memory first reclaims what it can.
- pre-existing: a stolen `call` is relocated as a real call from the trampoline, so its return address escapes into the trampoline. When it is the last stolen instruction, emit it as "set return address to target+stolen, jump to callee". Otherwise refuse with `unsupported_instruction`.
- pre-existing: ARM64 disable remaps a thread on the trampoline's `BTI jc` to target+4 with PSTATE.BTYPE still set, which faults on a PROT_BTI page. Clear BTYPE whenever the freeze moves a PC.
- pre-existing: `got_hook`'s destination-equals-original check misses the executable's canonical PLT alias, allowing a self-loop. Report `bias + st_value` for an undefined symbol with a nonzero value and reject it too; add a test with `&getpid`.
- nit: `mem_fd::write` returns on a short or failed `pwrite` without flushing or rolling back. Roll back what was written, then flush.
- nit: `os::flush_icache` silently degrades on RV64 (local fence only) and ARM32 (none) when the kernel call fails. Return the error to the caller.

### Tests

- pre-existing (both): the Linux "being created" test asserts what the policy disclaimed. After the freeze fix it asserts natively again; under no environment does it change its assertion.
- pre-existing: the Linux and FreeBSD "being created" tests reset with `reset()`, hiding a failed disable. Check `disable()` explicitly, describe failures, and count timeouts separately from correctness violations.
- pre-existing (plausible): the registry test turns a worker stuck on a restored instruction into a WARN plus retry, which hides icache bugs. Fail on the first miss. If TCG really needs the retry, that is a QEMU bug to report, not a tolerance to keep.
- All `under_qemu()` uses and `SHNG_TEST_UNDER_QEMU` are removed. Timing bounds that slow environments need come from one scale factor (`SHNG_TEST_TIME_SCALE`, default 1) that CI sets for TCG jobs. It is a property of speed, not of the emulator, and it never changes what is asserted. The SKIPs for "qemu-user shows its host signal mask" and "qemu-user crashes reading maps after the leader exits" go away with qemu-user.
- nit: no Windows freeze test covers threads exiting during `win_suspend_all` or `win_trap`. Add one, alongside the `thread_ended()` fix.

### Docs, style and build nits

- Docs: `breakpoint_hook.hpp` still says Wine is the only Windows the hardware hooks ran on, lists RISC-V as a runtime failure, and says `refresh()` fixes threads that lost the register (a refresh before a thread starts loses it the same way). `is_own_dr_hit`'s doc describes only the Dr6 match. `threads_linux.hpp` says only qemu-user shows a thread taking the signal as blocked (native Linux does too). `describe.hpp`'s `maps_near` doc. Examples 14, 17 and `examples/CMakeLists.txt` comments. Spec layout block after the header rename; toolchain spec's fortify note.
- Style: east-const introduced by clang-tidy fix-its (`mem_fd.cpp` and 11 other places, `mid_hook.hpp:41`, `noexcept_consumer.cpp:60`); non-ASCII em dashes in `msvc-wine-clang-cl.cmake` and other files touched in the range; NOLINTNEXTLINE at `test_mid_hook.cpp:1750` now covers the `#ifdef` line; broken reflows in examples 10 and 15.
- API: `module/shng.cppm` does not export `shng::make_error`. `build_mid_stub` takes `void const *user` but passes a mutable `void *`.
- Build: the exported `-U_FORTIFY_SOURCE` on `safetyhook-ng::module` disables fortification in consumers; scope it to the module's own sources. musl presets never check the C library. The musl RV64/ARM32 GCC presets and toolchain files claim native-host support but name Bootlin-only drivers. `msvc-wine-cl.cmake` ignores a `-DMSVC_WINE_ROOT` override inside `try_compile`. `.vscode/launch.json` lldb-dap configurations do not pass SIGILL. `tools/debug-container.sh` lacks the `QEMU_STACK_SIZE` pin (moot once qemu-user goes). `examples/12_policies.cpp` reads `SHNG_TEST_UNDER_QEMU`.

Each fix is verified in the environment faithful for its class: kernel-ABI fixes in a VM from step 2 or natively; microarchitecture fixes on the arm64 runner, RISE or the compile farm; Windows fixes on the win11 VM and the Windows runners.

## Step 4: CI redesign

- Linux arm32 and rv64, glibc and musl (moved at the end of step 2): cross-build on x64 runners as now, then run ctest and the examples inside `tools/linux-vm.sh` guests under qemu-system TCG. Guest images are cached with `actions/cache`, keyed by the image's published checksum, and verified against it.
- Linux rv64 also runs on RISE (`ubuntu-24.04-riscv`, TH1520 C910 cores, `rv64imafdcsu`, vendor kernel 5.10) after the owner installs the RISE GitHub App on the repository. The x64 job cross-builds inside a container that mounts the checkout at a fixed path, uploads the build trees as a tar (`archive: false`, so executable bits survive), and the RISE job runs ctest in a riscv64 container whose libc matches the preset (`debian:forky` for glibc, `alpine` for musl), mounting the trees at the same path. RISE capacity is thin, so the job has a queue timeout and is reported but non-blocking until it has proven stable.
- RV64 baseline is RV64GC for every rv64 preset. The real RISC-V hardware the project can reach is RV64GC-class: RISE's C910 (`rv64imafdcsu`) and the compile farm's U74 and X60 boards; RVA23 hardware is not available at scale. `-march` alone is not enough: every executable statically links the toolchain's `crt*.o`, `libgcc.a` and `libc_nonshared.a`, and in the Ubuntu 26.04 cross container all of them are built for RVA23 (verified with `readelf -A`; its GCC is configured `--with-arch=rv64i_m_a_f_d_c_b_v_...`). So the glibc rv64 presets move off the Ubuntu cross toolchain onto Bootlin's `riscv64-lp64d--glibc--stable-2026.08-1` (GCC 15.3.0, binutils 2.45.1, glibc 2.44, Linux 5.10 headers; sha256 `5807565bd7af28d6be94d3e1a7da9f40d9a1875c741191a62c4c8024fd9467df`), pinned in `tools/bootlin.sha256` and installed by `tools/install-bootlin.sh` like the musl ones, with the same perf header handling. The toolchain files pin `-march=rv64gc -mabi=lp64d` for GCC and clang. Its glibc (2.44) is newer than the rv64 guests' and the RISE container's (2.43 in Debian forky), so CI checks that no test binary references a `GLIBC_` symbol version newer than the runtime's (`objdump -T`), and moves to a newer runtime image if one does. Confirm with `readelf -A` that the Bootlin sysroot objects are tagged RV64GC before relying on them.
- Experiment: one native build on RISE. A separate, non-blocking, manually or weekly triggered job builds one preset (`linux-rv64-gcc`, one config, static only) natively inside a `debian:forky` riscv64 container on `ubuntu-24.04-riscv`, runs its ctest, and records configure, build and test wall time in the job summary. Built and run in one container, it needs no Bootlin toolchain and no glibc version check. If the timings show a native build of all four rv64 presets fits in an acceptable time on the RISE pool, a later change may switch the RISE leg to native builds instead of shipping cross-built trees; the cross-build stays as the source of binaries for the blocking qemu-system leg either way. The result, whichever it is, is written back into this spec.
- Linux arm64: native as now, plus the perf and CAP_PERFMON changes from step 1, so hardware breakpoints run.
- Linux x86/x64: native as now, plus the same perf changes.
- FreeBSD amd64: vmactions with KVM as now. aarch64 and riscv64: vmactions under TCG with `cpu: 4`. armv7: `tools/freebsd-vm.sh` as now, with the step 1 boot fix.
- qemu-user is not used to run or list any test.
- TCG jobs set `SHNG_TEST_TIME_SCALE`. Nothing else differs between a TCG job and a native one.
- Remove qemu-user from the container images and scripts. `tools/cross.Containerfile` stays: it is the build environment for the cross presets. The x86/x64 musl container and debug paths stay. Only what exists to run foreign-arch binaries under qemu-user goes (the rv64/arm32 run paths of the container scripts, `.vscode` entries for them, `QEMU_LD_PREFIX`, `QEMU_STACK_SIZE`, `SHNG_TEST_UNDER_QEMU`).

## Left to the builder

- Guest provisioning details within the recommended images (seed contents, package lists, ssh setup), and whether to fall back to an Alpine minirootfs chroot inside the glibc guest if two VMs per architecture proves too slow in CI.
- How the RISE job's container is started (job-level `container:` or `docker run` in a step), whichever the RISE runner supports.
- The exact value of `SHNG_TEST_TIME_SCALE` for each TCG job.
- Commit granularity within each step.
