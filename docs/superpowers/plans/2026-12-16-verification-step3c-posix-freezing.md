# Verification step 3c: POSIX thread freezing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Linux and FreeBSD `signal_stop` freeze correct on real kernels: replace the 5 ms block grace with a classification of blocked threads, remap threads that take the signal late, refuse a freeze that would move a thread inside a nested handler, keep the freezer from being cancelled, take the stop signal on the alternate stack. Also close the CI items 3b left open for this plan.

**Architecture:** The OS-neutral state machine in `src/policy/posix/signal_freeze.cpp` gets a per-thread sample (mask, libc-internal block, kernel worker, sleep state, CPU time) from each backend instead of one "blocked" bit. Its settle rule becomes the spec's two-class rule, with failure at the deadline. The handler gains a nested-frame check and a lookup of maps kept from completed freezes. The test changes make the "being created" cases report what failed. Two investigations (the arm32-musl blocked-SIGTRAP stall, the "threads keep replacing each other" flake) run after the library changes, since those changes touch the same signal path. The first task, independent of the rest, caches the provisioned disk of the glibc guests in CI to end the arm32-glibc boot timeouts.

**Tech Stack:** C++23, Catch2 v3.15.1, CMake presets, bash/POSIX sh, GitHub Actions. Guests: `tools/linux-vm.sh` (arm32-glibc, arm32-musl, arm64-glibc, arm64-musl, rv64-glibc, rv64-musl) and `tools/freebsd-vm.sh` (amd64 under KVM, aarch64, riscv64, armv7 under TCG). Other tools: `tools/cross-container.sh`, QEMU 11.1.3.

**Spec:** `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`, step 3, "POSIX freezing", "Tests" (the "being created" items), and the items that 3b marked "Open" for plan 3c. Grounding notes (git-ignored, local):
- `.superpowers/step3-grounding/posix-freeze.md`: findings 1-9 with source citations. The library line numbers there are still valid at HEAD.
- `.superpowers/step3-grounding/carry-over-from-3a.md`: the open items and the CI results.
- `.superpowers/step3-grounding/arm32-blocked-sigtrap/`: the reproducer, `loop.sh` and logs.

## CI run 49751850549 (4aece89): what is red and who owns it

44 of 48 rows green.

| Rows | Failure | Owner |
|---|---|---|
| arm32-glibc clang static, clang module, gcc shared | first boot (cloud-init provisioning) not ready after 3600 s | Task 1 |
| arm32-glibc clang shared, gcc shared | "signal_stop stops threads that are being created" (`test_threads_linux.cpp:278`, `ran_during_write == 0`) | Tasks 6-7 |

Known intermittent reds owned here:
- the arm32-musl `breakpoint.hooks` stall (Task 12);
- "hardware breakpoint enable returns while threads keep replacing each other", `other_hits == 1` was 0 once on arm32-musl-gcc static (Task 13).

## Rulings

1. **Both blocked classes fail at the deadline.** A libc-internal slot is never abandoned (spec). A slot of the other class is abandoned only by the sleep rule or the CPU rule; if it is still R or D and under the CPU threshold at `freeze_timeout_ms`, the freeze fails with `thread_freeze_failed` instead of going on without it. The spec states the deadline failure only for the internal class. The reason for extending it: a thread that is still runnable at the deadline has given no evidence that it is not a creator. Today's code settles at the deadline (`signal_freeze.cpp:375`).
2. **Kernel workers are excluded before classification.** A Linux task with `PF_IO_WORKER` (0x10) or `PF_USER_WORKER` (0x4000) in its stat flags (io_uring `iou-wrk-*`, vhost) runs no user code and blocks every signal. It is not sent the signal and not waited for. Without this exclusion, the internal-class rule would fail every freeze in a process that uses io_uring.
3. **Nested-frame detection uses two rules, A and B.** The spec names two detectors.
   - It names `SS_ONSTACK` in `uc_stack`, which current Linux never reports. So rule A compares the interrupted SP with the registered alternate stack instead.
   - It names "a `uc_sigmask` beyond the thread's baseline", which has nothing to compare against. So rule B fires when `uc_sigmask` holds a synchronous fault signal (SEGV, BUS, ILL, FPE, TRAP) whose disposition is a handler.
   - A generic mask rule would fail every install in a process whose threads block SIGINT or SIGCHLD.
4. **The late remap is built as the spec asks (Task 9), last among the library tasks.** It keeps the stop signal claimed while a completed freeze has a blocked thread left. Both contracts say so.
   - It is best effort when its fixed pool is full: the freeze then behaves as today and does not fail.
   - If its review shows the invariants cannot be held, the task stops for a ruling rather than landing a weaker version.
5. **The SIG_DFL claim nit is documented, not changed.** The alternative is to skip every signal that some thread has blocked. A glibc creator, or any helper thread that blocks the whole RT range, would then leave no free signal; the existing test "goes on without a thread that keeps the signal blocked" does exactly that.
6. **The FreeBSD create-suspended pair is accepted and documented.** A thread created with `pthread_attr_setcreatesuspend_np` keeps SIGTHR blocked until it is resumed. Under the internal-class rule a freeze then fails by timeout while such a thread exists. The rule is the spec's, and the API is rare.
7. **The io_uring guard test SKIPs where the kernel refuses `io_uring_setup`** (ENOSYS, EPERM from seccomp, or `io_uring_disabled`), and prints the errno. io_uring is not a library feature, so this is an environment property, like a missing perf. The task records which CI rows ran it.
8. **The provisioned-disk cache caches the guest's throwaway SSH key with the overlay.** The key opens only a loopback guest inside one job, and the overlay's identity includes the seed that carries it. Only guests that boot from a disk overlay take part (arm32-glibc, rv64-glibc; arm64-glibc has no CI row). The Alpine guests netboot and have no overlay.
9. **Investigations follow the fidelity rule.** Tasks 12 and 13 change the library only when captured state and kernel-source reasoning show a real-kernel mechanism. If the cause is shown to be QEMU's by a check outside the library, the answer is an exact-name exclusion in the affected guests only. If it cannot be attributed, it is recorded with the evidence and nothing changes.

## Global Constraints

- No `#ifdef`, runtime check, timeout or tolerance in `src/` or `include/` chosen because an emulator misbehaves; no emulator mention in `src/` or `include/`. Tests never detect an emulator (Wine's guards are the only exception).
- A failure seen only under TCG is reproduced on a faithful environment, or shown to come from the emulator by a check outside the library, before anything changes; then the test or the environment changes, never the library.
- Test knobs:
  - `SHNG_TEST_REQUIRE_HARDWARE`: exactly `1` turns a hardware SKIP into a failure.
  - `SHNG_TEST_TIME_SCALE`: read with `test::time_scale()`; a positive integer, default 1, for timing bounds only.
  - Nothing else. A bound that sits above a freeze or lock timeout scales together with that timeout.
- An exclusion in a run script names exact test cases, never a tag or a pattern that would also drop new cases.
- The freeze handler path stays async-signal-safe: atomics and raw syscalls only, no heap, no userspace lock. Everything the freezer writes is written under the freeze lock.
- Commits go directly on `main`, use Conventional Commits, are written as the owner and carry no attribution trailers. Never push.
- ASCII only. Comments only where the logic is not self-evident, present tense, no history, nothing that explains a past bug. West const.
- `clang-format --dry-run --Werror` and the project clang-tidy are clean on touched `src/` and `include/` files. On test files, judge the lines you add.
- bash files stay `shellcheck` clean; POSIX sh files stay `shellcheck -s sh` clean. Workflow action pins are full SHAs with the exact tag in a comment. Resolve each one with `gh api` and report it, never from memory.
- Guests:
  - Build with `tools/cross-container.sh <preset> debug`, run with `tools/linux-vm.sh <guest> <preset> debug [ctest-args]`, and stop with `tools/linux-vm.sh <guest> --stop`. FreeBSD runs through `tools/freebsd-vm.sh`.
  - Never touch libvirt domains or containers named `stack_*`, and never touch the win7 domain.
  - win11 and the FreeBSD amd64 VM share host port 2222.
- Never `pgrep -f` in a wait loop; all waits bounded.
- Verification environments by class: kernel ABI (signal frames, masks, `/proc`, kinfo) runs natively on x64 plus the guests; scheduler behaviour runs natively on x64.

## Review Focus

1. A process that uses io_uring (a kernel worker thread with every signal blocked) must still freeze. Pinned in Task 6 ("signal_stop leaves an io_uring worker alone").
2. A thread asleep in `sigwaitinfo` or on a pipe with the signal blocked must still be abandoned quickly, with no slowdown. Pinned in Task 6 ("goes on without a sleeping thread that blocks the signal") and by the existing "retries when a thread takes the signal and then blocks it".
3. A program that runs ordinary code on an alternate stack must not fail a freeze that moves no thread. Pinned in Task 8 ("with no maps ignores a thread on its alternate stack").
4. Once no blocked thread from a completed freeze remains, the claimed signal's old action must be restored. Pinned in Task 9 ("signal_stop gives the signal back once no thread holds a late one").
5. A cancel aimed at the installing thread must still be acted on after the install returns. Pinned in Task 3 (the installer is cancelled at its `pthread_testcancel()` after `create`).

---

### Task 1: Cache the provisioned disk of the glibc guests in CI

**Files:**
- Modify: `.github/workflows/build.yml` (the `linux` job's guest steps, near "Key the guest's downloads" and "Save the guest's downloads")
- Modify: `tools/linux-vm.sh` only if a provisioning-only entry point turns out to be needed. `--ssh true` followed by `--stop` should be enough; say which in the report.

**Interfaces:**
- Produces: a cache entry per guest keyed `linux-guest-disk-<guest>-<16 hex>`. The hash covers everything the download key covers, plus the text of `make_seed()` and `prepare_disk()`, plus the guest's table entry. Paths are `overlay.qcow2`, `overlay.id`, `seed/`, `seed.iso`, `id_ed25519` and `id_ed25519.pub` under `~/.cache/safetyhook-ng/linux/<guest>/`.

- [ ] **Step 1:** Add the steps, only for rows whose guest boots from an overlay (arm32-glibc, rv64-glibc). Gate them by guest name in one expression, not a new matrix field.
  - Key the disk.
  - Restore it, after the download restore.
  - On a miss: `tools/linux-vm.sh "$SHNG_TEST_GUEST" --ssh true && tools/linux-vm.sh "$SHNG_TEST_GUEST" --stop`. This provisions and cleanly powers off.
  - Save right after that, so a failing test never stops the save.
  - The test steps then boot from the restored or fresh overlay as now. The existing comment that says the overlay, seed and key are made afresh is corrected. Add one comment line on why the key is cached (ruling 8).
- [ ] **Step 2: Verify locally with rv64-glibc**, the Debian overlay guest that is fastest to provision.
  - With a scratch `XDG_CACHE_HOME`, provision and stop. Copy only the download files plus the six cached paths into a second fresh `XDG_CACHE_HOME`.
  - Run `tools/linux-vm.sh rv64-glibc linux-rv64-gcc debug -R threads` there.
  - Report the first-boot time against the restored-boot time, and the cache size (`du -sh` of the six paths, compressed with `tar --zstd`). Confirm with `grep -c` on `serial.log` that the restored boot ran no cloud-init modules phase.
  - Check the workflow with `actionlint` if installed, otherwise a YAML parse.
- [ ] **Step 3: Commit** `ci: cache the provisioned disk of the glibc guests`.

### Task 2: The stop handler runs on the alternate stack

**Files:**
- Modify: `src/policy/posix/signal_freeze.cpp:505`, `include/shng/policy/threads_linux.hpp:31`, `include/shng/policy/threads_freebsd.hpp:31`, `src/policy/freebsd/signal_stop.cpp:299-303` (the comment that justifies the ARM32 resume slot gains the alternate-stack case)
- Test: `tests/test_threads_linux.cpp`, `tests/test_threads_freebsd.cpp`

- [ ] **Step 1: Failing test** "signal_stop takes the stop signal on the alternate stack" in both files.
  - Read `const int sig = first_default_rt_signal();` before `create`.
  - Use a memory policy shaped like `marking_memory` whose `write()` reads `sigaction(sig, nullptr, &cur)` and stores `cur.sa_flags`.
  - Assert `(flags & SA_ONSTACK) != 0` and `(flags & SA_SIGINFO) != 0`.
  - It fails first.
- [ ] **Step 2:** `ours.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;`, and change the two header sentences to match.
- [ ] **Step 3: Verify** on native linux-x64-gcc (`ctest -R threads`) and on freebsd-vm amd64.
- [ ] **Step 4: Commit** `fix(threads): take the stop signal on the alternate stack`.

### Task 3: The freezing thread cannot be cancelled

**Files:**
- Modify: `src/policy/posix/signal_freeze.cpp` (`run()`), both `threads_*.hpp` (one sentence each)
- Test: both `tests/test_threads_*.cpp`

**Interfaces:**
- Produces (anonymous namespace in `signal_freeze.cpp`): `class cancel_guard`. The constructor calls `pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_)`, the destructor restores `old_`. It is non-copyable and non-movable, like `freeze_guard`.

- [ ] **Step 1: Failing test** "signal_stop finishes a freeze its thread is cancelled in", in both files. The body runs in a forked child that the parent reaps with `wait_child`; a hang is the failure.
  - In the child, start one spinner thread and one installer thread.
  - The installer uses a memory policy whose `write()` sets `in_write`, waits for `cancel_sent`, calls `pthread_testcancel()`, then writes.
  - The child's main thread waits for `in_write`, calls `pthread_cancel(installer)` and sets `cancel_sent`.
  - After `create` returns, the installer records success, then calls `pthread_testcancel()`, where the cancel must land.
  - Main joins the installer and checks that the join returned `PTHREAD_CANCELED`, that the install had succeeded, that the spinner still advances, and that a second `create`/`reset` from main succeeds. Then `_exit(0)`.
  - Assert the child's exit status is 0. It fails first with a hang or an abort.
- [ ] **Step 2:** Construct `cancel_guard` as the first statement of `run()`, before `freeze_guard`, so it is destroyed after the lock is released and the mask restored. Leave `freebsd_signal_stop_run()` as is: its calls before `run()` are not cancellation points. Add the contract sentence "the calling thread cannot be cancelled while it runs".
- [ ] **Step 3: Verify:** native linux-x64-gcc, arm64-musl guest (musl's cancellation), freebsd-vm amd64.
- [ ] **Step 4: Commit** `fix(threads): keep the freezing thread from being cancelled`.

### Task 4: FreeBSD guest script: the queue-limit case runs everywhere, aggregates get a time limit

**Files:**
- Modify: `tests/test_threads_freebsd.cpp:555-613`, `tools/freebsd-guest-test.sh`

- [ ] **Step 1: Rework "signal_stop freezes more threads than the kernel queues signals for"** (posix-freeze.md finding 9).
  - Keep `CHECK(hooked)`, the error INFO, `CHECK(elapsed >= 50ms)` and `o.freeze_timeout_ms = 5000 * time_scale()`.
  - Drop `CHECK(elapsed < 2s * time_scale())`.
  - Use `marking_hook`: each worker checks `g_writing` after it unblocks and counts a run during the write. Assert `ran_during_write == 0`.
  - Replace both 1 ms polling loops: `sleep_until(unblock_at)` then one `stop` check, and a blocking wait on `stop` for the second loop.
- [ ] **Step 2:** Delete `slow` and its three uses, plus the header comment lines about it.
- [ ] **Step 3:** Wrap each direct `[breakpoint]` aggregate run in `timeout <limit>`. The limit comes from `tests/CMakeLists.txt`'s `SHNG_AGGREGATE_TEST_TIMEOUT`, the way `tools/linux-vm.sh` reads it. Fail loudly if it is missing. Make sure the guest has `timeout(1)`: FreeBSD base has it.
- [ ] **Step 4: Verify** with `tools/freebsd-vm.sh`.
  - Loop the reworked case 10 times on armv7, riscv64 and aarch64, then run the whole script once on armv7 and once on amd64.
  - If armv7 still fails without the bound, the failure is `!hooked`. That is a separate finding: stop and report it with the timings.
- [ ] **Step 5: Commit** `test: assert that every thread parks in the FreeBSD queue-limit case and run it in every guest`. If the timeout change is separable in review, make it its own commit: `fix(tools): bound the FreeBSD guest's breakpoint aggregate runs`.

### Task 5: Freeze backends report a thread sample instead of one blocked bit

**Files:**
- Modify: `src/policy/posix/signal_freeze.hpp` (replace `blocked_fn`, `thread_fn`, `blocked()`), `src/policy/linux/signal_stop.cpp` (`exited()` `:53-73`, `blocked()` `:216-224`, `enumerate()` `:191`), `src/policy/freebsd/signal_stop.cpp` (`blocked()` `:202-221`), `src/policy/posix/signal_freeze.cpp` (call sites only; behaviour unchanged in this task)
- Test: `tests/test_threads_linux.cpp`, `tests/test_threads_freebsd.cpp` (under `SHNG_TEST_INTERNALS`)

**Interfaces:**
- Produces in `signal_freeze.hpp`:
  ```cpp
  /// What one reading of a thread says about the stop signal and its scheduling.
  struct thread_sample {
      bool          blocked {};   // stop signal in the thread's mask
      bool          internal {};  // mask shows a libc-internal block
      bool          worker {};    // kernel worker of the process; runs no user code
      bool          asleep {};    // in an interruptible sleep or stopped
      std::uint64_t cpu_ns {};    // CPU time the thread has consumed
      bool          valid {};     // false if it could not be read
  };
  using sample_fn = function_ref<thread_sample()>;
  using thread_fn = function_ref<std::expected<void, error>(pid_t tid, sample_fn sample)>;
  auto sample(pid_t tid, int sig) -> thread_sample;
  ```
- Linux:
  - `cpu_ns` comes from `clock_gettime` on the clock id `(~static_cast<unsigned>(tid) << 3) | 6`; it is invalid when that fails.
  - `task_stat(tid) -> std::optional<stat_fields>` with `char state; std::uint32_t flags;`. The state is after the last `)`; `flags` is the 6th field after it.
  - `exited()` becomes `state == 'Z' || state == 'X'`.
  - `asleep` is `state` S, T or t; everything else counts as busy.
  - `worker` is `(flags & (k_pf_io_worker | k_pf_user_worker)) != 0`, with `k_pf_io_worker = 0x10` and `k_pf_user_worker = 0x4000`.
  - `internal` is `(SigBlk & k_internal_mask) != 0`. `k_internal_mask` is `1ULL << 32` (signal 33) under `__GLIBC__`, otherwise `(1ULL << 32) | (1ULL << 33)` (33 and 34, musl).
  - Read order per thread: CPU time, then stat, then status.
- FreeBSD, from the per-pass snapshot record:
  - `blocked = has_signal(kp, sig)`.
  - `internal = sigismember(&kp.ki_sigmask, SIGTHR) == 1`.
  - `cpu_ns = kp.ki_runtime * 1000`.
  - `worker = false`.
  - `asleep = kp.ki_oncpu == NOCPU && (kp.ki_stat == SSTOP || (kp.ki_stat == SSLEEP && (kp.ki_tdflags & TDF_SINTR) != 0))`.

- [ ] **Step 1: Failing unit test** "signal_stop sample tells a libc-internal block from an application block", in both files, under `SHNG_TEST_INTERNALS`, calling `detail::freeze::sample()`. Use one thread per state:
  - unblocked spinner: `!blocked`, `valid`;
  - `pthread_sigmask` blocking the RT range, then spinning: `blocked && !internal && !asleep`, with `cpu_ns` growing across two samples 20 ms apart;
  - the same block, asleep on a pipe read: `blocked && asleep`, `cpu_ns` unchanged across two samples;
  - a raw `rt_sigprocmask(SIG_BLOCK, all-ones)` spinner (FreeBSD: raw `SYS_sigprocmask` with a filled set): `internal`;
  - an exited and joined thread: `!valid`.
- [ ] **Step 2:** Implement both backends and switch the core to `sample().blocked` wherever it read `blocked()`. The settle logic itself does not change in this task.
- [ ] **Step 3: Verify:**
  - native linux-x64-gcc (glibc) and linux-x86;
  - arm64-musl and arm32-glibc guests (`-R threads`), for the musl mask and the 32-bit clock id;
  - freebsd-vm amd64 and armv7.
  - Full `ctest -R threads` passes unchanged.
- [ ] **Step 4: Commit** `refactor(threads): read a thread sample in the freeze backends`.

### Task 6: Classify blocked threads instead of a wall-clock grace

**Files:**
- Modify: `src/policy/posix/signal_freeze.cpp` (`slot_state`, `k_block_grace_ms`, `g_blocked_before`, `signal_new_threads()`, `wait_arrivals()`, `known()`, the comment at `:258-260`), both `threads_*.hpp` contract text (`threads_linux.hpp:41-78`, `threads_freebsd.hpp:39-74`)
- Test: both `tests/test_threads_*.cpp`

**Interfaces:**
- Consumes: `thread_sample`, `sample()` from Task 5.
- Produces:
  - `slot_state` gains `worker` (terminal, never signalled, treated like `zombie` by `known()` and the liveness switch).
  - Rename `k_block_grace_ms` to `k_retry_grace_ms` (still 5, now used only by `retry_grace_ms()`).
  - New constants: `constexpr std::uint64_t k_block_cpu_ns = 10'000'000;` and `constexpr std::uint8_t k_quiet_polls = 2;`.
  - Per-slot arrays, written by the lock owner:
    - `enum class block_class : std::uint8_t { none, internal, other }` in `g_block_class`;
    - `g_cpu_first` and `g_cpu_last` (`std::uint64_t`);
    - `g_quiet` (`std::uint8_t`).

- [ ] **Step 1: Failing tests** (both files unless stated), each with `o.freeze_timeout_ms = 300 * time_scale()` where it expects failure:
  - "signal_stop waits for a thread inside a libc-internal block": a raw full-mask block (as in Task 5) while spinning. Assert `thread_freeze_failed`, `elapsed >= timeout` and the bytes unchanged. Then the thread restores its mask and a second `create` succeeds.
  - "signal_stop waits for a blocked thread in an uninterruptible sleep": a `stalled_thread` variant that blocks the RT signals with `pthread_sigmask` before its `vfork()`. Assert the freeze fails at the timeout.
  - "signal_stop goes on without a sleeping thread that blocks the signal": the RT signals blocked and the thread asleep on a pipe. Assert `hooked`, with no upper time bound. It passes before and after.
  - "signal_stop leaves an io_uring worker alone" (Linux): raw `io_uring_setup`, then one `IORING_OP_READ` on an empty pipe to force an `iou-wrk` thread. Wait until a task with `PF_IO_WORKER` or `PF_USER_WORKER` shows up in `/proc/self/task`, then `create` must succeed. SKIP with the errno where setup is refused (ruling 7).
  - Existing "goes on without a thread that keeps the signal blocked": keep its assertions and change the comment at `test_threads_linux.cpp:364` and `test_threads_freebsd.cpp:516` to say the thread is left once it has used the CPU threshold.
- [ ] **Step 2: Implement.**
  - `signal_new_threads()` takes one sample before sending. A `worker` gets `slot_state::worker` and no signal. Otherwise it sets the class from `blocked`/`internal` and `g_cpu_first = g_cpu_last = cpu_ns`, `g_quiet = 0`.
  - In `wait_arrivals()`, a pending slot whose class is not `none` is sampled each round:
    - Unblocked: the class becomes `none` and the slot is `waiting`.
    - `internal` now (re-read every poll): the slot is `holding`.
    - Otherwise, `quiet = asleep && cpu_ns == g_cpu_last[i]` increments `g_quiet` or resets it to 0. The slot is abandonable if `g_quiet >= k_quiet_polls || cpu_ns - g_cpu_first >= k_block_cpu_ns`, else `holding`. Store `g_cpu_last`.
    - Polls keep `sched_yield()` pace; do not space them.
  - Settle (move every pending slot to `blocked`, return `settled`) only in a round with no `waiting`, no `holding` and no blocked-after slot, and whose arrived count equals the previous round's.
  - A round that still has a `holding` slot at `deadline` returns `timed_out` (ruling 1). The blocked-after and retry path stays as is.
- [ ] **Step 3: Contract text, both headers.**
  - Rewrite the blocked-thread paragraphs around the two classes. Name the libc-internal signals per libc, and that `posix_spawn`, `system`, `popen`, `fork` and `abort` fall in that class.
  - Describe the worker exclusion (Linux) and the create-suspended pair (FreeBSD, ruling 6).
  - Remaining risk: a blocked thread asleep can be woken during `fn`; a thread that used 10 ms of CPU while blocked is left running; the failure at the deadline.
  - Remove every qemu-user sentence in `threads_linux.hpp` and the qemu mention in `signal_freeze.cpp` (the spec's open docs item).
- [ ] **Step 4: Verify:**
  - native linux-x64-gcc and linux-x86 full ctest;
  - arm64-musl and rv64-glibc guests full ctest; arm32-glibc `-R threads`;
  - freebsd-vm amd64 full script, and armv7 `-R threads`.
  - Report the total freeze time of the existing "goes on without a thread that keeps the signal blocked" case before and after.
- [ ] **Step 5: Commit** `fix(threads): classify threads that block the stop signal instead of a grace`.

### Task 7: The "being created" tests report what failed; two new creation cases

**Files:**
- Modify: `tests/support/signal_stop_support.hpp`, `tests/test_threads_linux.cpp:234-281`, `tests/test_threads_freebsd.cpp:392-438`

**Interfaces:**
- Produces in `signal_stop_support.hpp`:
  ```cpp
  struct creation_result {
      int ran_during_write, wrong, create_timeouts, disable_timeouts, create_errors, disable_errors;
      std::uint64_t created;
      shng::error first_error;
  };
  template<class Hook> auto hook_while_creating(void *target, int iterations, const shng::options &o) -> creation_result;
  ```
  It holds the existing body: 4 creators, each thread running the target 4 times and checking `g_writing`, waiting for 100 creations.

- [ ] **Step 1:** Rework the loop.
  - `create(fn, &seven, o)` with `o.freeze_timeout_ms = 1000 * time_scale()`.
  - Classify an error as a `thread_freeze_failed` timeout or another error, and keep the first.
  - On success, call `disable()` explicitly and classify its error the same way. Stop the loop after a failed disable, since the target is still patched. Then `reset()`.
  - Both test cases report with `INFO("first error " << test::describe(r.first_error))` and `CAPTURE` of every counter. The assertions are on separate lines: `ran_during_write == 0`, `wrong == 0`, `create_errors == 0`, `disable_errors == 0`, `create_timeouts == 0`, `disable_timeouts == 0`, `fn() == 43`.
- [ ] **Step 2: New case** "signal_stop stops threads being created on one starved CPU" (Linux).
  - `sched_setaffinity` the process to one CPU, restoring it on every path.
  - Three spinners block the RT signals with `pthread_sigmask`.
  - Then `hook_while_creating` with 30 iterations; same assertions.
  - Check that it fails at the commit before Task 6, by a checkout in a scratch worktree, and report the result. It is expected to fail (inference); if it passes there, say so, keep the case, and do not tune it until it fails.
- [ ] **Step 3: New case** "signal_stop waits for a thread inside posix_spawn" (both files).
  - Use `mkfifo` in a temp dir and `posix_spawn_file_actions_addopen(&fa, 3, fifo, O_RDONLY, 0)`, so the child blocks before `execve`.
  - On Linux, wait until the spawning thread's state is `D`.
  - A forked helper process opens the FIFO for writing after 50 ms.
  - `o.freeze_timeout_ms = 2000 * time_scale()`. Assert `hooked` and `elapsed >= 50ms`.
  - On FreeBSD it passes before and after Task 6.
- [ ] **Step 4: Verify.**
  - native linux-x64-gcc: loop the three cases 50 times;
  - arm32-glibc and arm32-musl guests: loop "signal_stop stops threads that are being created" 50 times each, which was the 3b open failure;
  - rv64-musl guest, and freebsd-vm amd64 and armv7: `-R threads`.
- [ ] **Step 5: Commit** `test: report each kind of failure in the thread creation freeze tests`.

### Task 8: Refuse a freeze that would move a thread inside a nested handler

**Files:**
- Modify: `src/policy/posix/signal_freeze.hpp` (`sp()`), `signal_freeze.cpp` (`nested()`, `park()`, `run()`, `open_pass()`), `src/policy/linux/signal_stop.cpp` and `src/policy/freebsd/signal_stop.cpp` (`sp()` per arch), both `threads_*.hpp`
- Test: both `tests/test_threads_*.cpp`

**Interfaces:**
- Produces:
  - `auto sp(const ucontext_t &uc) -> std::uintptr_t;` per OS and arch, next to `ip()`. On FreeBSD ARM32 it is read after `unwind_return(uc)`.
  - `auto nested(const ucontext_t &uc) -> bool;` (anonymous namespace).
  - `constinit std::atomic<bool> g_nested {false};` and `constinit sigset_t g_fault_handled;`. The freezer fills `g_fault_handled` once per `run()` from `sigaction` queries of SEGV, BUS, ILL, FPE and TRAP, before the first send.
- Rule A: `uc.uc_stack.ss_size != 0 && sp(uc) - reinterpret_cast<std::uintptr_t>(uc.uc_stack.ss_sp) < uc.uc_stack.ss_size`.
- Rule B: `uc.uc_sigmask` intersects `g_fault_handled`.

- [ ] **Step 1: Failing tests:**
  - "signal_stop fails a freeze that would move a thread inside a handler on its alternate stack":
    - The worker sets `sigaltstack` and a SIGUSR1 handler with `SA_ONSTACK` and an empty `sa_mask`; the handler sets `in_handler` and spins until released.
    - `create` on `k_spin` with `o.freeze_timeout_ms = 300 * time_scale()`.
    - Assert `thread_freeze_failed` and the bytes unchanged. Release the handler; a second `create` succeeds.
  - "signal_stop with no maps ignores a thread on its alternate stack": the same setup, calling `run_frozen<memory::posix_mprotect>({}, fn, o)`. Assert success and that `fn` ran.
  - "signal_stop fails a freeze that would move a thread inside a fault handler": a SIGSEGV handler without `SA_ONSTACK`, entered by a fault on a `PROT_NONE` page, that spins until released. Assert `thread_freeze_failed`.
- [ ] **Step 2:**
  - `park()` stores `g_nested = true` after its join CAS and before the wait when `nested(uc)`; `open_pass()` clears it.
  - In `run()`, once frozen with non-empty maps and `g_nested` set, take the retry path (`release_pass()`, `discard_pending()`, back-off, `open_pass()`). It becomes `thread_freeze_failed` at the deadline.
  - Contract text: only the innermost interrupted context is moved; the two detectors; that a thread joining late cannot fail the freeze.
- [ ] **Step 3: Verify:**
  - native linux-x64-gcc and linux-x86;
  - every Linux guest `-R threads` (`sp()` is per arch, so each architecture runs it);
  - freebsd-vm amd64, aarch64, riscv64 and armv7 `-R threads`.
- [ ] **Step 4: Commit** `fix(threads): fail a freeze that would move a thread inside a nested signal handler`.

### Task 9: Remap a thread that takes the stop signal after its freeze

**Files:**
- Modify: `src/policy/posix/signal_freeze.cpp` (most), `signal_freeze.hpp`, both backends (pending-signal read: Linux `SigPnd` of `/proc/self/task/<tid>/status`; FreeBSD `ki_siglist` from the pass snapshot), both `threads_*.hpp`
- Test: both `tests/test_threads_*.cpp`

**Interfaces:**
- Produces:
  ```cpp
  constexpr std::size_t k_linger_sets  = 4;
  constexpr std::size_t k_linger_maps  = 64;
  constexpr std::size_t k_linger_slots = 8;
  struct linger_set {
      std::atomic<std::uint32_t> gen_live;   // generation | 0x10000 while valid, 0 when free
      std::uint32_t map_count;
      std::array<threads::ip_map, k_linger_maps> maps;
      std::array<std::atomic<pid_t>, k_linger_slots> tids;   // 0 once served or gone
      std::array<std::uint16_t, k_linger_slots> slots;
  };
  constinit std::array<linger_set, k_linger_sets> g_linger;
  constinit int g_linger_sig;
  ```
  Backend: `auto signal_pending(pid_t tid, int sig) -> bool;`.

- [ ] **Step 1: Failing tests:**
  - "signal_stop moves a thread that took the signal after the freeze":
    - Runs in a forked child, repeated 5 times.
    - The worker spins in `k_spin`'s stolen loop. The test sends it SIGUSR1, whose handler (`sigfillset` mask) sets `in_handler` and blocks on a pipe read.
    - `create` succeeds (the worker is abandoned as asleep). Then write the pipe, set the flag and join.
    - Assert the result is 42 and the child exits 0.
  - "signal_stop does not queue a second signal to a thread that still holds one": a thread blocks the RT signals for good; 300 `create`/`reset` pairs (FreeBSD queues at most 128 per process). Assert none fails.
  - "signal_stop gives the signal back once no thread holds a late one": after the previous setup, the blocked thread exits. One more `create`/`reset`, then the claimed signal's action is SIG_DFL again.
- [ ] **Step 2: Implement** posix-freeze.md finding 3, algorithm steps 1-6, as written there:
  - fill a set after a successful `fn` with maps and blocked slots, best effort;
  - skip `release_signal()` while any set is valid, and reuse `g_linger_sig`;
  - in `park()`, on a generation mismatch, look up the set, CAS the tid to 0, apply that set's maps then every newer valid set's maps in order, and join an open freeze if one is open;
  - do not send to a tid that still has the kept signal pending; name it in the new set instead;
  - reap at the start of each freeze;
  - flush and restore at library teardown, following how `src/os/posix/breakpoint_signal.cpp` handles its own.
  - If the open-freeze join in `park()` cannot be made race-free without a lock, stop and report (ruling 4).
- [ ] **Step 3:** Contract text in both headers: the signal can stay claimed past `run_frozen` while a blocked thread from a completed freeze remains; when it is given back; and the pool limits.
- [ ] **Step 4: Verify:**
  - native linux-x64-gcc, linux-x86 and the musl x64 container: full ctest, then loop `-R threads` 20 times;
  - arm64-musl, rv64-glibc and arm32-glibc guests `-R threads`;
  - freebsd-vm amd64 full script, and armv7 `-R threads`.
- [ ] **Step 5: Commit** `fix(threads): remap a thread that takes the stop signal after its freeze`.

### Task 10: A fork child does not inherit the breakpoint probe's claimed signal

**Files:**
- Modify: `src/os/posix/breakpoint_signal.cpp` (`handler_after_fork_child()` `:314`)
- Test: `tests/test_breakpoint_hook.cpp`

- [ ] **Step 1: Failing test** "a fork child forked while reset waits does not keep the probe signal" (`[breakpoint]`, POSIX).
  - A software breakpoint callback signals `in_callback` and waits.
  - Another thread calls `reset()`, which opens the probe and waits in `settle()`.
  - The callback polls the RT dispositions from `rt_dispositions()` until one that was SIG_DFL before the test is not, then `fork()`s.
  - The child asserts every such signal is SIG_DFL again and `_exit`s with the result. The callback then returns.
  - Assert the child's exit status. It fails first.
- [ ] **Step 2:** In the child handler, if `g_probe_signal` is nonzero, `release_signal(sig, g_probe_previous)` and store 0.
- [ ] **Step 3: Verify:** native linux-x64-gcc and freebsd-vm amd64 (`-R breakpoint`).
- [ ] **Step 4: Commit** `fix(breakpoint): give back the probe signal in a fork child`.

### Task 11: Test and tool minors left from 3a and 3b

**Files:**
- Modify: `tests/test_breakpoint_registry.cpp` (`alarm(10)` at `:1995,2031,2106,2117`; `sampled_pc`'s 5 s wait near `:233-250`), `tests/test_memory_policy_linux.cpp` (smaps parser test near `:589-620`), `include/shng/policy/memory_linux.hpp:62-65`, `tools/linux-vm.sh` (`ssh_as` `:281-287`, argument handling before `:935`)

- [ ] **Step 1:** `alarm(10 * time_scale())` and the `sampled_pc` wait multiplied by `time_scale()`.
- [ ] **Step 2:** Add an io-only `VmFlags` entry (`io` alone) to the smaps parser test, expecting the same result as the existing `io pf` entry.
- [ ] **Step 3:** `memory_linux.hpp`: drop "hugetlb" from the clause that says no kernel force-writes such a mapping, unless `mm/gup.c` `check_vma_flags` at the kernels the contract names proves it. Say which in the report.
- [ ] **Step 4:** `tools/linux-vm.sh`:
  - `ssh_as` passes `-n` except where the guest command reads stdin. Check every caller, including rsync's `-e`, and the interactive `--ssh` path at `:808`, which must keep stdin.
  - Reject a caller's own `-E` or `--exclude-regex` with `die`, with a message pointing at `-R`, because a second `-E` replaces the guest's exclusion.
- [ ] **Step 5: Verify:** native `ctest -R "registry|memory policy"`; `shellcheck tools/linux-vm.sh`; one rv64-musl run with and one without ctest args; `--ssh` interactive still works (`--ssh uname -a` and `echo uname | tools/linux-vm.sh rv64-musl --ssh sh`).
- [ ] **Step 6: Commit** separately by kind: `test: scale the remaining fixed waits in the registry tests`, `test: cover an io-only mapping in the smaps parser test`, `docs(linux): state which mappings the kernel refuses to force-write`, `fix(tools): keep linux-vm.sh from reading stdin and from losing its exclusion`.

### Task 12: Investigate the arm32-musl blocked-SIGTRAP stall

Case: "a hardware breakpoint hit while SIGTRAP is blocked kills before Linux 5.19 and is missed from it". It stalled 3 times in 576 runs on arm32-musl and never on arm32-glibc or arm64. The library-free reproducer never stalled.

**Files:**
- Read: `.superpowers/step3-grounding/arm32-blocked-sigtrap/` (`loop.sh`, logs), `.superpowers/step3-grounding/3b-task-5-report.md`
- Create: `.superpowers/step3-grounding/3c-task-12-report.md` (local)
- Modify: only what the outcome requires

- [ ] **Step 1: Rerun** on HEAD (after Tasks 5-9): build `linux-arm32-musl-clang-shared` and loop the case 600 times on arm32-musl with `loop.sh`. Count stalls.
- [ ] **Step 2: On a stall,** before killing anything, capture for the parent and the child:
  - every task's `stat`, `wchan`, `syscall`, and `SigBlk`/`SigPnd`/`ShdPnd` from `status`;
  - a `gdb -p` backtrace of every thread (install `gdb` in the guest with `apk`, local only).
- [ ] **Step 3: Decide by ruling 9.** A library fix needs a test that pins it and the kernel-source reasoning in the report. An exclusion needs the outside-the-library evidence. Zero stalls in 600 is recorded as such, with a note on what changed in the signal path.
- [ ] **Step 4: Commit** whatever the outcome requires, with a subject that states it. Nothing is committed for a recorded-only outcome.

### Task 13: Investigate "hardware breakpoint enable returns while threads keep replacing each other"

The case failed once at `test_breakpoint_hook.cpp:4889` (`other_hits == 1` was 0) on arm32-musl-gcc static.

**Files:**
- Create: `.superpowers/step3-grounding/3c-task-13-report.md` (local)
- Modify: only what the outcome requires

- [ ] **Step 1: Loop** the case 300 times each on arm32-musl and arm32-glibc, and 300 times as an AArch32 compat task on the arm64-glibc guest (as 3b Task 5 did). Count failures.
- [ ] **Step 2: Reason from the code** whether a first hit on `other` can be missed: whether `other` can get a slot whose previous event was `h`'s, re-armed by QEMU's missing mismatch breakpoints (3b ruling 1), and whether `hardware_hook` returns before every existing thread holds the register.
- [ ] **Step 3: Decide by ruling 9.** A QEMU cause shown by a compat run with zero failures plus `-d unimp` adds the case to `rearm_cases` in `tools/linux-vm.sh`. A library cause gets a fix and a test. Otherwise record the result.
- [ ] **Step 4: Commit** as required: `ci: ...` for an exclusion, or `fix(breakpoint): ...` with its test.

### Task 14: Document the signal claim rule and record step 3c

**Files:**
- Modify:
  - `include/shng/policy/threads_linux.hpp` and `threads_freebsd.hpp`, where the claim rule is described;
  - `include/shng/breakpoint_hook.hpp`, where `signal_offset` is described;
  - `src/policy/posix/signal_freeze.hpp:84-87`;
  - `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`.

- [ ] **Step 1: Claim nit (ruling 5).** A real-time signal that the host consumes with `sigwaitinfo`, `sigtimedwait` or a signalfd while leaving its action SIG_DFL looks free. The library can take it, and releasing it discards every pending instance. Give such a signal a handler, or pick `Offset` past it. Mention that a lingering late-remap set (Task 9) keeps it claimed longer.
- [ ] **Step 2: Spec.**
  - Mark each "POSIX freezing" item and the "being created" test items "Done in 3c" with the commit subject.
  - Record rulings 1-9 where they differ from the spec text.
  - Record the Task 1 boot times and cache size, the Task 7 starved-CPU fail-first result, and the outcomes of Tasks 12 and 13.
  - Close the open qemu-comments docs item.
  - Add the plan path to the step 3 split paragraph.
- [ ] **Step 3: Verify.** ASCII only; paragraphs not hard-wrapped; every cited subject exists in `git log`.
- [ ] **Step 4: Commit** `docs: record step 3c`.
