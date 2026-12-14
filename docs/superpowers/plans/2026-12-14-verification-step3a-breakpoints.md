# Verification step 3a: breakpoint hooks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix every step 3 finding about breakpoint hooks (the race family seen on four platforms, registry dispatch, Windows debug-register ownership, emulator leftovers in the breakpoint code) and verify each in an environment faithful for its class.

**Architecture:** Most of the race family turns out to be test defects: the tests are fixed so they assert the documented contract with handshakes instead of timing. The library changes are confined to the breakpoint registry (`src/engine/breakpoint_registry.*`, `breakpoint_engine.cpp`), the POSIX and Windows handlers, and the Windows debug-register table (`src/os/windows/breakpoint_dr.*`). Each change lands with the test that pins it.

**Tech Stack:** C++23, Catch2 v3.15.1, CMake presets; Linux native x64/x86, `tools/linux-vm.sh` guests, `tools/freebsd-vm.sh`, the win11 libvirt VM (ssh port 2222), GitHub Windows and arm64 runners.

**Spec:** `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`, "Step 3: library and test fixes": "Breakpoint dispatch", the breakpoint items of "Windows debug registers and freezing", the registry item of "Tests", the arm64 reset race of "Found on real kernels", and the breakpoint docs items of "Docs, style and build nits". Steps 1 and 2 are complete (main at 721283c).

## Step 3 split (rulings)

Step 3 has about 45 findings across the library, too many for one reviewable plan. It is split into five plans, each pushed by the owner before the next starts:

- **3a (this plan):** breakpoint hooks.
- **3b:** real-kernel findings that keep CI rows red (arm32 hardware breakpoints, Alpine `/proc/self/mem`, the BTI guard test) and the remaining emulator leftovers in `src/os/linux/maps.hpp` and `include/shng/policy/memory_posix.hpp`.
- **3c:** POSIX freezing (block classification, late remap, nested frames, cancellation, `SA_ONSTACK`, the "being created" tests).
- **3d:** Windows freezing (`thread_ended()`, `win_trap`, `win_suspend_all`).
- **3e:** hooks and relocation (mid stub counting, quarantine, stolen calls, BTYPE, GOT alias, `mem_fd`, `flush_icache`), then the remaining style, API and build nits.

Rulings on the findings in this plan, from reading the code at 721283c:

1. **The reset-from-callback "race" is two test bugs, not a library race.** On Windows the spinner thread starts after `create()` armed the existing threads and nobody calls `refresh()`, so it never traps and the main thread spins in `while (calls.load() == 0)` until the ctest timeout (tests/test_breakpoint_hook.cpp:2772-2781). That explains a hang on every run, independent of KVM. On Linux, `reset()` from the hook's own callback returns without `wait_idle()` (include/shng/breakpoint_hook.hpp:665-666) and `acquire()` counts a thread on `armed` alone, so a thread that passed `acquire()` before the disable runs the callback after `after` was sampled (3 == 2). That is the documented contract. No library change; the test asserts the contract (Task 1).
2. **arm64 "reset races many trapping threads" is an unscaled freeze timeout:** the hooks are software, and `race_resets` uses the default 1000 ms `freeze_timeout_ms` with 8 trapping threads on a TCG guest. The test scales it, reports the error and checks `disable()` explicitly (Task 1). It becomes a library finding only if it fails at scale 1 on native x64 or the arm64 runner.
3. **windows-x86-clang-cl "settle called between the handler and the landing"** is test-to-test state in the `breakpoint.hooks` aggregate: the case before it leaves a dead thread's tracking entry with `in_tail == 1`, which a new thread with a reused id inherits. Test fix (Task 1). If the failure in run 49105693295 was in the individually discovered case rather than the aggregate, this explanation is refuted: the implementer checks the job log first and stops with NEEDS_CONTEXT if so.
4. **FreeBSD riscv64 return-trap timeout** has no library path that explains it. The test fails fast with a diagnosis instead of hanging (Task 2).
5. **The Windows retired-address nit is documented, not changed.** Bounding the retired list's lifetime trades a rare swallowed foreign breakpoint for a rare unhandled single step, for a nit. The eight-address rule and its residual go in the docs (Task 12).
6. **The `is_own_dr_hit` fallback gate is conditional (Task 4).** Its premise (a freeze captures IP == hit address exactly for threads whose in-flight context it rewrote) is unverified on WOW64, and getting it wrong turns the library's own hits into unhandled single steps. The task first establishes on real Windows whether a foreign trap-flag step reaches the fallback at all.
7. **The fork handlers (Task 10) also reset the freeze lock owner and the handler installation state,** which a fork child inherits the same way and which would hang its first hook operation.
8. **Tombstone ring size 256** (`k_max_tombstones`), equal to the old best case.
9. **Emulator leftovers in the breakpoint code are removed (Task 11):** the arm32 `ILL_ILLOPN` acceptance, the arm64 SVE record write, and the qemu-user comments in `breakpoint_hook.hpp`, `breakpoint_perf.cpp` and `detail/breakpoint.hpp`. The spec's goals forbid them; each removal is checked against the kernel source first.

## Global Constraints

- No `#ifdef`, runtime check, timeout or tolerance in `src/` or `include/` chosen because an emulator misbehaves. Tests never detect an emulator; the only sanctioned exception is Wine (`under_wine()` and `skip_hits_during_freeze_under_wine()`), never used in CI.
- A failure seen only under TCG or Wine is reproduced on native, KVM or real Windows before the library is changed for it; otherwise the test or the environment changes.
- Test environment knobs: `SHNG_TEST_REQUIRE_HARDWARE` (exactly `1` turns the hardware SKIP into a failure) and `SHNG_TEST_TIME_SCALE` (`test::time_scale()` in `tests/support/time_scale.hpp`, positive integer, default 1; multiplies timing bounds only, and a bound above a freeze or lock timeout scales together with that timeout). Nothing else.
- Handler-path code stays async-signal-safe on POSIX and allocation-free and lock-free in the Windows VEH. New global state is `constinit`.
- No exceptions or RTTI in the library; no allocating std types in public signatures.
- Commits directly on `main`, Conventional Commits, written as the owner, no attribution trailers. Never push; the owner pushes.
- ASCII only. Comments only where logic is not self-evident, in present tense; no comment that explains a past bug or what changed. Doxygen `///` on public API. West const (`const T &`).
- `clang-format --dry-run --Werror` and `clang-tidy` (project config) clean on touched files. If formatting a touched file would change untouched lines, stop and propose a separate `style:` commit first.
- Never `pgrep -f` in a wait loop. Use bounded waits.
- Verification environments: native `linux-x64-gcc`/`linux-x64-clang` and `linux-x86-gcc` on the host; `tools/linux-vm.sh <guest> <preset> <config>` (arm32-glibc, arm32-musl, arm64-glibc, arm64-musl, rv64-glibc, rv64-musl); `tools/freebsd-vm.sh`; the win11 VM over ssh on port 2222 with `windows-x64-msvc` and `windows-x86-msvc` (and the clang-cl presets where the finding came from clang-cl); the GitHub Windows runners and `ubuntu-26.04-arm` through the owner's push.

## Review Focus

1. A thread inside the hook's own callback when another thread calls `reset()` from its callback must keep running on a valid slot and callable (leaked, not freed). Pinned by the gated contract case in Task 1.
2. A software hook whose `disable()` freeze times out must report `thread_freeze_failed` at `disable()`, not show up one round later as `invalid_argument` from `publish()`. Pinned in Task 1 (explicit `disable()` checks in `race_resets`).
3. A trap at an address the handler cannot read (PROT_NONE, unmapped meanwhile, execute-only) must be passed on, never fault inside the handler. Pinned in Task 8.
4. A process that forks while another thread is inside `publish`/`retract` or a callback must leave the child a registry it can retract and reset in. Pinned in Task 10.
5. A foreign debug register or trap-flag step must still reach the next handler after the ownership changes. Pinned in Tasks 3 and 4 by the veto and foreign-step cases.

---

### Task 1: Race-family test fixes

**Files:**
- Modify: `tests/test_breakpoint_hook.cpp` (`reset_from_callback_while_another_runs` :2748-2796 and its two TEST_CASEs :2799-2816; `race_resets` :3231-3289; `toggle_under_load` :3624-3666)
- Modify: `tests/test_breakpoint_registry.cpp` ("settle counts a thread that exited as gone" :767-782, and the cases at :740, :784, :822)
- Modify: `include/shng/breakpoint_hook.hpp` (one doc sentence near :269)

**Interfaces:**
- Consumes: `breakpoint_hook::refresh()`, `test::time_scale()`, `test::describe(const shng::error &)`, `bp::landing_of(index)` (Windows registry tests), `skip_hits_during_freeze_under_wine()`, `require_hardware()`.

- [ ] **Step 1: Check the CI log for ruling 3.** `gh run view 49105693295 --log-failed` on the windows-x86-clang-cl job: confirm the failing "settle called between the handler and the landing" ran inside `breakpoint.hooks` (the aggregate), not as its own discovered test. If it was its own test, stop and report NEEDS_CONTEXT.
- [ ] **Step 2: Rewrite `reset_from_callback_while_another_runs(breakpoint_kind)` as handshakes.** New atomics `spinner_started`, `reset_done`, `spins` (the spinner increments `spins` after each completed call). After `spinner_started`, `REQUIRE(hook->refresh().has_value())` on every OS (a no-op for software hooks and on Linux). Callback: `calls.fetch_add(1); if (reset_now.exchange(false)) { hook->reset(); reset_done.store(true); }`. Main: wait `calls != 0`, set `reset_now`, `CHECK(entry(1) == 2)`, wait `reset_done` (never read `*hook` while another thread may write it), then wait until `spins` has advanced by 2 from a sample taken after `reset_done`, then `after = calls.load()`, sleep 20 ms, stop, join, `CHECK(calls.load() == after)`, `CHECK_FALSE(static_cast<bool>(*hook))`. Keep the `wrong`, restored-bytes and `outstanding == 1` checks.
- [ ] **Step 3: Un-SKIP the hardware case on Windows.** Replace the `#ifdef SHNG_OS_WINDOWS` SKIP with: `require_hardware();` then, on Windows only, `skip_hits_during_freeze_under_wine();`, then the helper on every OS.
- [ ] **Step 4: Add the contract case.** Helper `reset_from_callback_with_another_inside(breakpoint_kind)`, TEST_CASEs "reset from the callback does not wait for another thread inside the callback" (`[breakpoint]`) and "reset from a hardware callback does not wait for another thread inside the callback" (`[breakpoint][hardware]`, same `require_hardware()`/Wine guard as Step 3). The worker's callback sets `gate_entered` and spins until `gate_open`, then counts; main's callback resets when `reset_now` is set and sets `reset_done`. Main: start the worker (`refresh()` once it runs), wait `gate_entered`, call the target, then `CHECK(reset_done)` while the worker is still gated, `after = calls` (== 1), open the gate, join. Assert: main's call returned its `i + 1` while the worker was inside; the worker's call returned its `i + 1`; `calls == after + 1`; target bytes restored; `counting_alloc::outstanding == 1`; a further call on both threads leaves `calls` unchanged.
- [ ] **Step 5: Doc sentence** in `breakpoint_hook.hpp` near :269 (reset from the callback): reset() from the hook's own callback does not wait for other threads, so a thread that trapped before the disable may still enter the callback after reset() has returned, on the leaked callable.
- [ ] **Step 6: Harden `race_resets`.** `const options o {.freeze_timeout_ms = 1000U * static_cast<std::uint32_t>(test::time_scale())};` passed to both `create()` calls. `INFO(test::describe(...))` before each REQUIRE on a hook result. Before the hooks leave scope, `REQUIRE(a->disable().has_value())` and the same for `b`, each with INFO. A local guard declared after `workers` whose destructor sets `stop` and joins every joinable worker, so a failed REQUIRE ends the case instead of `std::terminate`. Apply the same guard to `toggle_under_load`.
- [ ] **Step 7: Registry isolation.** In "settle counts a thread that exited as gone", after the join, `bp::landing_of(t.index.load()).in_tail->store(0);` with a one-line comment that the entry outlives the thread and a later thread may get its id. In :740, :784 and :822 assert `r.untracked` is false right after `bp::depart(r, ctx)` (inside a thread: store it in an atomic and CHECK after the join).
- [ ] **Step 8: Verify on Linux.** Build `linux-x64-gcc` and `linux-x86-gcc` Debug. `ctest --preset <p>-debug -R 'reset from|reset races' --repeat until-fail:200 -j16`: 0 failures. Fail-first evidence for Step 4: temporarily replace its last assertion with `CHECK(calls == after)` and see it fail (1 == 2 shape), then revert. On the arm64-glibc guest at the default scale: `tools/linux-vm.sh arm64-glibc linux-arm64-gcc debug -R "reset races many trapping threads" --repeat until-fail:20` passes 20/20; with `SHNG_TEST_TIME_SCALE=1`, record what it prints (a described error, not SIGABRT).
- [ ] **Step 9: Verify on Windows.** On the win11 VM, `windows-x64-msvc` and `windows-x86-msvc` Debug: run each of the four reset-from-callback cases 50 times, and `[breakpoint]` (the aggregate) 50 times on `windows-x86-clang-cl` Debug: 0 failures, no hang. Under Wine (`wine-x64`), the hardware cases SKIP.
- [ ] **Step 10: Commit** `test: make the reset and settle breakpoint tests assert the contract with handshakes`.

### Task 2: Fail fast when a worker never leaves a restored instruction

**Files:**
- Modify: `tests/test_breakpoint_registry.cpp` (`wait_for` :174-184; "a return trap resumes from the thread's own entry, not the slot" :1240-1299; "a hook's own trap in flight is retried and never passed on" :1343-1401)

**Interfaces:**
- Produces (anonymous namespace, POSIX only for `sampled_pc`): `auto sampled_pc(pthread_t thread) -> std::uintptr_t` (installs a one-shot SIGUSR1 action that stores `freeze::ip(*uc)` in an atomic, `pthread_kill`s, waits up to 5 s; 0 if no answer, then restores the previous action); `[[noreturn]] void stuck(const char *what, std::uintptr_t pc, std::uintptr_t slot, std::uintptr_t target)` (one stderr line: pc, its offsets from `slot` and `target`, the four bytes now at `slot`; then `std::_Exit(EXIT_FAILURE)`). On Windows `stuck` takes the pc from `GetThreadContext` of the suspended worker.

- [ ] **Step 1:** `wait_for`'s default limit becomes `std::chrono::seconds {20} * test::time_scale()`.
- [ ] **Step 2:** In the return-trap case, count callback entries in a second static atomic; on `!wait_for(done)` call `stuck(...)` with the sampled pc and print the callback count, instead of CHECK then a hanging `join()`.
- [ ] **Step 3:** In the in-flight-trap case, delete the WARN/protect/poke retry loop (:1370-1395) and the TCG comment; on `!wait_for(done)` call `stuck(...)`.
- [ ] **Step 4: Verify.** Native `linux-x64-gcc` Debug: the registry tests pass. Fail-first evidence: temporarily skip the `poke` that unspins the slot in the return-trap case, see the process exit within seconds with the `stuck` line naming pc == slot, then revert. `tools/freebsd-vm.sh` riscv64 `freebsd-rv64-clang` Debug with `-R "a return trap resumes from the thread's own entry" --repeat until-fail:500`, idle; record the result. If it reproduces, the `stuck` line says whether pc sat on the slot (stale translation: report to QEMU, no library change) or elsewhere (stop and report).
- [ ] **Step 5: Commit** `test: end a breakpoint registry test with a diagnosis when a worker never leaves a restored instruction`.

### Task 3: Windows debug-register ownership: the Dr6-cleared veto and a register enabled at 0

**Files:**
- Modify: `src/os/windows/breakpoint_dr.cpp` (`foreign_use` :117-119; `is_own_dr_hit` veto loop :350-361 and its comment)
- Modify: `src/os/windows/breakpoint_dr.hpp` (`is_own_dr_hit` and `sync_debug_registers` docs)
- Test: `tests/test_breakpoint_registry.cpp` ("a debug register hit is the library's in its own register at its address without BS" :1017-1061; new case next to "the handler's debug register sync leaves somebody else's registers alone" :1095)
- Test: `tests/test_breakpoint_hook.cpp` (x86/x64 block near "a refresh that finds the debug register taken on a new thread arms none" :5295)

- [ ] **Step 1: Failing unit tests.** In :1017 add `CHECK(bp::is_own_dr_hit(address, dr_context(n, address, 0)))` (re-armed by a freeze between the hit and its dispatch: the register is back, Dr6 is not). Change :1035 ("not this register's bit": our register at the address, a bit of a register that is neither enabled nor set) from `CHECK_FALSE` to `CHECK`. Add the foreign counterparts: our register at the address with Dr6 0 plus a foreign enabled register m at another address with bit m set gives false; register m, not ours, enabled at `address` with Dr6 0 gives false. New TEST_CASE "the handler's debug register sync takes over a register enabled at 0" (`[breakpoint][hardware]`): with `armed_record a`, `CONTEXT zero = dr_context(n, 0, 0); bp::sync_debug_registers(zero);` then the register holds `address` with only L_n set and condition 0; after `a.disarm()`, syncing `dr_context(n, 0, 0)` clears enable and condition bits.
- [ ] **Step 2: Failing hook test.** Helper `void enable_debug_register_at(HANDLE thread, unsigned slot, std::uintptr_t address)` next to `set_debug_register` (sets the register, L bit, condition 0, even for 0). TEST_CASE "a refresh re-arms a thread whose hook register was left enabled at 0" (`[breakpoint][hardware]`): `caller_thread before`, hook, find its slot, `enable_debug_register_at(before.native_handle(), slot, 0)`, REQUIRE the readback shows 0 with L set (if Windows sanitizes it away, delete this test case and say so in the report; do not SKIP), then `REQUIRE(h->refresh().has_value())`, `CHECK(before.call() == 2)`, `CHECK(g_hits == 1)`, the thread's register holds the target.
- [ ] **Step 3: Implement.** `foreign_use`: enabled, and `dr_of(ctx, n) != 0`, and not ours. Veto condition in `is_own_dr_hit` becomes `(ctx.Dr6 & (reg {1} << n)) != 0 || (dr_of(ctx, n) == address && !is_ours(n, address))`. Rewrite the comment at :350-355 and the header docs for the new rules (BS or no debug registers: never ours; a register enabled at 0 is nobody's).
- [ ] **Step 4: Verify.** On the win11 VM, `windows-x86-msvc` and `windows-x64-msvc`, Debug and Release: the registry and hook tests pass, and "a toggled hardware hook's own trap never reaches a later handler" passes 50 of 50 runs each (it failed 2 of 4 on x86 before).
- [ ] **Step 5: Commit** `fix(windows): keep the library's own debug register at a hit address and free one enabled at 0`.

### Task 4: Restrict the address-only debug-register fallback to rewritten threads (conditional)

**Files:**
- Test: `tests/test_breakpoint_hook.cpp` (x86/x64 block, next to "a foreign single step reaches a later handler past a hardware hook" :5337)
- Modify (only if Step 2 says so): `src/os/windows/breakpoint_dr.cpp`, `src/os/windows/breakpoint_dr.hpp`, `src/os/windows/breakpoint_veh.cpp`, `tests/test_breakpoint_registry.cpp`

**Interfaces (only if implemented):**
- Changes: `auto is_own_dr_hit(std::uintptr_t address, const CONTEXT &ctx, std::uint32_t thread) -> bool;` (`on_single_step` passes `teb::thread_id()`).
- Produces (breakpoint_dr.cpp, anonymous namespace): `struct rewrite { std::atomic<std::uint32_t> thread; std::atomic<std::uintptr_t> address; }`, `constinit std::array<rewrite, k_max_threads> g_rewrites`, `constinit std::atomic<std::size_t> g_rewrites_end`; `auto ip_of(const CONTEXT &) -> std::uintptr_t`; `auto is_ours_anywhere(std::uintptr_t) -> bool`; `void note_rewrites_begin(std::span<const frozen_thread>)`; `void note_rewrite(const frozen_thread &)`; `auto take_rewrite(std::uint32_t thread, std::uintptr_t address) -> bool`.

- [ ] **Step 1: Foreign-step test.** TEST_CASE "a foreign single step onto a hooked instruction reaches a later handler" (`[breakpoint][hardware]`), code `pushf; or [esp/rsp], 0x100; popf; nop;` followed by the hooked instruction (x86 and x64 byte variants), so the step lands on the hook address. SECTION "on a thread the hook has not reached" (a `caller_thread` created after the hook, not refreshed) and SECTION "after the hook is disabled" (main thread). Each: `CHECK(previous::single_steps == before + 1)`, `CHECK(previous::last_step_address == target)`, `CHECK(g_hits == 0)`, `CAPTURE(previous::last_dr6.load())`. No Wine SKIP (no freeze runs during the step).
- [ ] **Step 2: Decide on real Windows.** Run it on the win11 VM, x86 and x64 Debug, 20 times. If it passes at HEAD (Windows delivers these steps with BS set), commit the test alone and skip Steps 3-5: the fallback is then reached only by a context a freeze rewrote, which the gate cannot tell apart. Record the captured Dr6 in the commit body. If it fails at HEAD, continue.
- [ ] **Step 3: Implement the gate.** `run_job` captures `CONTEXT_DEBUG_REGISTERS | CONTEXT_CONTROL` (`write()`/`undo()` already reset `ContextFlags` on their copy). The job lambda calls `note_rewrites_begin(threads)` first: keep an entry only if its thread is among the frozen live threads and its captured IP still equals the entry's address. `write()` (after a SetThreadContext that returned success, and on its read-back-mismatch path) and `undo()` call `note_rewrite(t)`, which records `(t.id, ip_of(t.ctx))` when `is_ours_anywhere` of that IP. Before writing, a job that would need more entries than free fails with `errc::not_enough_space`. Loop 3 of `is_own_dr_hit` becomes `is_ours_anywhere(address) && take_rewrite(thread, address)`; `take_rewrite` frees the matching entry with a CAS. Invariant comment on `g_rewrites`: an entry (T, A) exists only if a freeze wrote T's debug registers while T's captured IP was A and every freeze since found T still at A.
- [ ] **Step 4: Registry tests.** Split the "rewritten" block of :1017-1061 into "a context no freeze rewrote is the library's only through its register's bit" (the rewritten contexts give false for `GetCurrentThreadId()`, also after `a.disarm()`; keep the BS `CHECK_FALSE`) and "a context a freeze rewrote at a hook's address is the library's on that thread, once" (a `CREATE_SUSPENDED` thread whose IP is set to `address`; `armed_record a {address}` arms it; `is_own_dr_hit(address, rewritten, tid)` is true once, then false; false for the calling thread; restore its context, resume, join). `armed_record::slot()` passes `GetCurrentThreadId()`.
- [ ] **Step 5: Verify the premise on x86.** On the win11 VM, `windows-x86-msvc` and `windows-x64-msvc`, Debug and Release: "a toggled hardware hook's own trap never reaches a later handler" and "a hardware disable that cannot suspend the threads leaves hits the handler takes" pass 50 of 50 each. Any failure on x86 means the WOW64 premise is false: revert the gate, keep the test from Step 1, and report.
- [ ] **Step 6: Commit** `test(windows): a foreign single step onto a hooked instruction reaches a later handler` (Step 2 stop) or `fix(windows): take a debug-register hit by address only on a thread a freeze rewrote there`.

### Task 5: Tell nested signal frames apart in the stale-trap retry

**Files:**
- Modify: `src/engine/breakpoint_registry.hpp` (`resolve` :111-115; add `get_sp` next to `set_sp` :223-224), `src/engine/breakpoint_registry.cpp` (`thread_state` :111-138, `claim_state` :174-201, `retry_stale` :651-673, `resolve` :676)
- Modify: the files that define `set_sp`, each gaining `get_sp` (find with `git grep -n 'set_sp('` under `src/os`): Linux x86/x64, arm64, arm32, rv64; FreeBSD x86, arm64, arm32, rv64; Windows x86/x64 and arm64
- Modify: `src/os/posix/breakpoint_signal.cpp` (`handle_trap`, resolve call :213), `src/os/windows/breakpoint_veh.cpp` (`on_breakpoint`, resolve call :233)
- Test: `tests/test_breakpoint_registry.cpp`

**Interfaces:**
- Changes: `auto resolve(std::uintptr_t trap_address, std::uintptr_t trapped_sp) -> resolution;` (`trapped_sp`: the stack pointer of the context that took the trap; it tells one signal frame of a thread from a nested one).
- Produces: `auto get_sp(const native_context &native) -> std::uintptr_t;` and `thread_state::stale_sp` (`std::atomic<std::uintptr_t>`); `retry_stale(std::uintptr_t code, std::uintptr_t sp, const found &first, std::uint32_t before)`.

- [ ] **Step 1: Failing test.** "a stale trap taken again from a nested frame is retried": a published, unarmed `k_target` record (as in :1301-1341); `resolve(at, k_inner)` resume, `resolve(at, k_outer)` resume, `resolve(at, k_outer)` pass. Update every existing `bp::resolve(at)` call in tests to pass a fixed SP; "a stale trap is retried once per hook state, then passed on" keeps its assertions.
- [ ] **Step 2: Implement.** `retry_stale` compares and stores `stale_sp` with the other three fields ("once per state and frame"). `claim_state` resets it. Handlers pass `get_sp` of the trapped context (POSIX after `freeze::unwind_return`, as now).
- [ ] **Step 3: Verify.** Native `linux-x64-gcc` and `linux-x86-gcc` Debug, full ctest. Cross-build every preset family that compiles a touched context file: `linux-arm64-gcc`, `linux-arm32-gcc`, `linux-rv64-gcc` (`tools/cross-container.sh`), the FreeBSD presets via `tools/freebsd-vm.sh` build, `windows-x64-msvc`/`windows-x86-msvc` on the win11 VM, and `windows-arm64` compile only if a preset exists. Registry tests pass in each environment that runs them.
- [ ] **Step 4: Commit** `fix(breakpoint): retry a stale trap once per signal frame, not once per thread`.

### Task 6: Keep tombstones in their own ring

**Files:**
- Modify: `src/engine/breakpoint_registry.cpp` (`entry` :39-51, `g_retractions` :64-65, `publish` :245-287, `retract` :289-316, `acquire` :513-547), `src/engine/breakpoint_registry.hpp` (`lookup::retired` doc :45-46)
- Test: `tests/test_breakpoint_registry.cpp`

**Interfaces:**
- Produces: `struct tombstone { std::atomic<std::uintptr_t> address {0}; };` (Task 7 adds a field), `inline constexpr std::size_t k_max_tombstones = 256;`, `constinit std::array<tombstone, k_max_tombstones> g_tombstones {};`, cursor `g_retractions` (`retract` writes slot `g_retractions++ % k_max_tombstones` under the writer lock).

- [ ] **Step 1: Failing test.** "a destroyed hook's tombstone survives publishes into a full registry": publish `r` at `code.address()`; publish fillers at distinct dummy addresses until `publish` returns `errc::not_enough_space`; `retract(r)`; publish one more filler (it takes `r`'s entry); `CHECK(bp::resolve(at, sp).what == bp::verdict::resume)`; retract all fillers. SECTION: after `k_max_tombstones + 1` other publish/retract pairs the tombstone is gone (`pass`).
- [ ] **Step 2: Implement.** Remove `entry::last_address` and `entry::retired_at`; `publish` takes the first free entry. `retract` (software kind only, as now) writes the ring slot before clearing the entry. `acquire` scans the ring newest first only after the entry loop found no live record at the address, including the "retracted between the two loads" case. A reader that sees a slot change under it treats it as no match.
- [ ] **Step 3: Verify.** Native `linux-x64-gcc` Debug full ctest; `windows-x64-msvc` Debug registry tests on the win11 VM.
- [ ] **Step 4: Commit** `fix(breakpoint): keep a removed hook's tombstone however full the registry is`.

### Task 7: Pass a two-byte INT 3 only when the hook did not see one

**Files:**
- Modify: `include/shng/detail/engine.hpp` (`breakpoint_plan`), `src/arch/x86/breakpoint.cpp` (`plan_breakpoint` :219-271), `include/shng/detail/breakpoint.hpp` (`record` :46-81), `include/shng/breakpoint_hook.hpp` (`create_with` :779-866, copy for software kind before `enable()`), `src/engine/breakpoint_registry.hpp` (`found` :51-56), `src/engine/breakpoint_registry.cpp` (`acquire`, `retract`, tombstone, `resolve` :690-696), `src/engine/breakpoint_engine.cpp` (`is_two_byte_int3_at` doc)
- Test: `tests/test_breakpoint_hook.cpp` (:2953-2966), `tests/test_breakpoint_registry.cpp` (x86/x64 block), `tests/test_breakpoint_plan.cpp`

**Interfaces:**
- Produces: `bool breakpoint_plan::in_two_byte_int3` (x86: the byte the trap replaces is `03` and the byte before it, on the same page, is `CD`); `std::atomic<bool> record::in_two_byte_int3` (atomic: the record is published before `create_with` fills it); `bool found::in_two_byte_int3` (copied under `users` with `trap_writes`, or from the tombstone for `retired`); `std::atomic<bool> tombstone::in_two_byte_int3`.

- [ ] **Step 1: Failing tests.** Registry: "a stale trap on a CD | 03 layout is still resumed" with code `31 C0 31 C9 B1 CD 03 C1 C3`, a record at `code+6` with `in_two_byte_int3 = true` and `trap_writes = 2`, published: `resolve` gives resume; after `retract`, resume again (tombstone). Plan: "breakpoint plan marks a target inside a two-byte int 3": true at offset 6, false at offset 4, and false when the `03` starts a page and the `CD` ends the previous one (drop that last section if the test cannot place bytes across a page boundary). Hook: replace "a two-byte int 3 where a hook's trap was reaches the previous handler" with "a two-byte int 3 written where a hook saw other bytes reaches the previous handler": code `90 90 B8 07 00 00 00 C3`, a `none_policies` hook at `at(code, 1)`, reset, write `CD 03` over bytes 0-1, then the call returns 7 and `previous::calls == before + 1`.
- [ ] **Step 2: Implement.** `plan_breakpoint` sets the flag from the bytes it copies into `original`. `retract` writes the tombstone's flag between clearing and setting its address (address 0, flag, address A); a reader loads address, flag, address and uses the pair only if both address loads match. `resolve`: `if (is_two_byte_int3_at(trap_address) && !first.in_two_byte_int3)`. Document the residual in the hook docs: a hook placed on the `03` of a real `CD 03` reads that instruction as its own stale trap after it is disabled (hooking inside an instruction).
- [ ] **Step 3: Verify.** Native `linux-x64-gcc` and `linux-x86-gcc` Debug full ctest; `windows-x64-msvc` and `windows-x86-msvc` Debug on the win11 VM; `tools/freebsd-vm.sh` amd64 Debug.
- [ ] **Step 4: Commit** `fix(breakpoint): resume a hook's own stale trap after a CD byte`.

### Task 8: Read the trap address without faulting

**Files:**
- Modify: `src/engine/breakpoint_registry.hpp` (declare `peek`), `src/engine/breakpoint_registry.cpp` (`resolve`), `src/engine/breakpoint_engine.cpp` (`is_trap` :180-223, `is_two_byte_int3_at` :225-235, `return_literal` :237-278), `src/os/posix/breakpoint_signal.cpp` (`take_default` :97-109)
- Create or modify: the per-OS definition of `peek` (Linux and FreeBSD in their `src/os/<os>/` breakpoint or os sources; Windows next to `readable`)
- Test: `tests/test_breakpoint_registry.cpp`

**Interfaces:**
- Produces: `auto peek(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t;` (copies up to `out.size()` bytes without faulting; returns how many were readable, 0 if the first is not; async-signal-safe). `auto is_trap(std::uintptr_t address, std::span<const std::uint8_t> bytes) -> bool` (bit 0 of `address` still selects Thumb), with `is_trap(std::uintptr_t)` kept as a peeking wrapper. `auto is_two_byte_int3(std::span<const std::uint8_t> before_and_at) -> bool`.

- [ ] **Step 1: Failing test.** "a trap address that cannot be read is passed on" (every OS): map one page with no access; `resolve(page + 1, sp)` gives pass; publish and retract a record there, pass again. On POSIX it crashes the test binary at HEAD (that is the failure).
- [ ] **Step 2: Implement `peek`.** Linux: raw `process_vm_readv` on the own pid, partial count at the first unreadable page; on ENOSYS or EPERM fall back to the pipe probe. FreeBSD (and the Linux fallback): per call `pipe2(O_CLOEXEC | O_NONBLOCK)`, one `write` per page from the source (EFAULT on unreadable), `read` back, close both; on EMFILE/ENFILE return the direct read (fd exhaustion is not evidence of unreadability). Windows: `readable` then copy.
- [ ] **Step 3: Use it.** `resolve` peeks the window `[code - 1 if on the same page, code + 4)` once after the first lookup; byte at `code` unreadable gives pass on every OS (the Windows `#ifdef` block goes). The two-byte check and `is_trap` run on the window. `return_literal` peeks 16 bytes and returns 0 unless all are readable (closes the ARM64 page-crossing read on POSIX). `take_default` uses the peeking `is_trap`; unreadable means raise.
- [ ] **Step 4: Verify.** Native `linux-x64-gcc` Debug full ctest; `tools/linux-vm.sh` arm64-glibc, arm32-musl and rv64-glibc Debug; `tools/freebsd-vm.sh` amd64 and aarch64 Debug (the pipe probe: EFAULT on PROT_NONE, exact partial count across a page boundary); `windows-x64-msvc` Debug on the win11 VM.
- [ ] **Step 5: Commit** `fix(breakpoint): pass on a trap whose address the handler cannot read`.

### Task 9: Delete let_probe_land

**Files:**
- Modify: `src/engine/breakpoint_registry.cpp` (`let_probe_land` :360-379, `ask_marked` :381-423, `thread_state::probes_taken` :117-120, `answer_probe` :554-583)
- Test: `tests/test_breakpoint_registry.cpp` (:487-526)

- [ ] **Step 1: Failing test.** Replace "a probe the thread has yet to take when its mark goes is not discarded" with "a probe the thread has yet to take when its mark goes is discarded without a wait": same thread setup; the thread waits on a `settled` flag the main thread sets after `settle` returns, checks `rt_pending()`, then leaves `all_signals_blocked`. `CHECK(settle(r, 20000))`, `CHECK(elapsed_ms(start) < 1000 * test::time_scale())`, and in the thread `still_pending` is false. At HEAD `settle` waits until its deadline.
- [ ] **Step 2: Implement.** Delete `let_probe_land`, the `taken` local and the `if (sent && !gone)` tail in `ask_marked` (and `gone` if unused), `probes_taken` and its increment. `close_probe()`'s `release_signal` SIG_IGN discards the pending probe.
- [ ] **Step 3: Verify.** Native `linux-x64-gcc` Debug; `tools/linux-vm.sh` arm64-musl and rv64-glibc Debug; `tools/freebsd-vm.sh` amd64 Debug.
- [ ] **Step 4: Commit** `fix(breakpoint): settle without waiting for a probe the thread blocks`.

### Task 10: Fork handlers for the registry

**Files:**
- Modify: `src/engine/breakpoint_registry.cpp` (POSIX only), `src/engine/freeze_lock.cpp` (`g_owner` :32: a child reset entry point), `src/os/posix/breakpoint_signal.cpp` (`g_state` :42: a child reset entry point), `include/shng/breakpoint_hook.hpp` (class docs)
- Test: `tests/test_breakpoint_registry.cpp` (POSIX block)

**Interfaces:**
- Produces: `constinit std::atomic<int> g_fork_handlers` (none/registering/done, as `g_atfork` in `breakpoint_perf.cpp`), `constinit std::uint32_t g_forking_tid`; `void before_fork()`, `void after_fork_parent()`, `void after_fork_child()`; `auto ensure_fork_handlers() -> std::expected<void, error>` (ENOMEM gives `errc::bad_allocation`, otherwise `errc::not_supported`). Internal functions `freeze_lock_after_fork_child()` and `signal_handler_after_fork_child()` (names are the implementer's choice) called from `after_fork_child`.

- [ ] **Step 1: Failing tests.** Each child runs under `alarm(10)` and `_exit`s a status; the parent `waitpid`s and checks `WIFEXITED && WEXITSTATUS == 0`. "a fork child can retract a record another thread was counted in": thread B holds an `acquire` on an armed published record (`active == 1`); main forks; the child does `retract(r); wait_idle(r); _exit(0)`. "a fork child inside a callback still sees itself in it": a hook whose callback forks; the child exits 0 iff `bp::inside_own_callback(rec)` and its tracking entry exists and is not fresh.
- [ ] **Step 2: Implement.** `ensure_fork_handlers()` at the top of `publish()`, never while holding `g_writer` (musl holds its atfork lock while running prepare handlers). Prepare: take `g_writer`, store `g_forking_tid`. Parent: release `g_writer`. Child, async-signal-safe and allocation-free, in order: re-key the forking thread's `thread_state` to the child's tid (keep `top`, `leaving`, `exits`); free every other entry (all fields including `stale_sp`); `users = 0` on every entry; `rec->active` = the forking thread's callback frames for that record (leave every `active` unchanged if the forking thread had no entry); `g_probe_users = 0`; `g_settling.rec = nullptr`; reset the freeze lock owner and the handler installation state if they were mid-transition; release `g_writer`. Tombstones stay. Doc line on `breakpoint_hook`: in a fork child hooks behave as in the parent, and only the forking thread's callbacks are in progress; `vfork`, `posix_spawn` and `_Fork` run no handlers.
- [ ] **Step 3: Verify.** Native `linux-x64-gcc` Debug full ctest; `tools/linux-vm.sh` arm64-musl and rv64-musl Debug (musl atfork ordering); `tools/freebsd-vm.sh` amd64 Debug.
- [ ] **Step 4: Commit** `fix(breakpoint): leave a fork child a registry it can use`.

### Task 11: Remove emulator leftovers from the breakpoint code

**Files:**
- Modify: `src/os/linux/breakpoint_context_arm32.cpp` (:131-134, `ILL_ILLOPN` acceptance), `src/os/linux/breakpoint_context_arm64.cpp` (:10-16 and :108-118, `store_sve_low`), `src/os/linux/breakpoint_perf.cpp` (:159 comment), `include/shng/detail/breakpoint.hpp` (:168 comment), `include/shng/breakpoint_hook.hpp` (:81)

- [ ] **Step 1: Check against the kernel.** Confirm from the Linux source (arch/arm/kernel/traps.c `do_undefinstr`, and the compat path in arch/arm64/kernel for AArch32 tasks) that a real kernel reports the ARM32 trap instruction with `ILL_ILLOPC`, and from arch/arm64/kernel/signal.c (`restore_sve_fpsimd_context`, `restore_fpsimd_context`) that the fpsimd record alone restores what the handler changes when SVE is present. Quote the decisive lines in the report. If either check shows a real kernel needs the path, keep it, reword its comment without the emulator, and say so.
- [ ] **Step 2: Implement.** Remove the two paths; reword `breakpoint_perf.cpp:159` to "a kernel without perf events" and `detail/breakpoint.hpp:168` without "an emulator"; drop "(qemu-user: ILL_ILLOPN)" from `breakpoint_hook.hpp:81`.
- [ ] **Step 3: Verify.** `tools/linux-vm.sh` arm32-glibc and arm32-musl Debug (`breakpoint.hooks` and `breakpoint.hooks.thumb`: no new failures beyond the known arm32 hardware cases); arm64-glibc and arm64-musl Debug; after the owner pushes, the `ubuntu-26.04-arm` rows (Neoverse N2 has SVE) are green.
- [ ] **Step 4: Commit** `refactor(breakpoint): drop the paths kept only for qemu-user`.

### Task 12: Breakpoint docs and the spec

**Files:**
- Modify: `include/shng/breakpoint_hook.hpp` (:346-348, :383-387, :422-427, :429-461, :463-466, refresh() :631-633), `src/os/windows/breakpoint_dr.hpp` (if Tasks 3-4 left it inconsistent), `examples/10_breakpoint_hook.cpp` (:244-247), `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`

- [ ] **Step 1: Docs.**
  - :463-466: Wine (11.22) works with debug registers but a thread suspended inside Wine's handling of a hit never answers Get/SetThreadContext, so a freeze while another thread hits one hangs; drop "the only Windows the hardware hooks ran on".
  - :346-348: "...ARM32 v6/v7 with monitor debug mode (ENOENT, EOPNOTSUPP or ENODEV otherwise), and a kernel with perf_event_open at all (ENOSYS otherwise). RV64 has no breakpoint_kind::hardware (see config.hpp)."
  - :383-387: the ARM kernels step past a hit breakpoint themselves (arm64: a single step; ARM32: a mismatch breakpoint); that this combines with a context the handler moved into the slot, and with a return to the target after the event is gone, is verified on arm64 hardware, not on ARM32. (The arm64 runner rows with `SHNG_TEST_REQUIRE_HARDWARE=1` were green in run 49185713187.)
  - :422-427 and refresh() :631-633: refresh() arms the threads created since and those that lost the register as they started; a thread that has not started yet can lose it again, so call it once the new threads run. Example 10 :244-247 the same.
  - :429-461 ("Hits"): the final ownership rule from Tasks 3-4, and the retired-address rule (ruling 5): an address freed from a slot stays the library's in that slot while it is among the last eight freed from it, so a foreign breakpoint later set at that address in that slot is taken as a left-over; and an address evicted from the eight while a thread a disarm could not write still holds it comes back as a foreign hit.
- [ ] **Step 2: Spec.** In the spec's step 3 section, mark each finding this plan closed with its commit, record rulings 1-6 and 9 where they differ from the spec's text, and record Task 4's outcome and Task 2's riscv64 reproduction result.
- [ ] **Step 3: Verify.** `clang-format --dry-run --Werror` on the touched sources; `linux-x64-gcc` Debug builds and `example.breakpoint_hook` prints `ok`.
- [ ] **Step 4: Commit** `docs: describe the breakpoint hooks as verified and record step 3a`.
