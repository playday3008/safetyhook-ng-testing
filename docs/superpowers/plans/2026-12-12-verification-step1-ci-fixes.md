# Verification step 1: cheap CI fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the CI defects that are wrong whatever the later CI design, so the next run shows real results: FreeBSD riscv64 and armv7 run their tests, FreeBSD x86 GOT tests pass for the right reason, and hardware breakpoint tests run instead of skipping on Linux and Windows.

**Architecture:** Toolchain files, test-harness scripts, two test files, the examples' final output, and `.github/workflows/build.yml`. No library code changes.

**Tech Stack:** CMake toolchain files, POSIX sh, bash, GitHub Actions, Catch2, qemu-system (local verification), Podman.

**Spec:** `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`, section "Step 1: cheap CI fixes". Steps 2-4 get their own plans after this one is pushed and its CI run is read.

## Global Constraints

- No change under `src/` or `include/`. Nothing in this plan detects an emulator.
- Commits on `main`, Conventional Commits, written as the owner, no attribution trailers. Never push; the owner pushes.
- ASCII only in code, comments, commit messages. No comment that explains a past bug or what changed.
- Shell: `tools/freebsd-guest-test.sh` and `tools/ci-preset.sh` stay POSIX sh (`shellcheck -s sh` clean); `tools/container-run.sh` and `tools/freebsd-vm.sh` are bash (`shellcheck` clean).
- Actions are pinned to a full SHA with the exact tag in a trailing comment. `actions/upload-artifact` resolves to `cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2` (resolved 2026-12-12; the advisory database returned nothing for it). No Dependabot config in this plan.
- Containers are rootless Podman. Do not touch the owner's `stack_*` containers.
- Format edited C++ with the repo's `.clang-format` only on lines you change.

## Review Focus

1. `SHNG_TEST_REQUIRE_HARDWARE` set to anything other than exactly `1` (empty, `0`, `true`) must leave the SKIP behavior unchanged. Pinned in Task 5.
2. An example that prints `ok` and then crashes or exits non-zero must still fail in the armv7 guest runner: both the exit status and the last line are checked. Pinned in Task 3.
3. A GitHub arm64 runner whose hypervisor hides debug registers makes `perf_event_open` refuse the breakpoint; with the switch on, that job must fail with the errno in the message, not hang or pass. Pinned by the failure message in Task 5.
4. `tools/freebsd-guest-test.sh amd64` with an early preset failing must still run every later preset and exit non-zero. Pinned in Task 3.
5. The rv64 clang flag must reach C, C++ and assembler compiles alike, or an `.S` stub built for RVA23 slips through. Pinned by the `readelf -A` check in Task 1, which reads the linked test binary.

---

### Task 1: Pin RV64GC for clang on FreeBSD riscv64 and Bootlin musl rv64

Ubuntu's clang 22 defines `__riscv_zbb`, `__riscv_vector` and `__riscv_zicond` for every riscv64 triple without `-march` (checked in `localhost/shng-cross-build`: 3 of 3 for `riscv64-unknown-freebsd15.1` and `riscv64-linux-musl`, 0 with `-march=rv64gc -mabi=lp64d`). That is the FreeBSD riscv64 "Error listing tests" SIGILL.

**Files:**
- Modify: `cmake/toolchains/freebsd-rv64.cmake`
- Modify: `cmake/toolchains/linux-cross.cmake` (the `SHNG_CROSS_GCC_ROOT` clang branch, lines 23-36)
- Modify: `cmake/toolchains/linux-rv64-musl.cmake`
- Modify: `docs/superpowers/specs/2026-12-10-toolchain-versions-design.md` (the "Unchanged:" line)

**Interfaces:**
- Produces: toolchain variable `SHNG_CROSS_CLANG_FLAGS` (optional, read by `linux-cross.cmake`, appended to the clang `CMAKE_C_FLAGS_INIT`/`CMAKE_CXX_FLAGS_INIT` after `--gcc-install-dir`); documented in the variable list at the top of `linux-cross.cmake`. Step 4 reuses it for the Bootlin glibc rv64 presets.

- [ ] **Step 1: Record the failing state.** In the cross container, configure and build `linux-rv64-musl-clang` Debug (`tools/cross-container.sh linux-rv64-musl-clang debug -N` or the equivalent build-only invocation), then run `riscv64-linux-gnu-readelf -A build/linux-rv64-musl-clang/tests/Debug/safetyhook-ng.tests | grep Tag_RISCV_arch`. Expected: the tag contains `_b1p0` or `_v1p0`.
- [ ] **Step 2: Implement.** `freebsd-rv64.cmake`: set `CMAKE_C_FLAGS_INIT`, `CMAKE_CXX_FLAGS_INIT` and `CMAKE_ASM_FLAGS_INIT` to `-march=rv64gc -mabi=lp64d`. `linux-rv64-musl.cmake`: `set(SHNG_CROSS_CLANG_FLAGS "-march=rv64gc -mabi=lp64d")`. `linux-cross.cmake`: append `${SHNG_CROSS_CLANG_FLAGS}` in the clang branch and set `CMAKE_ASM_FLAGS_INIT` the same way. Spec line: FreeBSD is no longer "unchanged": the riscv64 cross build pins `-march=rv64gc -mabi=lp64d` because Ubuntu's clang 22 defaults riscv64 triples to RVA23.
- [ ] **Step 3: Verify.** Rebuild `linux-rv64-musl-clang` Debug from a clean `build/linux-rv64-musl-clang`; the `Tag_RISCV_arch` of `safetyhook-ng.tests` and `examples/safetyhook-ng.example.inline_hook` contains none of `_b`, `_v`, `zicond`, `zba`, `zbb`. Then `tools/freebsd-vm.sh riscv64 --sysroot` and build `freebsd-rv64-clang` Debug on the host with clang 22 from the cross container; same readelf check on its test binary. Then `tools/freebsd-vm.sh riscv64 freebsd-rv64-clang debug '[got]'` runs and lists tests (no SIGILL).
- [ ] **Step 4: Commit** `fix(build): build RV64 clang targets for RV64GC instead of the compiler's default`.

### Task 2: Boot the aarch64 FreeBSD VM without FEAT_LPA2 and keep its serial log

**Files:**
- Modify: `tools/freebsd-vm.sh:74` (aarch64/armv7 qemu line)
- Modify: `.github/workflows/build.yml` (freebsd job: new last step)

- [ ] **Step 1: Implement.** Replace `-cpu max` with `-cpu cortex-a72` for the aarch64/armv7 VM (no LPA2, AArch32 at EL0 for the freebsd32 tests). Add a final freebsd-job step `if: failure() && matrix.arch == 'armv7'` using `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`, name `freebsd-armv7-serial`, path `~/.cache/safetyhook-ng/freebsd/aarch64/serial.log`, `if-no-files-found: ignore`.
- [ ] **Step 2: Verify.** `shellcheck tools/freebsd-vm.sh` clean. `tools/freebsd-vm.sh armv7 --sysroot` boots the aarch64 VM to SSH (time it) and assembles the sysroot; `tools/freebsd-vm.sh armv7 --stop`.
- [ ] **Step 3: Commit** `fix(ci): boot the aarch64 FreeBSD VM as a Cortex-A72 and keep its serial log on failure`.

### Task 3: FreeBSD guest runner reports every failure and runs the armv7 examples

**Files:**
- Modify: `tools/freebsd-guest-test.sh`
- Modify: `examples/*.cpp` (final success output)
- Modify: `examples/CMakeLists.txt` (header comment: the success contract)

**Interfaces:**
- Produces: every example's last line on stdout on success is exactly `ok`. Step 2's ctest-in-guest model relies on it.

- [ ] **Step 1: Examples.** Make `std::println("ok");` the last output of every example's successful `main`. Where the existing final line is only a success marker (`OK`, `all policy checks passed`, `all allocation checks passed`, `every library allocation went through the counting heap`), replace it; where it carries information (04, 07, 08, 09 and any other), keep it and add `ok` after it. State the contract in the `examples/CMakeLists.txt` header comment (exit status 0 and a last line `ok`).
- [ ] **Step 2: Runner.** In `amd64`, `aarch64` and `riscv64`, run every command with `|| status=1` and `return "$status"` at the end, so a failing preset no longer stops later ones. Add `run_examples <Debug|Release>`: list the add_test lines of `$build/examples/CTestTestfile.cmake` with the existing aggregates script (`-Ddir=` the examples directory), run each executable, and fail it unless its exit status is 0 and its last stdout line is exactly `ok` (print the output on failure). Call it from `armv7` for Debug and Release, accumulating into `status`.
- [ ] **Step 3: Verify.** `shellcheck -s sh tools/freebsd-guest-test.sh` clean. Build a host preset (`linux-x64-clang` Debug) and run every example: each ends with `ok` and exits 0. Then, with the armv7 VM up (`tools/freebsd-vm.sh armv7 freebsd-arm32-clang debug`), rsync the checkout's `tools/` into the guest workspace and run `sh tools/freebsd-guest-test.sh armv7` over the VM's SSH: the log shows `== Debug: example.*` lines and the examples pass. Temporarily make one example exit 1 after printing `ok`: the runner reports it failed and exits non-zero; revert.
- [ ] **Step 4: Commit** `test(ci): run the armv7 examples in the FreeBSD guest and report every failed preset`.

### Task 4: GOT data-word test without assuming dlsym and relocations agree

**Files:**
- Modify: `tests/test_got_hook_elf.cpp:235-267` ("data words that point at the symbol are not GOT slots")

- [ ] **Step 1: Reproduce.** `tools/freebsd-vm.sh amd64 freebsd-x86-clang debug -R got` (KVM). Expected: the case fails at `REQUIRE(*fn_word == real)`.
- [ ] **Step 2: Rewrite the assertions.** Keep `real = dlsym(RTLD_DEFAULT, "getpid")`. Replace the two premise REQUIREs with:

```cpp
const auto word = *fn_word;
REQUIRE(word != 0);
REQUIRE(*past == word + 1);
REQUIRE(reinterpret_cast<pid_t (*)()>(word)() == real_pid());
```

  Inside the hook scope keep `CHECK(reinterpret_cast<std::uintptr_t>(hook->original()) == real);` and `CHECK(call() == 4242);`, and change the data-word checks to `CHECK(*fn_word == word);` and `CHECK(*past == word + 1);`. `src/os/posix/elf.cpp` is not touched.
- [ ] **Step 3: Verify.** The step 1 command passes; `tools/freebsd-vm.sh amd64 freebsd-x64-clang debug -R got` passes; host `linux-x64-clang` and `linux-x86-clang` `ctest -R got` pass.
- [ ] **Step 4: Commit** `test: check GOT data words against their own value, not dlsym's`.

### Task 5: Hardware breakpoint tests must run where CI expects them

**Files:**
- Modify: `tests/test_breakpoint_hook.cpp:944-963` (`require_hardware()`)
- Modify: `tools/container-run.sh` (podman flags and env)
- Modify: `.github/workflows/build.yml` (build job)

**Interfaces:**
- Produces: environment variable `SHNG_TEST_REQUIRE_HARDWARE`; exactly `1` turns the hardware SKIP into a failure. Step 2 sets it for the arm32 guest.

- [ ] **Step 1: Implement `require_hardware()`.** When the hook cannot be created and `std::getenv("SHNG_TEST_REQUIRE_HARDWARE")` is exactly `"1"`, `FAIL` with the same message the SKIP would give (Windows: the error; POSIX: errno and `strerror`); otherwise SKIP as now. Update its doc comment to state the switch.
- [ ] **Step 2: Container.** In `container-run.sh` add `--cap-add=CAP_PERFMON` to `podman run` (the default seccomp profile refuses `perf_event_open` without it) and pass `SHNG_TEST_REQUIRE_HARDWARE` through when it is set in the caller's environment.
- [ ] **Step 3: Verify locally** with a hardware case, e.g. `-R 'hardware'` on `linux-x64-musl-clang` Debug via `tools/musl-container.sh`:
  - unset: hardware cases pass (host `perf_event_paranoid` is 2, cap added);
  - remove the cap temporarily, unset: they SKIP; with `SHNG_TEST_REQUIRE_HARDWARE=1`: they FAIL with `errno 1 (Operation not permitted)` in the output; with `=0`: they SKIP; restore the cap;
  - host `linux-x64-clang` with `=1`: pass.
- [ ] **Step 4: Workflow.** Build job: add matrix field `hardware: true` to every `linux-x86-*`, `linux-x64-*`, `linux-arm64-*`, `windows-x86-*` and `windows-x64-*` entry; job-level `env: SHNG_TEST_REQUIRE_HARDWARE: ${{ matrix.hardware && '1' || '' }}`; a step before the builds, `if: runner.os == 'Linux'`, running `sudo sysctl -w kernel.perf_event_paranoid=2`.
- [ ] **Step 5: Commit** `test(ci): run hardware breakpoint tests in Linux CI and fail where they are expected to work`.

### Task 6: Run the hardware reset-from-callback test on real Windows

**Files:**
- Modify: `tests/test_breakpoint_hook.cpp:2770-2782`

- [ ] **Step 1: Implement.** Replace the `#ifdef SHNG_OS_WINDOWS` SKIP / `#else` with: on Windows call `skip_hits_during_freeze_under_wine();`, then on every OS `reset_from_callback_while_another_runs(breakpoint_kind::hardware);`.
- [ ] **Step 2: Verify.** On the win11 VM (ssh port 2222): build `windows-x64-msvc` and `windows-x86-msvc` Debug, run the case 50 times each with the stress script (`-Test "reset from a hardware callback with default policies while another thread calls the target"`): 0 failures. Locally under Wine (`wine-x64` preset), the case reports SKIP, not a hang.
- [ ] **Step 3: Commit** `test: run the hardware reset-from-callback test on native Windows`.

### Task 7: Workflow hygiene

**Files:**
- Modify: `.github/workflows/build.yml`

- [ ] **Step 1: Implement.**
  - `concurrency.cancel-in-progress: ${{ github.event_name == 'pull_request' }}`.
  - freebsd job's vmactions step: `cpu: 4`.
  - build job: a first step `Describe the CPU`, `if: runner.os == 'Linux'`, running `lscpu`; on `runner.arch == 'ARM64'` also compile and run a C snippet that reads `CTR_EL0` with `mrs` and prints it with its `IDC` (bit 28) and `DIC` (bit 29) bits.
- [ ] **Step 2: Verify.** `python3 -I -c 'import sys,yaml; yaml.safe_load(open(sys.argv[1]))' .github/workflows/build.yml`; compile the CTR_EL0 snippet locally with `aarch64-linux-gnu-gcc` (or clang `--target=aarch64-linux-gnu -c`) to check it builds.
- [ ] **Step 3: Commit** `ci: cancel superseded runs only for pull requests, give FreeBSD VMs four CPUs and log the CPU`.

### After the tasks

- [ ] Hand over to the owner to push. Read the CI run: FreeBSD riscv64 and armv7 reach their tests; FreeBSD x86 GOT passes; Linux x86/x64/arm64 hardware cases run (count passed vs skipped); arm64 logs `CTR_EL0`. Record any new failure for the step 2 plan.
