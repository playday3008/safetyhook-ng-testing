# Verification step 2: Linux guests and tests off qemu-user Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run every Linux arm32 and rv64 test, and the FreeBSD riscv64 and armv7 tests, with ctest inside full-system guests on real kernels, locally and in CI, and stop running any test under qemu-user.

**Architecture:** A new `tools/linux-vm.sh` mirrors `tools/freebsd-vm.sh`: it boots a cached, checksum-verified distribution image under qemu-system, rsyncs the source and build trees into the guest at the same absolute paths, and runs `ctest --preset` there. The cross toolchain files stop setting `CMAKE_CROSSCOMPILING_EMULATOR`, so neither add_test nor Catch discovery names qemu-user. CI cross-builds on x64 as now and runs the tests through `linux-vm.sh`.

**Tech Stack:** bash, POSIX sh, qemu-system-arm/aarch64/riscv64, cloud-init NoCloud, Alpine diskless boot, CMake presets v6 (ctest >= 3.25 in guests), GitHub Actions with `actions/cache`.

**Spec:** `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`, sections "Step 2: local verification environments" and "Step 4: CI redesign" (Linux arm32/rv64 bullet), plus "Constraints" and "Fidelity classes". Step 1 is complete (commits 539b05d..ff66e03).

## Spec deviations (rulings, recorded here so execution does not re-decide them)

1. **RV64GC glibc toolchain moves from step 4 into this step (Task 1).** The rv64 glibc guest runs an RV64GC userland on `-cpu rv64`; test binaries built by the Ubuntu 26.04 cross toolchain carry RVA23 code in their statically linked `crt*.o`, `libgcc.a` and `libc_nonshared.a` and would SIGILL there. The step 4 bullet's toolchain decision (Bootlin glibc) is used as written.
2. **`SHNG_TEST_TIME_SCALE` and the removal of `SHNG_TEST_UNDER_QEMU` move from step 3 into this step (Task 2).** Once no toolchain sets `SHNG_TEST_UNDER_QEMU`, the emulator relaxations are dead code, and the timing bounds they relaxed would fail under TCG for speed alone. Step 3 keeps every library fix and the remaining test fixes.
3. **The qemu-user run paths of the container scripts go with the emulator (Task 2), not in step 4,** because they stop working the moment the toolchain files lose `CMAKE_CROSSCOMPILING_EMULATOR`.

The spec's "Order" section is updated in Task 9 to match.

## Global Constraints

- No change under `src/` or `include/`.
- Commits directly on `main`, Conventional Commits, written as the owner, no attribution trailers. Never push; the owner pushes.
- ASCII only. Comments only where logic is not self-evident, in present tense; no comment that explains a past bug or what changed.
- `tools/linux-vm.sh`, `tools/freebsd-vm.sh`, `tools/container-run.sh` are bash and `shellcheck` clean; `tools/freebsd-guest-test.sh`, `tools/ci-preset.sh`, `tools/install-bootlin.sh` are POSIX sh and `shellcheck -s sh` clean.
- Every downloaded image, kernel, initrd, modloop and toolchain is verified against a published or pinned checksum before use. Cache lives under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/` (Linux guests), never in the repository.
- Actions pinned by full SHA with the exact tag in a trailing comment; resolve each with `gh api` and check the advisory database before adding it.
- Rootless Podman only; never touch containers named `stack_*`. Local disk budget for all Linux guest images and overlays: about 40 GB.
- Guest ports: 2230 arm32-glibc, 2231 arm32-musl, 2232 arm64-glibc, 2233 arm64-musl, 2234 rv64-glibc, 2235 rv64-musl (FreeBSD keeps 2222-2224).
- Tests never detect an emulator. The only environment knobs the tests read are `SHNG_TEST_REQUIRE_HARDWARE` (exactly `1` turns a hardware SKIP into a failure) and `SHNG_TEST_TIME_SCALE` (positive integer, default 1, multiplies timing bounds only).

## Review Focus

1. A guest whose first boot reboots (cloud-init, package upgrades) must not be declared ready before it is stable: `linux-vm.sh` uses the same "ready twice, same boot id" rule `freebsd-vm.sh` now uses (`/proc/sys/kernel/random/boot_id` on Linux). Pinned in Task 3.
2. A test binary that references a glibc symbol version newer than the guest's glibc must fail loudly before ctest, not as 300 mysterious "Not Run" tests. Pinned in Task 1 (version check) and Task 3 (`ldd`/loader check before ctest).
3. `SHNG_TEST_TIME_SCALE` that is unset, empty, `0`, negative or not a number must behave as 1. Pinned in Task 2.
4. A host checkout path containing spaces or characters special to the guest shell must still sync and run. Pinned in Task 3 (quote every remote path with `printf %q`).
5. A guest that dies mid-run (qemu exits, OOM in guest) must make `linux-vm.sh` exit non-zero with the serial log path, never hang until the CI timeout. Pinned in Task 3.

---

### Task 1: RV64GC glibc toolchain for the linux-rv64 glibc presets

**Files:**
- Modify: `tools/bootlin.sha256` (add `5807565bd7af28d6be94d3e1a7da9f40d9a1875c741191a62c4c8024fd9467df  riscv64-lp64d--glibc--stable-2026.08-1.tar.xz`)
- Modify: `tools/install-bootlin.sh` (second argument selects `musl` or `glibc`; destination `<dest>/<arch>--<libc>`)
- Modify: `cmake/toolchains/linux-rv64.cmake` (`SHNG_CROSS_TRIPLE riscv64-buildroot-linux-gnu`, `SHNG_CROSS_GCC_ROOT /opt/riscv64-lp64d--glibc`, `SHNG_CROSS_CLANG_FLAGS "-march=rv64gc -mabi=lp64d"`)
- Modify: `cmake/presets/linux.json` (the `gcc-riscv64-linux-gnu` compiler preset used by `linux-rv64-gcc*` names the Bootlin glibc driver `riscv64-buildroot-linux-gnu-g++`/`-gcc`)
- Modify: `tools/cross.Containerfile` (install the glibc toolchain; drop `g++-15-riscv64-linux-gnu`), `.github/actions/setup-cross/action.yml` (a `bootlin-libc` input), `.github/workflows/build.yml` (rv64 glibc rows use Bootlin glibc instead of `cross: riscv64-linux-gnu`)

**Interfaces:**
- Produces: `tools/install-bootlin.sh <riscv64-lp64d|armv7-eabihf> [musl|glibc] [dest]` (default libc `musl`, default dest `/opt`; existing callers unchanged). Toolchain at `/opt/riscv64-lp64d--glibc`, glibc 2.44, GCC 15.3.0.

- [ ] **Step 1: Implement** the files above. The kernel-header replacement in `install-bootlin.sh` applies to glibc toolchains too.
- [ ] **Step 2: Verify RV64GC.** Rebuild the cross container, build `linux-rv64-gcc` and `linux-rv64-clang` Debug; `readelf -A` on `tests/Debug/safetyhook-ng.tests` and on the toolchain's `crt1.o`, `libgcc.a` and `libc_nonshared.a` shows no `_b`, `_v`, `zicond`, `zba`, `zbb`.
- [ ] **Step 3: Verify the glibc floor.** `objdump -T` over every test and example executable of both presets lists the highest `GLIBC_` version referenced; record it. Task 5 picks a guest glibc at or above it.
- [ ] **Step 4: Commit** `build: cross-build the glibc RV64 presets for RV64GC with Bootlin's glibc toolchain`.

### Task 2: Stop running tests under qemu-user; one time scale for timing bounds

**Files:**
- Modify: `cmake/toolchains/linux-cross.cmake` (remove `CMAKE_CROSSCOMPILING_EMULATOR` and its comment; drop `SHNG_CROSS_QEMU` from the variable list), `cmake/toolchains/linux-{arm64,rv64,arm32,rv64-musl,arm32-musl}.cmake` (drop `SHNG_CROSS_QEMU`)
- Create: `tests/support/time_scale.hpp` with `auto test::time_scale() -> int` (reads `SHNG_TEST_TIME_SCALE`; GetEnvironmentVariableA on Windows, std::getenv elsewhere; returns 1 unless it parses as an integer >= 1)
- Modify: `tests/test_threads_linux.cpp`, `tests/test_memory_policy_linux.cpp`, `tests/test_breakpoint_hook.cpp`, `tests/test_threads_freebsd.cpp`, `examples/12_policies.cpp`: delete `under_qemu()` and every read of `SHNG_TEST_UNDER_QEMU`; timing bounds that were relaxed under qemu become `base * test::time_scale()` (e.g. `30s * test::time_scale()`, `300 * test::time_scale()` ms); the qemu-only SKIPs and the qemu vfork branch are removed so the tests run unconditionally; the FreeBSD `elapsed < 30s` checks use the scale too
- Modify: `tools/container-run.sh` (drop the `qemu` emulation mode and `SHNG_TEST_UNDER_QEMU`; a foreign-arch image refuses to run tests on a host of another architecture and says to use `tools/linux-vm.sh`), `tools/arm64-container.sh` (same rule on x86 hosts), delete `tools/rv64-container.sh`, `tools/arm32-container.sh`, `tools/rv64.Containerfile`, `tools/rv64-musl.Containerfile`, `tools/arm32.Containerfile`, `tools/arm32-musl.Containerfile` if present; `tools/cross-container.sh` and `tools/cross.Containerfile` become build-only (drop `qemu-user`; the run step builds and stops, printing the `linux-vm.sh` command); `tools/debug-container.sh` keeps x86/x64 musl debugging and drops the foreign-arch qemu paths; `.vscode/tasks.json` and `.vscode/launch.json` lose the entries for removed paths
- Modify: `.github/actions/setup-cross/action.yml` (no `qemu-user-binfmt`)

**Interfaces:**
- Produces: `test::time_scale()` in `tests/support/time_scale.hpp`; `SHNG_TEST_TIME_SCALE` honored by every timing bound in tests and examples.

- [ ] **Step 1: Write the time-scale test** in `tests/test_config.cpp` (or a new `tests/test_time_scale.cpp` added to the test list): with the variable unset, `""`, `"0"`, `"-3"`, `"abc"` the result is 1; with `"4"` it is 4. Set and restore the variable with `setenv`/`_putenv_s`.
- [ ] **Step 2: Run it, expect failure** (header does not exist).
- [ ] **Step 3: Implement** `time_scale()` and the edits above. `git grep -n -i 'qemu\|SHNG_TEST_UNDER_QEMU\|QEMU_LD_PREFIX\|QEMU_STACK_SIZE' -- src include tests examples cmake tools .github .vscode` afterwards lists only prose that describes qemu-system guests, Wine, or the spec.
- [ ] **Step 4: Verify.** Host `linux-x64-clang` and `linux-x86-clang` Debug full ctest pass; `SHNG_TEST_TIME_SCALE=4` full ctest passes; the time-scale test passes; shellcheck clean; `tools/cross-container.sh linux-rv64-musl-gcc debug` builds and stops with the `linux-vm.sh` hint.
- [ ] **Step 5: Commit** `test: stop running tests under qemu-user and scale timing bounds with SHNG_TEST_TIME_SCALE` (split into a `build:`/`chore:` commit for the script removals if the diff reads better that way).

### Task 3: tools/linux-vm.sh with the arm32 glibc guest

**Files:**
- Create: `tools/linux-vm.sh`

**Interfaces:**
- Produces:
  - `tools/linux-vm.sh <guest> <preset> [debug|release] [ctest-args...]`: starts the guest unless it runs, rsyncs the checkout (excluding `build/` and `.git/`) and `build/<preset>` to the same absolute paths in the guest (`rsync -a`, mtimes kept, build tree writable), then runs `ctest --preset <preset>-<config> --output-on-failure [ctest-args...]` in the guest's checkout; exit code is ctest's.
  - `tools/linux-vm.sh <guest> --stop`, `tools/linux-vm.sh <guest> --ssh [command...]`.
  - `<guest>`: `arm32-glibc` (this task), `arm32-musl`, `rv64-glibc`, `rv64-musl`, `arm64-glibc`, `arm64-musl` (later tasks).
  - Passes `SHNG_TEST_REQUIRE_HARDWARE` and `SHNG_TEST_TIME_SCALE` through when set.
  - Cache per guest under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/<guest>/`: image, kernel/initrd, overlay, seed, ssh key, `serial.log`, `qemu.pid`.

- [ ] **Step 1: Implement the core** following `tools/freebsd-vm.sh`'s structure (`download`/`verify`/`prepare_disk`/`boot_vm`/`wait_ready`/`stop_vm`/`guest`), with Review Focus 1, 4, 5. Before ctest, run the test executable's loader check in the guest (`ldd` on one test binary, or execute `--list-tests`) and stop with a clear message if it fails.
- [ ] **Step 2: arm32-glibc guest** per the spec's guest table: Ubuntu 26.04 armhf cloud image (`release-20261129`) plus its `unpacked/` kernel and initrd, checksums from `SHA256SUMS` and `unpacked/SHA256SUMS`, direct `-kernel`/`-initrd`, `qemu-system-arm -M virt -cpu cortex-a15 -smp 4 -m 3G`, root by `LABEL=cloudimg-rootfs` (check the label on first boot), console `ttyAMA0`. Cloud-init seed: user with the generated key and passwordless sudo, `packages: [cmake, rsync]`, `kernel.perf_event_paranoid=2` in `/etc/sysctl.d`, snapd and unattended-upgrades disabled.
- [ ] **Step 3: Verify.** shellcheck clean. Build `linux-arm32-gcc` Debug and Release on the host (cross container), then `tools/linux-vm.sh arm32-glibc linux-arm32-gcc debug` and `release`, then `SHNG_TEST_REQUIRE_HARDWARE=1 tools/linux-vm.sh arm32-glibc linux-arm32-gcc debug -R hardware`. Record pass/fail counts and the failing test names; failures are findings for step 3, not reasons to change the guest. Then `--stop`, a second run (reuse path), and a run after deleting the overlay (fresh first boot).
- [ ] **Step 4: Commit** `feat(tools): run cross-built Linux tests in qemu-system guests, starting with ARM32 glibc`.

### Task 4: arm32 musl guest

**Files:**
- Modify: `tools/linux-vm.sh`

- [ ] **Step 1: Implement** `arm32-musl` per the spec's guest table: Alpine 3.25 armv7 netboot (`vmlinuz-lts`, `initramfs-lts`, `modloop-lts`, `.sha512`), diskless, cmdline `ip=dhcp alpine_repo=<v3.25 main> modloop=<served from the host cache> ssh_key="<pubkey>" pkgs=libstdc++,cmake,rsync`, `qemu-system-arm -M virt,highmem=off -cpu cortex-a15 -smp 4 -m 2G` with virtio-mmio devices (`virtio-net-device`, `virtio-blk-device`; this kernel has no PCI host driver for virt). Serve modloop from the host with a short-lived HTTP server bound to the qemu user-net host address, stopped once the guest is up. Diskless means every boot provisions; the build tree goes to a tmpfs the guest mounts at the same absolute path.
- [ ] **Step 2: Verify** as Task 3 step 3 with `linux-arm32-musl-gcc` and `linux-arm32-musl-clang`.
- [ ] **Step 3: Commit** `feat(tools): add the ARM32 musl guest to linux-vm.sh`.

### Task 5: rv64 glibc and musl guests

**Files:**
- Modify: `tools/linux-vm.sh`

- [ ] **Step 1: rv64-glibc**: a Debian riscv64 image whose glibc is at or above Task 1 step 3's floor (forky if it is, else sid; confirm a published, checksummed nocloud/generic image exists for it and record the URL pattern), edk2 pflash via the firmware lookup `freebsd-vm.sh` already has, `qemu-system-riscv64 -M virt -cpu rv64 -smp 4 -m 4G`.
- [ ] **Step 2: rv64-musl**: Alpine 3.25 riscv64 standard ISO (`.sha512`), diskless, kernel and initramfs extracted with `xorriso -osirrox`, kernel `Image.gz` decompressed to a raw Image, direct `-kernel`/`-initrd` with the default OpenSBI, the ISO attached as a cdrom for modloop and apks, `-cpu rv64`.
- [ ] **Step 3: Verify** as Task 3 step 3 with `linux-rv64-gcc`, `linux-rv64-clang`, `linux-rv64-musl-gcc`, `linux-rv64-musl-clang` (one config each locally; both in CI).
- [ ] **Step 4: Commit** `feat(tools): add the RV64 glibc and musl guests to linux-vm.sh`.

### Task 6: arm64 guests (local verification only)

**Files:**
- Modify: `tools/linux-vm.sh`

- [ ] **Step 1: Implement** `arm64-glibc` (Ubuntu 26.04 arm64 cloud image, edk2) and `arm64-musl` (Alpine 3.25 aarch64 cloud-init qcow2, edk2), both `qemu-system-aarch64 -M virt -cpu neoverse-n2 -smp 4 -m 4G`.
- [ ] **Step 2: Verify** `linux-arm64-gcc` Debug and `linux-arm64-musl-gcc` Debug with `SHNG_TEST_REQUIRE_HARDWARE=1`. Record whether "a foreign perf SIGTRAP reaches the previous handler past a hardware hook" passes in the guest (step 1's arm64 fix).
- [ ] **Step 3: Commit** `feat(tools): add the ARM64 glibc and musl guests to linux-vm.sh`.

### Task 7: FreeBSD riscv64 and armv7 run ctest in the guest

**Files:**
- Modify: `tools/freebsd-vm.sh` (riscv64 and armv7 paths), `tools/freebsd-guest-test.sh` (`riscv64`, `armv7`), `.github/workflows/build.yml` (freebsd armv7 row installs `cmake-core` in the guest like riscv64), `cmake/presets/freebsd.json` (launcher for `freebsd-arm32-*`)
- Create: `tools/check-completion.sh`

- [ ] **Step 1: Implement.** Both paths sync the source and the whole `build/<preset>` tree (examples included) to the same absolute paths and run `ctest --preset <preset>-<config>` in the guest, with the exclusions they apply today expressed as ctest `-E` patterns; delete the add_test parser (`list_aggregates`, `write_aggregates_script`, `run_config`, `run_examples`). For armv7, keep the guarantee `catch_run` gave: an arm64 kernel can end a 32-bit process with exit(0) at sigreturn, so a test passes only with exit status 0 AND its completion line (the Catch summary for Catch binaries, the last line `ok` for examples). `PASS_REGULAR_EXPRESSION` alone is not enough because it ignores the exit status. Use a small POSIX sh launcher, `tools/check-completion.sh`, set as the test launcher for `freebsd-arm32-*` presets (CMake's `CMAKE_TEST_LAUNCHER`, CMake >= 3.29; confirm that Catch2 v3.15's `catch_discover_tests` honors it for the discovered cases, and if it does not, set the launcher on the discovered tests some other way the builder verifies), which runs the command and fails on a non-zero status or a missing completion line.
- [ ] **Step 2: Verify** `tools/freebsd-vm.sh riscv64 freebsd-rv64-clang debug` and `tools/freebsd-vm.sh armv7 freebsd-arm32-clang debug`: ctest runs in the guest, `breakpoint.hooks.thumb` now runs with `SHNG_TEST_BREAKPOINT_THUMB=1` (check the Thumb cases appear in its output), the examples run, and an injected `exit(0)` before the summary in one test fails.
- [ ] **Step 3: Commit** `test(ci): run ctest in the FreeBSD riscv64 and armv7 guests`.

### Task 8: CI runs the Linux arm32 and rv64 tests in guests

**Files:**
- Modify: `.github/workflows/build.yml`, `tools/ci-preset.sh`

**Interfaces:**
- Consumes: `tools/linux-vm.sh <guest> <preset> <config>` (Tasks 3-5).
- Produces: `tools/ci-preset.sh <preset> <container|''> <config>...` honors `SHNG_TEST_GUEST=<guest>`: it configures and builds on the host as now, then runs each config's tests through `tools/linux-vm.sh "$SHNG_TEST_GUEST" <preset> <config>` instead of host ctest, and stops the guest at the end.

- [ ] **Step 1: Implement.** Matrix rows `linux-arm32-*` and `linux-rv64-*` get a `guest` field (`arm32-glibc`, `arm32-musl`, `rv64-glibc`, `rv64-musl`); the job installs `qemu-system-arm`/`qemu-system-misc`, `qemu-utils`, `qemu-efi-riscv64`, `xorriso`, `rsync`, restores the guest cache with `actions/cache` keyed by guest name and the checksum file contents, exports `SHNG_TEST_GUEST`, `SHNG_TEST_TIME_SCALE` (start with 4 for TCG rows; record the value in the job), and for arm32 rows `SHNG_TEST_REQUIRE_HARDWARE=1`. Upload the guest `serial.log` on failure. Raise the cross rows' timeout if one guest boot plus three link forms times two configs needs it, and record measured times.
- [ ] **Step 2: Verify locally** by running `tools/ci-preset.sh` with `SHNG_TEST_GUEST` for one arm32 and one rv64 preset; YAML parses; shellcheck clean.
- [ ] **Step 3: Commit** `ci: run the Linux ARM32 and RV64 tests in qemu-system guests`.

### Task 9: Record what changed in the spec

**Files:**
- Modify: `docs/superpowers/specs/2026-12-12-verification-and-ci-design.md`

- [ ] **Step 1:** Update "Order" and steps 2-4 for the three spec deviations above, the guests actually used (images, serials, qemu lines that worked), measured boot and test times per guest, the `SHNG_TEST_TIME_SCALE` values CI uses, and every test that newly fails on a real kernel (added to step 3's list with the guest it failed in).
- [ ] **Step 2: Commit** `docs: record the Linux guests and what they found`.

### After the tasks

- [ ] Hand over to the owner to push. Read the CI run: Linux arm32 and rv64 rows run in guests (no qemu-user in their logs), hardware tests run on arm32, FreeBSD riscv64/armv7 run ctest; list every red test for step 3.
