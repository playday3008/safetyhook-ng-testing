# safetyhook-ng Step 4 Implementation Plan (FreeBSD)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring every hook type and policy axis to FreeBSD on x64, x86 and ARM64.

**Architecture:**
- First, split the Linux-only POSIX code into a shared `posix/` half and a per-OS half, with no change in behaviour.
- Then add the FreeBSD OS layer:
  - a mapping walk over `kern.proc.vmmap`
  - `MAP_FIXED | MAP_EXCL`
  - memory policies: posix_mprotect, raw syscall with the carry-flag ABI, procfs mem
  - a signal-freeze backend: `kern.proc` thread snapshot, `thr_kill`, `_umtx_op`
- Finally add the build, VM and CI plumbing.

**Tech Stack:** As in step 1. FreeBSD runs as 15.1-RELEASE in a local qemu VM: KVM for amd64, TCG for aarch64. The compiler is the base clang with libc++, plus cmake, ninja, git and python3 from pkg.

**Spec:** `docs/superpowers/specs/2026-11-29-safetyhook-ng-step4-design.md`. Parent specs: `2026-11-28-safetyhook-ng-design.md`, `2026-11-29-safetyhook-ng-step2-design.md`, `2026-11-29-safetyhook-ng-step3-design.md`.

## Global Constraints

- Every step-1/2/3 global constraint applies:
  - C++23, `-fno-exceptions -fno-rtti` clean, no global constructors (`constinit`), all heap through the heap hook.
  - Allocate before freezing, free after. `M::prepare()` runs before freezing.
  - No heap use and no foreign (userspace) lock while any thread is frozen. Syscalls such as mmap, munmap, sysctl, open and read are allowed.
  - Every write to code is followed by an instruction-cache flush.
  - IPs are remapped only when `fn` succeeded.
  - No ARM64 register clobber beyond what the step-3 spec allows.
- Linux and Windows behaviour does not change. Every existing test passes unchanged, apart from moves and renames.
- Shared code lives under `src/os/posix/` and `src/policy/posix/` once, never copied between linux/ and freebsd/.
- ASCII only in code, comments, commits and docs. Conventional Commits. Never push.
- The VM image, its overlay and any keys live outside the repository, under `${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd/`.

## Review Focus

1. **The process gains or loses mappings during a vmmap walk** (ENOMEM from sysctl, or the walk's own scratch mmap). It must retry with a larger buffer and never read past `kve_structsize`-walked bytes. Covered in Task 2.
2. **The raw-syscall error path.** A failed mprotect, for example on an unmapped page, sets the carry flag and returns a positive errno. It must surface as `failed_to_protect` with that errno, never as success or as a negative value. Covered in Tasks 3 and 6.
3. **A thread that blocks the stop signal on FreeBSD,** and a thread created while a freeze runs. The policy must follow the blocked-before rule, and the new thread must be found by a later wave. Covered in Task 4.
4. **procfs not mounted.** `freebsd_procfs_mem` must fail cleanly with the open errno and never fall back to a protect+memcpy silently. Covered in Task 3.
5. **The refactor changing Linux behaviour:** the Linux threads repeat runs, the container suite and the qemu skips must stay exactly as before. Covered in Task 1.

---

### Task 1: Split the POSIX code into shared and Linux halves

**Files:**
- Move: `src/os/linux/elf.{cpp,hpp}` to `src/os/posix/`.
- Split `src/os/posix/maps.{cpp,hpp}`:
  - Shared, in `src/os/posix/regions.{cpp,hpp}`: `find` (merging, free gap), `highest_end`, `to_prot`.
  - Linux, in `src/os/linux/maps.{cpp,hpp}`: the /proc walk, `scan_sources`, `bti_guard`, `arm64_max_address`.
- Create `src/policy/posix/mprotect_core.hpp` (`protect_with`/`restore_with`/`write_with` templates, with the Linux BTI split behind a per-OS hook), `src/policy/posix/memory.cpp` (posix_mprotect), `src/policy/posix/mem_fd.{cpp,hpp}` (the pid-tagged descriptor cache from `linux_proc_self_mem`) and `src/policy/posix/signal_freeze.{cpp,hpp}` (the OS-neutral freeze).
- Reduce `src/policy/linux/memory.cpp` to `linux_raw_syscall` and `linux_proc_self_mem`.
- Reduce `src/policy/linux/signal_stop.cpp` to the Linux backend.
- Create `include/safetyhook-ng/policy/memory_posix.hpp` (posix_mprotect, moved out of memory_linux.hpp, which includes it).
- Modify: `include/safetyhook-ng/policy/memory.hpp` (include memory_posix.hpp on any POSIX OS), `cmake/sources-linux.cmake` (plus a new `cmake/sources-posix.cmake`), `cmake/exports.map` if a symbol moves, and the test files that include moved internal headers.

**Interfaces (produced, used by Tasks 2-6):**
- `namespace shng::detail::regions`:
  - `struct mapping { std::uintptr_t base, end; os::access prot; };`
  - `using mapping_fn = function_ref<bool(const mapping &)>;`
  - `auto for_each_mapping(mapping_fn fn) -> std::expected<void, error>;`, declared in `regions.hpp` and defined once per OS. It returns false to stop.
  - `auto find(std::uintptr_t) -> std::expected<os::region, error>;` and `auto highest_end() -> std::expected<std::uintptr_t, error>;`, defined in `regions.cpp` on top of `for_each_mapping`.

  The Linux `maps::find(address, sources)` overloads taking explicit `sources` stay available for the existing tests.
- `namespace shng::detail::freeze` (signal_freeze.hpp): a backend concept or struct of free functions the OS file provides:
  - `enumerate(fn(tid, blocked))`
  - `send(tid, sig) -> int errno`
  - `blocked(tid, sig) -> bool`
  - `wait(std::uint32_t *word, std::uint32_t value)`, `wake_all(std::uint32_t *word)`
  - `ip(ucontext_t &) -> std::uintptr_t &`
  - `listing_complete() -> bool`: Linux does the Threads: count check; FreeBSD returns true.

  The run function is `auto run(int offset, std::span<const threads::ip_map>, function_ref<std::expected<void, error>()>, const options &) -> std::expected<void, error>`. Names inside are the implementer's call, as long as one OS-neutral translation unit holds the state machine.
- `posix_mprotect` keeps its exact public contract and symbol names.

- [ ] Run the host presets linux-x64-clang, linux-x64-gcc, linux-x86-gcc, linux-x64-clang-shared and linux-x64-clang-module, Debug, full ctest, before the refactor and after. The pass counts must match exactly.
- [ ] `tools/arm64-container.sh linux-arm64-clang debug` passes with the same pass and skip counts as before (212, with 6 skips).
- [ ] `-R threads --repeat until-fail:5` passes on linux-x64-clang, and in the container on linux-arm64-clang.
- [ ] wine-x64 and wine-arm64 still build. clang-format and clang-tidy are clean.
- [ ] Commit (one or more) `refactor: share the POSIX memory, region and signal-freeze code`.

### Task 2: FreeBSD VM runner and OS layer

**Files:**
- Create:
  - `tools/freebsd-vm.sh`
  - `cmake/sources-freebsd.cmake`, `tests/freebsd.cmake`
  - `src/os/freebsd/os.cpp`, `src/os/freebsd/vmmap.cpp`
  - `include/safetyhook-ng/policy/memory_freebsd.hpp` (empty of policies until Task 3, but included), `include/safetyhook-ng/policy/threads_freebsd.hpp`
  - `tests/test_vmmap_freebsd.cpp`
- Modify:
  - `include/safetyhook-ng/config.hpp`, which admits `SHNG_OS_FREEBSD` with x86/x64/ARM64. The error message lists the supported OS set.
  - `CMakeLists.txt`: OS source-list selection, `Threads::Threads`, and a host-OS preset guard next to `SHNG_REQUIRE_PROCESSOR`.
  - `CMakePresets.json`: `freebsd-x64-clang` with Debug/Release build and test presets.
  - `tests/CMakeLists.txt`, `tests/test_os.cpp`, whose Linux-only cases gain FreeBSD counterparts where the behaviour is OS-specific.
  - `include/safetyhook-ng/policy/threads.hpp`, to include threads_freebsd.hpp.

**Details:**
- `tools/freebsd-vm.sh <arch> <preset> [debug|release] [ctest-args...]`, with arch `amd64` or `aarch64`. It is bash, set -euo pipefail, shellcheck clean and non-interactive. It:
  1. Downloads `FreeBSD-15.1-RELEASE-<amd64|arm64-aarch64>-BASIC-CLOUDINIT-ufs.qcow2.xz` and its `CHECKSUM.SHA256` from `https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/<amd64|aarch64>/Latest/` into the cache directory, verifies it and unpacks it once. The amd64 image is already downloaded and verified there; reuse it.
  2. Creates a qcow2 overlay, grown to 20 GiB, and an ed25519 key. It builds a cloud-init seed ISO, labelled `cidata`, with `xorriso` or `genisoimage`. The user-data installs pkg `cmake ninja git python3 rsync`, mounts procfs at /proc (with an fstab entry) and authorizes the key.
  3. Boots qemu in the background with a pidfile:
     - amd64: `-enable-kvm -cpu host -smp 4 -m 4G`
     - aarch64: `qemu-system-aarch64 -M virt -cpu max -smp 4 -m 4G -bios /usr/share/edk2/aarch64/QEMU_EFI.fd`, TCG
     - both: `-nic user,hostfwd=tcp:127.0.0.1:<port>-:22`, with port 2222 for amd64 and 2223 for aarch64

     It waits for ssh with a bounded timeout. If a VM is already running, it reuses it.
  4. rsyncs the checkout, excluding `build/` and `.git/`, to `~/src` in the VM. It runs `cmake --preset <preset>`, `cmake --build --preset <preset>-<config>` and `ctest --preset <preset>-<config> [args]`, and forwards ctest's exit code.
  5. `tools/freebsd-vm.sh <arch> --stop` shuts the VM down.
- vmmap walk:
  - `sysctl` mib `{CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, getpid()}`.
  - The size comes from a probe call, times 4/3 plus 16 KiB, rounded up to the page size. The buffer is `mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON)`.
  - On ENOMEM it unmaps, doubles the size and retries, up to 4 attempts, then fails with `errc::failed_to_query` and the errno.
  - Records are walked by `kve_structsize`, and the walk stops if a record's size is 0 or runs past the returned length.
  - It munmaps on every path.
- `os.cpp` follows the spec's "OS layer on FreeBSD" bullet, with exact values.
- Until Task 4, `threads::platform_default` on FreeBSD is `threads::none`, with a comment pointing at Task 4. Tests tagged `[threads]` are excluded from the FreeBSD ctest until then.

- [ ] Write `tests/test_vmmap_freebsd.cpp` first:
  - `find` on a fresh mmap reports its exact base, size and protection.
  - Two touching mappings with the same protection merge; with different protections they do not.
  - The gap after munmap reads free.
  - `highest_end` is at or above the stack.
  - The walk succeeds after 2000 extra mappings were added, which forces the ENOMEM retry. Check that by counting attempts through a test hook, or by asserting success with a mapping count above the first probe.
- [ ] `tools/freebsd-vm.sh amd64 freebsd-x64-clang debug` passes every test except `[threads]`.
- [ ] Linux host presets still pass (spot check: linux-x64-clang Debug).
- [ ] Commit `feat(freebsd): add the FreeBSD OS layer and VM test runner`.

### Task 3: FreeBSD memory policies

**Files:**
- Create: `src/policy/freebsd/memory.cpp`, `tests/test_memory_policy_freebsd.cpp`.
- Modify: `include/safetyhook-ng/policy/memory_freebsd.hpp`, `cmake/sources-freebsd.cmake`, `cmake/exports.map`.

**Interfaces (produced):**
- `struct shng::memory::freebsd_raw_syscall` and `struct shng::memory::freebsd_procfs_mem`, each with `SHNG_API static` `prepare()`, `protect(addr, size, os::access) -> std::expected<restore_token, error>`, `restore(const restore_token &)` and `write(addr, std::span<const std::uint8_t>) -> std::expected<void, error>`, and `static_assert(memory_policy<...>)`.
- Doc comments in the style of memory_linux.hpp, stating the carry-flag ABI and the procfs requirement.

**Details:** the per-arch traps, exactly as the spec's "Memory policies on FreeBSD" bullet gives them. This task implements x64 and x86; ARM64 is Task 6 and is a `#error` until then, guarded so FreeBSD ARM64 is not built before Task 6.

- [ ] Write the tests first:
  - Each policy changes the protection of an RX page to RW and back, with the restored protection read via `os::query`.
  - `write` patches an RX page and the patched code runs.
  - `freebsd_raw_syscall::protect` on an unmapped page fails with `failed_to_protect` and `ENOMEM`.
  - `freebsd_procfs_mem::write` succeeds on an RX page without changing its protection.
  - With a test-only path override pointing at a missing file, the procfs write fails with `failed_to_write` and `ENOENT` and leaves memory unchanged. If the override would need a public knob, use an internal header seam instead.
- [ ] The VM run of freebsd-x64-clang Debug passes (still excluding `[threads]`).
- [ ] Commit `feat(freebsd): add raw-syscall and procfs memory policies`.

### Task 4: FreeBSD signal freeze

**Files:**
- Create: `src/policy/freebsd/signal_stop.cpp`, `tests/test_threads_freebsd.cpp`.
- Modify: `include/safetyhook-ng/policy/threads_freebsd.hpp`, `cmake/sources-freebsd.cmake`, `tests/freebsd.cmake`, `cmake/exports.map`.
- Share test helpers with test_threads_linux.cpp rather than copying them; moving them to `tests/support/` is fine.

**Interfaces (produced):**
- `template<int Offset = 0> struct shng::threads::freebsd_signal_stop`, with the same `run_frozen<M>` shape as `linux_signal_stop`, calling `detail::freebsd_signal_stop_run` (SHNG_API).
- `threads::platform_default = freebsd_signal_stop<>` on FreeBSD. Remove the Task 2 `none` placeholder and the `[threads]` ctest exclusion.

**Details:** the backend exactly as the spec's thread-policy bullet gives it. The snapshot buffer is mmap'd before the first signal is sent, sized from a probe plus headroom for `k_max_threads`. A rescan that needs more space may munmap and mmap again; both are syscalls. Check libthr's `pthread_create` signal handling in the FreeBSD source (lib/libthr/thread/thr_create.c) and write the doc comment's residual-risk text to match what it does.

- [ ] Port the Linux thread tests that are not Linux-specific (no /proc, no qemu cases):
  - Spinning workers inside a hooked function, with install and uninstall 100 times.
  - An IP inside the stolen bytes is remapped to the trampoline.
  - A worker that blocks the stop signal is left behind after the grace, and the install still succeeds.
  - A worker creating threads in a loop during the freeze.
  - A timeout with `freeze_timeout_ms` small and a thread that cannot reach the handler. Use a thread that blocks the signal and sleeps, with the blocked-before rule disabled through an internal seam, or the closest real case.
  - Concurrent installers serialised by the freeze lock.
  - A forked child installing a hook.
- [ ] Run `tools/freebsd-vm.sh amd64 freebsd-x64-clang debug` with the full suite, then `-R threads --repeat until-fail:5`.
- [ ] Commit `feat(freebsd): freeze threads with a signal on FreeBSD`.

### Task 5: GOT, x86, shared and module builds on FreeBSD

**Files:**
- Modify:
  - `tests/freebsd.cmake`, which adds the GOT test libraries and the full-RELRO executable. Share them with linux.cmake by moving the common part to `tests/posix.cmake`.
  - `src/os/posix/elf.cpp`, only if FreeBSD needs a shim.
  - `CMakePresets.json`: `freebsd-x86-clang` (`-m32` compile and link flags, `CMAKE_SYSTEM_PROCESSOR=i386`), `freebsd-x64-clang-shared`, `freebsd-x64-clang-module`.
  - `tests/consumer/noexcept_consumer.cpp` and `module_consumer.cpp`, which instantiate the FreeBSD policies under `SHNG_OS_FREEBSD`.
  - `module/safetyhook-ng.cppm`, which exports the FreeBSD policies.
  - `cmake/exports.map`.
- Capstone must build for `-m32` too, so pass the flags through the preset's toolchain variables.

- [ ] The GOT tests pass on FreeBSD (lazy, BIND_NOW, the private dependency, full RELRO).
- [ ] The VM passes freebsd-x86-clang Debug, freebsd-x64-clang-shared Debug and freebsd-x64-clang-module Debug, each a full ctest. freebsd-x64-clang Release passes too.
- [ ] Commit `feat(freebsd): cover GOT hooks, i386 and the shared and module builds`.

### Task 6: FreeBSD ARM64

**Files:**
- Modify: `src/policy/freebsd/memory.cpp` (`svc #0` trap, x8 = 74, carry from `=@cccs`), `src/policy/freebsd/signal_stop.cpp` (`mc_gpregs.gp_elr`), `src/os/freebsd/os.cpp` (ARM64 max_address), `CMakePresets.json` (`freebsd-arm64-clang`), and `tools/freebsd-vm.sh` if the aarch64 boot needs adjustments.

- [ ] `tools/freebsd-vm.sh aarch64 freebsd-arm64-clang debug` passes in full. This is slow under TCG; run focused subsets while iterating and the full suite once at the end.
- [ ] Commit `feat(freebsd): support ARM64 on FreeBSD`.

### Task 7: CI and documentation

**Files:**
- Modify: `.github/workflows/build.yml` and the parent design doc's platform table (FreeBSD built-ins in the policy-axes table).
- Modify: README, only if one already exists and lists the supported platforms.

**Details:**
- One job `freebsd` uses `vmactions/freebsd-vm` pinned to a release tag, with a matrix of `{release: 14.5, arch: amd64}`, `{release: 15.1, arch: amd64}` and `{release: 15.1, arch: aarch64}`.
- It runs prepare `pkg install -y cmake ninja git python3` and mounts procfs.
- amd64 runs the x64 Debug and Release, x86, shared and module presets; aarch64 runs the arm64 Debug preset.

- [ ] Validate the workflow YAML locally with `python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))'`, plus actionlint if installed.
- [ ] Commit `ci: build and test on FreeBSD`.
