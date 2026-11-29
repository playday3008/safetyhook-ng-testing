# safetyhook-ng step 4 design: FreeBSD

Build-order step 4 from `2026-11-28-safetyhook-ng-design.md`. It adds FreeBSD as a third operating system for every architecture the library already supports (x86, x64, ARM64), with every hook type and every policy axis that steps 1-3 shipped for Linux. The architecture code (decoder, relocators, mid stubs, inline and mid engines) is already OS-neutral apart from the thread context, so the work is the OS layer, the memory and thread policies, and the build and test plumbing.

## Goals

- `SHNG_OS_FREEBSD` is supported on x64 (amd64), x86 (i386, both native and as a 32-bit process on amd64) and ARM64 (aarch64).
- Supported releases are FreeBSD 14.4 and later, including 15.x. Locally 15.1-RELEASE is tested; CI also runs 14.5. The libc is FreeBSD libc with libthr.
- The following work on FreeBSD:
  - inline_hook, mid_hook, vmt_hook, batch, easy
  - pointer, GOT and call-site hooks (ELF, so `got_hook` applies)
  - the policies below, plus every arch-neutral policy (`threads::none`, `alloc::nearby`, `pool`, `user`, every patch form, the observers)
- Code shared between Linux and FreeBSD lives under `posix/` once, not copied:
  - ELF module and GOT code
  - the region scan built on top of a per-OS mapping walk
  - the mprotect-based memory policy core
  - the OS-neutral half of the signal freeze
- Tests run natively in a local FreeBSD VM (KVM) and in CI.

## Non-goals

- Other BSDs (parent spec non-goal), and FreeBSD before 14.4.
- ARM32, RV64 and breakpoints on FreeBSD, which come with their own build steps.
- Linux binary compatibility (linuxulator) and capsicum capability mode. In capability mode `sysctl` and `open` of procfs are refused; the library reports the error and does not try to work around it.
- The AArch64 BTI guard on FreeBSD. The shared AArch64 engine already keeps a landing pad at a guarded entry, which works on every OS. Whether `mprotect` on FreeBSD keeps the guard of a page is not checked in this step; it is recorded as a known limitation (inference: FreeBSD's arm64 BTI support is recent and its user ABI differs from Linux's PROT_BTI).
- GCC on FreeBSD. The base system compiler is clang with libc++, which is what FreeBSD ports and users build with. A GCC preset can be added later.

## Decisions (controller calls under the standing goal; recorded for the user)

- **Layout.**
  - `src/os/posix/` keeps what both ELF OSes share:
    - `elf.cpp`/`elf.hpp`, moved from `src/os/linux/`.
    - `maps.cpp`, split. The region logic on top of a mapping walk is shared: `find`, merging touching mappings with the same protection, the free gap around an address, and `highest_end`. Only the walk itself, `for_each_mapping(fn)`, is per OS.
  - `src/os/linux/` keeps the /proc/self/maps walk, the smaps BTI reader and `os.cpp`.
  - `src/os/freebsd/` gets `os.cpp` and `vmmap.cpp`, the walk over `kern.proc.vmmap`.
  - `src/policy/posix/` gets the protect/restore/write core (`protect_with`, `restore_with`, `write_with`, templated on the mprotect function, as now) and the OS-neutral signal freeze.
  - `src/policy/linux/` and `src/policy/freebsd/` keep only the OS-specific parts.
  - Public headers: `policy/memory_posix.hpp` (posix_mprotect), `policy/memory_linux.hpp`, `policy/memory_freebsd.hpp`, `policy/threads_linux.hpp`, `policy/threads_freebsd.hpp`.
  - Behaviour on Linux and Windows does not change. Every existing test stays green unchanged, except where a test file only moves or is renamed.
- **Mapping walk on FreeBSD.**
  - FreeBSD has no /proc/self/maps unless procfs is mounted, and not by default. The walk reads `sysctl {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid}`, which returns packed `struct kinfo_vmentry` records. Each record is walked by its `kve_structsize`, and its protection comes from `kve_protection` (`KVME_PROT_READ`/`WRITE`/`EXEC`).
  - The records do not fit a stack buffer: one is a few hundred bytes packed, and a process has hundreds of mappings. Each walk therefore takes a scratch buffer from `mmap` and returns it with `munmap`.
  - The buffer is sized from a first sysctl call with no output buffer, plus headroom. If the kernel reports ENOMEM because mappings were added in between, the walk retries a bounded number of times with a larger buffer.
  - mmap, munmap and sysctl are plain system calls, take no userspace lock, and do not touch the library heap. So the walk is safe while threads are frozen, which keeps the "no heap and no foreign locks while frozen" rule. The scratch mapping itself shows up in the listing, and the kernel may place it in a range the caller just freed, so the walk trims its own buffer out of the records it reports.
  - The libc `sysctl` wrapper only intercepts `CTL_USER`, so for `CTL_KERN` it is the system call. Calling `__sysctl` directly is the builder's call.
- **OS layer on FreeBSD (`src/os/freebsd/os.cpp`).**
  - `page_size` comes from `sysconf(_SC_PAGESIZE)`, and `allocation_granularity` equals the page size. `min_address` is 0x10000, as on Linux; `security.bsd.map_at_zero` is 0 by default.
  - `max_address`:
    - x64: `(1 << 47) - page`. The kernel never maps above 47 bits without LA57 and an explicit hint, and the library passes none.
    - x86: `0xFFC00000 - page`. A native i386 kernel's user limit is 0xFFC00000, and a 32-bit process on amd64 has a higher one, so the lower value is safe for both.
    - ARM64: `(1 << 48) - page`.
  - `allocate_at` uses `MAP_FIXED | MAP_EXCL`. It refuses an occupied range instead of replacing it, as `MAP_FIXED_NOREPLACE` does on Linux. The error maps to `errc::no_memory_in_range`.
  - `query` is the shared `find` over the vmmap walk. `flush_icache` is `__builtin___clear_cache`.
- **Memory policies on FreeBSD.**
  - `memory::posix_mprotect` is the default, the same policy as on Linux.
  - `memory::freebsd_raw_syscall` issues mprotect (`SYS_mprotect`, 74) through an inline trap, so an interposed `mprotect` or `syscall()` never sees it. FreeBSD reports a failed call with the carry flag set and a positive errno in the result register, not a -errno return. Per architecture:
    - x64: `syscall`, rax = 74, arguments in rdi/rsi/rdx. The kernel returns a second value in rdx, and its sysret path zeroes r8, r9 and r10, so rdx is an in/out operand and rcx, r8, r9, r10 and r11 are clobbered.
    - x86: `int $0x80`, eax = 74, the three arguments pushed on the stack above a dummy return-address word, as the libc stub leaves them.
    - ARM64: `svc #0`, x8 = 74, arguments in x0-x2.

    The carry flag is read with a flag-output asm operand. Any other architecture is a `#error`.
  - `memory::freebsd_procfs_mem` protects through posix_mprotect, but writes with `pwrite` to `/proc/curproc/mem`, which ignores page protection (the kernel's `proc_rwmem`, as debuggers use). It needs procfs mounted at `/proc`. Without it, prepare() leaves the descriptor unopened and write() fails with `errc::failed_to_write` and the open errno. Descriptor handling (owning pid, reopen after fork) is the same as `linux_proc_self_mem`, and that logic is shared.
- **Thread policy on FreeBSD: `threads::freebsd_signal_stop<Offset>`, the default.**
  - The OS-neutral part of `linux_signal_stop` moves to `src/policy/posix/` behind a small per-OS backend. That part covers:
    - the slot table and states, and the handler protocol
    - picking a free real-time signal in [SIGRTMIN + Offset, SIGRTMAX] whose disposition is SIG_DFL
    - waves of signalling until a pass finds no new thread
    - the blocked-before rule and its grace
    - the deadline, the apply/release sequence, and restoring the old action with SIG_IGN discarding any undelivered instance

    `linux_signal_stop`'s documented behaviour is unchanged.
  - The FreeBSD backend has five parts:
    - **Enumerate.** One `sysctl {CTL_KERN, KERN_PROC, KERN_PROC_PID | KERN_PROC_INC_THREAD, pid}` snapshot gives a `kinfo_proc` per thread, with `ki_tid` and `ki_sigmask`, that thread's blocked mask. The buffer comes from mmap as in the vmmap walk. A snapshot is taken under the process lock, so unlike the /proc/self/task listing it cannot miss a live thread, and no count cross-check is needed. Waves still repeat until a pass finds no new thread, because unparked threads can create threads.
    - **Send:** `sigqueue(tid, sig | __SIGQUEUE_TID, value)`, which queues a SI_QUEUE signal carrying `si_value` and `si_pid` to one thread of the calling process (sys/kern/kern_sig.c `sys_sigqueue`, checked in releng/14.4). The shared handler protocol decodes the generation and slot from that value, so plain `thr_kill`, which carries no value, does not fit. ESRCH means the thread exited, and it is skipped.
    - **Blocked:** the signal is in `ki_sigmask`. It is sampled at discovery and on every poll by a fresh snapshot, as Linux re-reads the status file.
    - **Park and wake:** `_umtx_op` with `UMTX_OP_WAIT_UINT_PRIVATE` and `UMTX_OP_WAKE_PRIVATE`, in place of futex.
    - **Remap:** `uc_mcontext.mc_rip` (x64), `mc_eip` (x86), `mc_gpregs.gp_elr` (ARM64).
  - The limits and failures are the same as Linux: 4096 threads, `o.freeze_timeout_ms`, `errc::thread_freeze_failed`, and holding the freeze lock throughout. The doc comment states the FreeBSD residual risks in the Linux comment's terms: a thread blocking the signal past the grace, and threads that block every signal. libthr's `pthread_create` does not block every signal around thread creation the way glibc's does (inference, to be confirmed by the builder and the comment written to match). The grace stays, since the rule is OS-neutral.
  - `threads::platform_default` is `freebsd_signal_stop<>` on FreeBSD.
- **ELF and GOT.**
  - FreeBSD's rtld does not relocate `d_ptr` values in the in-memory `_DYNAMIC`, while glibc does. The existing `dyn_address` handling already accepts both, and the FreeBSD GOT tests confirm it.
  - `dl_iterate_phdr`, `<link.h>` and `ElfW` are available on FreeBSD; where a name differs, a small shim goes in `elf.cpp`.
  - `dlsym` is in libc, so `CMAKE_DL_LIBS` is empty and linking it stays harmless.
- **The library's own pid comes from the kernel, not libc's `getpid`.** A static build of the library resolves `getpid` through the executable's GOT, so a user's GOT hook on `getpid` would feed the library a false pid: the sysctl mibs above would describe another process, and the shared freeze handler would ignore its own signals and time out. Every place that needs the pid (the vmmap walk, the thread snapshot, the signal freeze on both OSes, and the procfs/proc-mem descriptor cache) uses `posix::self_pid()`, which is `syscall(SYS_getpid)`. This changes Linux behaviour only for a process that hooks `getpid`, where it fixes the freeze. `syscall()` itself is still a libc import, as it already is on the Linux freeze path.
- **Build.**
  - `config.hpp` admits `SHNG_OS_FREEBSD` with x86, x64 and ARM64.
  - `cmake/sources-freebsd.cmake` and `tests/freebsd.cmake` sit beside the Linux ones, with shared POSIX lists factored out. The library links `Threads::Threads` (libthr).
  - Presets run on a FreeBSD host:
    - `freebsd-x64-clang`, `freebsd-x86-clang` (`-m32`, lib32 from the base system), `freebsd-arm64-clang`
    - `freebsd-x64-clang-shared` and `freebsd-x64-clang-module`

    Each is guarded by `SHNG_REQUIRE_PROCESSOR` and a host-OS check, as the linux-arm64 presets are.
  - The export map (`cmake/exports.map`) and the noexcept/module consumers cover the FreeBSD policies.
- **Local test VM.**
  - `tools/freebsd-vm.sh` downloads an official FreeBSD VM image once, `FreeBSD-15.1-RELEASE-<arch>-BASIC-CLOUDINIT-ufs.qcow2.xz` (checked against the release CHECKSUM.SHA256). It is kept under the user cache directory and never committed.
  - The script boots the image with `qemu-system-x86_64 -enable-kvm` and user-mode networking with an ssh port forward. It provisions an ssh key and the packages: cmake, ninja, git, python3, and the 32-bit lib32 runtime if the image lacks it. The provisioning goes through a cloud-init seed ISO made with `xorriso`/`genisoimage`.
  - It then syncs the checkout into the VM and runs `cmake --preset`, the build and `ctest` for a named preset. It is non-interactive and idempotent; it reuses a running VM and a provisioned disk overlay.
  - ARM64 uses the same script with `qemu-system-aarch64` (TCG, `QEMU_EFI.fd`) and the aarch64 image. It is slow, so the full suite runs once per task touching ARM64 code, and focused subsets run otherwise.
  - The VM runs as the user, not root, and the image and overlay live outside the repository.
- **CI.** One job uses `vmactions/freebsd-vm`, with x64 (14.5 and 15.1) and aarch64 (15.1) in a matrix. It configures, builds and tests the freebsd presets (x64 also runs x86, shared and module). As with the earlier CI jobs, it first runs when the user pushes.

## Verification

- Local FreeBSD VM: `freebsd-x64-clang`, Debug and Release, full ctest; `freebsd-x86-clang` and `freebsd-x64-clang-shared`/`-module`, Debug, full ctest; `-R threads --repeat until-fail:5` on x64.
- ARM64 VM: `freebsd-arm64-clang` Debug full ctest once at the end; focused subsets while iterating.
- The new FreeBSD tests:
  - os query and allocation (including `MAP_EXCL` refusal)
  - the vmmap walk (merging, free gaps, mappings added during a walk)
  - the three memory policies, with `freebsd_procfs_mem` skipped with a message when procfs is not mounted; the VM mounts it, so the test runs there
  - the thread freeze ported from `test_threads_linux.cpp`: spinning threads, an IP inside the stolen bytes remapped, a thread that blocks the signal, timeouts, concurrent installs, and a fork child
  - GOT hooks, with the same test libraries as Linux, lazy and full RELRO
- The full step-1/2/3 matrix stays green: host linux-x64/x86 presets, the ARM64 container, and wine-x64/x86/arm64 builds.
- clang-format, clang-tidy, the stub check and the export check are clean.
