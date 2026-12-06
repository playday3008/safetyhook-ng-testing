# safetyhook-ng design

Naming:
- The project and CMake target are `safetyhook-ng`, with the alias `safetyhook-ng::safetyhook-ng`.
- Headers live under `<safetyhook-ng/...>`.
- The C++ namespace is `shng::` and macros use the `SHNG_` prefix (for example `SHNG_API`).
- These names are distinct from upstream, so both can coexist in one process during a migration.
- The local directory is still `SafetyHook++` and may be renamed by the user.

## Context

cursey/safetyhook (BSL-1.0, ~3k lines, pinned by PatchFix at f44cc07) supports only x86/x64 on Windows and Linux. It uses Zydis and hard-codes one way of doing each OS operation. The gaps show up in `../AC.Rogue.PatchFix`:

- `cmake/patches/safetyhook-nt-protect.patch` forks upstream to route `VirtualProtect` through `NtProtectVirtualMemory`, because protection through kernel32 fails for some users.
- `core/include/core/mem/protect.hpp` (`mem::protect::Method`) and `core/include/core/mem/trampoline_pool.hpp` exist only to work around upstream's fixed protection method and its rel32-reach allocator.
- In upstream `src/os.linux.cpp`, `trap_threads` only changes page protection and `fix_ip` is empty, so Linux has no thread safety. `max_address` is hard-coded to 47 bits.

safetyhook-ng is a clean MIT rewrite: a standalone public library for multiple OSes and architectures, with every OS-facing choice pluggable. PatchFix moves onto it later as one consumer. PatchFix-specific code (patch registry, SEH guard, hook context) stays in PatchFix.

## Goals

- A clean native API with **no upstream compatibility constraint**. The user prefers manual migration over trading off code quality. See "Upstream API decision".
- Platforms:
  - Windows: x86, x64, ARM64.
  - Linux (glibc and musl) and FreeBSD: x86, x64, ARM64, ARM32 (A32 and Thumb-2), RV64.
- Hook types: inline, mid, VMT, IAT/EAT (PE), GOT/PLT (ELF), call-site and pointer-slot, breakpoint (software and hardware; see the policy table for support per OS and architecture).
- Pluggable policies: memory protection and write method, thread safety, trampoline allocation, patch and jump form, event observer.
- Build forms: static library, shared library (export macro), C++ module. No amalgamation.

## Non-goals

- Remote (cross-process) hooking. The memory interface leaves room for it, nothing more.
- Android, macOS, other BSDs, kernel mode.
- Mixing instruction sets within one process: ARM64EC/ARM64X, and x64 emulated on ARM64.
- Linking with no CRT at all in v1.
- An upstream compat header in v1. One may be added later, limited to aliases, the easy API, Context aliases and an opt-in `call<>`.

## Anti-goals (each counts as a failure even if the code works)

- Requiring exceptions or RTTI. The library must build with `-fno-exceptions -fno-rtti` (and the MSVC equivalents); CI enforces this.
- A heavy binary. Only the target architecture's decoder tables are linked.
- Needless CRT/libc dependence: no global constructors (`constinit` only), and all heap use goes through a replaceable allocator hook.
- Allocating std types (`vector`, `shared_ptr`, `function`, `mutex`) in public signatures or exported class layouts. Vocabulary types that don't allocate (`std::expected`, `std::span`, `std::string_view`) are fine.

## Constraints

- C++23. Compilers: Clang/clang-cl, GCC and MSVC cl.exe. The user may drop MSVC or GCC if a major reason appears.
- Testing: native x86/x64, qemu-user for Linux arm/arm64/rv64 (ARM32 in armv7 containers, glibc and musl), GitHub runners for Windows ARM64, vmactions for FreeBSD (ARM32 as a 32-bit process in the aarch64 guest).
- MIT license. No code is copied from upstream: behavior is reimplemented and tests are rewritten.
- Style and structure follow PatchFix:
  - Copy and adapt `.clang-format`, `.clang-tidy`, `.clangd` and `.editorconfig`. Add `capstone` to the external-library include category.
  - `#pragma once`, trailing return types, right-aligned pointers.
  - Doxygen comments on public API.
  - Conventional Commits.
  - CMake presets, FetchContent deps in `cmake/deps/`, Catch2 tests.

## Upstream API decision

A read-only workflow audited upstream f44cc07 and PatchFix: 5 lenses, a skeptic per claim, 14 of 91 claims survived. Options:

- **A**: strict compatibility.
- **B**: native API plus a thin compat header.
- **C**: no compatibility.

**Picked C.**

Strict compatibility would cost:
1. **The `call<RetT>(Args...)` family** (inline_hook.hpp:217-338; same on VmHook). It deduces the callee's signature from the call-site argument types. A faithful copy holds the per-hook `recursive_mutex` across the original call, which serializes callers and can deadlock on re-entry. It returns `RetT()` silently during unhook.
2. **Error structs** (inline_hook.hpp:26-113; mid_hook.hpp:28-60): a tag plus a union, and one type per hook class.
3. **Allocator surface**: `shared_ptr` overloads, `allocate_near(const std::vector&)`, and `trampoline()` returning `const Allocation&`.
4. **Upstream-shaped `os.hpp`**: `vm_free` without a size (POSIX would need a global size table), raw per-OS protection values, and `trap_threads`/`fix_ip` as public API.
5. **Concrete class names**, which forced the earlier policy-template plus runtime-table hybrid.

Option B keeps the core clean but needs about 7 wrapper classes, lossy error mapping and a compat CI job, all for third parties that don't exist yet.

Migration under C: PatchFix needs about 115 lines changed in 7 files under core/ and tests/, and games/ needs zero.

**Kept by choice, on their own merits:**
- x86 Context register names and the `.f32[N]` Xmm union. PatchFix games use these 34 times.
- The x86 mid-hook resume contract: `rsp` reads the entry rsp, and resume does `rsp = trampoline_rsp; ret` with `rip` in that slot. Five PatchFix game sites depend on it, and breaking it compiles cleanly but fails at runtime.
- Move-only RAII hooks with an empty state.
- `std::expected` results.
- The upstream naming is not kept. See Naming at the top.

**Upstream bugs not to repeat.** The audit verified these against the cited lines:
- The free path allocates (allocator.cpp:155).
- `~MidHook` frees the stub before unpatching (mid_hook.hpp:120, :157-160).
- Linux `mmap` uses the address only as a hint, and nothing checks reach (os.linux.cpp:18, :32).
- Windows traps are never removed (os.windows.cpp:253-264, :282-283).
- RWX everywhere.
- The E9 error is discarded (inline_hook.cpp:218-222).
- Allocator alignment is 2 bytes (allocator.cpp:89).
- Storing a member-function pointer overruns (vmt_hook.hpp:169).
- The Linux x64 stub clobbers the SysV red zone.
- Linux restores to `PROT_NONE` (os.linux.cpp:191-195).

Correction to an earlier claim: upstream's Windows trap is NX-flip plus VEH. It does not use `PAGE_GUARD`.

## Approaches (decided)

**Decoder.** Considered:
- Capstone for all architectures.
- Zydis for x86 plus Capstone for the rest.
- Hand-written decoders.

Picked **Capstone for all architectures, behind an internal decoder interface**. The split was rejected because it means two dependencies from day one. Hand-written decoders were rejected because of the x86 length decoder and the Thumb-2 risk. Version: a pinned Capstone 6.x commit. 6.0.0-Alpha11 (2026-09-21) is the latest, and 5.0.9 is the stable line. 6 was picked because it reworks ARM64 (now AArch64), and the interface keeps the API churn in one place.

**Policies.** Considered:
- Function-pointer tables.
- Policy templates.
- Virtual interfaces.
- A hybrid of templates with runtime tables.

The user prefers policy templates for zero overhead. With compatibility dropped, the hybrid has no reason to exist, so the pick is **fully static policy packs**: `inline_hook<Sig, Policies = default_policies>`, and the same pattern for mid, VMT and the other hooks. Runtime fallbacks, such as ntdll then kernel32, live inside a policy's implementation. Per-hook `Options` carry data (reach, start disabled, allocator handle), not dispatch. Hooks with different packs are different types, which is accepted. A non-template engine underneath handles shared work and is what the shared library exports.

**Build order.** Each step ships and is tested before the next, and later steps get their own design pass.
1. Core plus x86/x64 on Windows and Linux: inline, mid and VMT hooks with every policy axis.
2. Hooks that work the same on every architecture: IAT/EAT, GOT/PLT, call-site, pointer-slot.
3. ARM64 on Windows and Linux.
4. FreeBSD backend.
5. RV64.
6. ARM32 (A32 and Thumb-2). It comes after RV64 because it is the riskiest relocator.
7. Breakpoint hooks: software first, then hardware, for each OS and architecture.

## Design

### Layout

```
include/safetyhook-ng.hpp                    umbrella
include/safetyhook-ng/                       inline_hook, mid_hook, vmt_hook, easy, context, error, os, options
include/safetyhook-ng/policy/                protect, threads, alloc, patch, observer, default_policies
include/safetyhook-ng/arch/<arch>/context.hpp per-arch Context
src/engine/                                  non-template hook engines (exported in shared builds)
src/decode/                                  internal decoder interface + capstone backend
src/arch/x86/                                relocator, jump emitters, stubs/*.S + generated *.inc
src/os/{windows,posix,linux,freebsd}/        OS backends (posix = shared bits)
module/                                      safetyhook-ng.cppm, module name `shng`
tools/                                       stub generator
tests/                                       Catch2
cmake/deps/                                  capstone.cmake, catch2.cmake
cmake/toolchains/                            msvc-wine clang-cl (from PatchFix); cross/qemu toolchains later
```

### Native API shape

- `inline_hook<Sig, Policies>` exposes a typed `original()` that returns `Sig*`. There is no deduced `call<>`, and no mutex on the call path. Disable and unhook are made safe by the threads policy, not by locking calls.
- Errors: one architecture-neutral `enum class` code, plus a flat error struct with every field valid. It records each patch-form attempt and comes with `to_string`.
- `os.hpp`:
  - `vm_free` takes a size.
  - Protection is a portable bitmask, and each region gets a restore token.
  - Region queries return a consistent base and size.
  - Thread contexts are typed per architecture.
  - Callbacks are `function_ref` or templates.
  - Thread freezing and IP fixup are internals of the threads policy.
- Mid-hook callbacks: `void (*)(Context &)`, `void (*)(Context &, void *user)`, and a bound callable stored without `std::function`, in an allocator-backed small holder.
- Batch install: one thread freeze covers many hooks (for example `shng::batch`).
- Shared-library builds:
  - Export only the non-template engine, with layouts free of std types.
  - Hidden visibility by default.
  - Choose dllexport or visibility attributes by target platform, not by compiler (MinGW).
- C++ module: exports native names only. Macros live in a plain header, with no dual include/import headers.

### Policy axes (step 1 built-ins)

| Axis | Built-ins in step 1 | Later |
|---|---|---|
| protect / write | **Windows:** `virtual_protect`; `nt_protect` (NtProtectVirtualMemory through the ntdll export); a fallback chain (nt, then kernel32); writes by protect+memcpy, `WriteProcessMemory` or `NtWriteVirtualMemory`. **Linux:** `mprotect` (libc); `raw_syscall`; writes by protect+memcpy or `/proc/self/mem` (which ignores page protection). **FreeBSD:** `posix_mprotect` (the default); `freebsd_raw_syscall`; `freebsd_procfs_mem` (writes through `/proc/curproc/mem`, which needs procfs mounted at `/proc`). | direct Windows syscalls |
| threads | `none`. **Windows:** `trap` (NX-flip plus VEH, with traps removed after use; this is the default); `suspend_all` (enumerate threads with Toolhelp32 or NtGetNextThread, suspend them, move any IP inside the patched bytes into the trampoline, resume). **Linux:** `signal_stop` (the default; enumerate `/proc/self/task`, `tgkill` with a configurable RT signal, park threads in the handler, fix IP in the `ucontext`, release). **FreeBSD:** `freebsd_signal_stop` (the default; enumerate with `kern.proc`, signal with a thread-directed `sigqueue` (`__SIGQUEUE_TID`), park threads in the handler, fix IP in the `ucontext`, release). | - |
| alloc | `near` (an `mmap` or `VirtualAlloc` scan for free memory within branch reach, with the reach checked); `pool` (a block reserved near a module, which replaces PatchFix's trampoline_pool); `user` (a span supplied by the caller). | |
| patch / jump form | **x86:** rel32 `E9` preferred, absolute `FF 25` as fallback, `hot_patch` (`EB F9` with 5 bytes before the entry). Every allocation and stub tracks a separate write address and execute address from the start, so W^X can be added later without rework. RWX is the only mode implemented for now. **RV64:** rel32 is `AUIPC`+`JALR x0` through t1 (or `options::scratch_register`), and `JAL x0` for a mid hook without one; `abs_indirect` is `AUIPC`+`LD`+`JALR` with an 8-aligned literal; there is no hot patch. **ARM32:** rel32 is `B` (A32, +/-32 MiB) or `B.W` (T32, +/-16 MiB), and `abs_indirect` is `LDR pc, [pc, #-4]`+literal (A32, 8 bytes) or `LDR.W pc, [pc, #0]`+literal (T32, 8 bytes at a 4-aligned target, 10 with a leading `NOP` at a 2-mod-4 target); both are clobber-free, so `prefer_rel32` is `{rel32, abs_indirect}` as on x64, and there is no hot patch. | W^X dual mapping (memfd); per-architecture forms |
| observer | `on_patch(addr, original, replacement, kind)` and `on_unpatch(...)`, no-op by default. PatchFix's patch registry plugs in here. | |
| breakpoint (`breakpoint_hook<Policies>`, `breakpoint_kind`) | Uses the memory, threads, alloc and observer axes; the patch axis does not apply (a software breakpoint writes one trap instruction, a hardware one writes no code). **Software:** Linux and FreeBSD on x86, x64, ARM64, ARM32 (A32 and Thumb) and RV64; Windows on x86 and x64 (Windows ARM64 is built, not run). One process-wide trap handler (`SIGTRAP`, plus `SIGILL` on ARM32; a vectored exception handler on Windows), at most 256 breakpoint hooks per process. **Hardware:** Linux 5.13 or later on x86, x64, ARM64 and ARM32 through `perf_event_open` execute breakpoints, when the kernel and `perf_event_paranoid` allow it; Windows x86 and x64 through DR0-DR3. Not available on RV64, FreeBSD or Windows ARM64, and `errc::not_supported` wherever the system refuses. | |

### Branch reach and jump forms per architecture

The patch/jump-form policy and the `near`/`pool` allocators are designed around this table from step 1. x86 and ARM32 are the architectures with an absolute jump that clobbers no register.

| Arch | Short form (no clobber) | Long forms | Clobber issue |
|---|---|---|---|
| x86/x64 | `E9` rel32, +/-2 GB, 5 bytes | `FF 25` absolute (x64), 14 bytes | None |
| ARM64 | `B` imm26, +/-128 MB, 4 bytes | `ADRP x16`+`BR x16`, +/-4 GB, 8-12 bytes; `LDR x16, lit`+`BR x16`+`.quad`, any address, 16 bytes | Long forms clobber `x16`/`x17`. That is safe at a function entry, because AAPCS64 lets veneers clobber IP0/IP1. It is **unsafe for mid-hooks**, where compilers may hold live values in them. |
| ARM32 A32 | `B`, +/-32 MiB, 4 bytes | `LDR pc, [pc, #-4]`+literal, absolute, 8 bytes | None (pc is a GPR). Bit 0 of the destination sets the interworking mode. |
| ARM32 T32 | `B.W`, +/-16 MiB, 4 bytes | `LDR.W pc, [pc, #0]`+literal, absolute, 8 bytes at a 4-aligned target, 10 with a leading 2-byte NOP at a 2-mod-4 target | None. The literal must be 4-aligned, and bit 0 of the destination sets the interworking mode. |
| RV64 | `JAL x0`, +/-1 MB, 4 bytes (`C.J` +/-2 KB, 2 bytes) | `AUIPC t`+`JALR x0, t`, +/-2 GB, 8 bytes; `AUIPC`+`LD`+`JALR`, absolute | Long forms clobber scratch registers. At a function entry the patch clobbers t1, dead there under the psABI's call-clobber rules; the jump back to the target (and far branches in relocated code) may use the first of t1, t3..t6 that no stolen instruction references, or `options::scratch_register` when set. Elsewhere (mid-hooks, inline hooks off an entry) both use only the register `options::scratch_register` names as dead. |

Consequences:
- **Near allocation is critical on ARM64 and RV64.** ARM32 reach is shorter (+/-32 MiB A32, +/-16 MiB T32), but the absolute form clobbers nothing, so a far target costs bytes at the patch, not correctness. `pool` reserves trampoline and stub memory within short-form reach of each module, and `near` searches within +/-128 MB (ARM64) or +/-1 MB (RV64 mid-hooks without a scratch register; RV64 inline hooks reach +/-2 GB, the patch through t1 and the jump back through the register the table names). PatchFix's trampoline_pool already plans for ARM64.
- **Mid-hooks on ARM64 and RV64 use the short form by default.** When no near memory exists, a long form is used only if `Options` says which scratch register is dead (or defaults to the IP0/IP1 rule at a function entry). Otherwise the hook fails with an explicit error instead of corrupting state silently.
- **The return path from trampoline to target+N uses a direct branch when in reach**, and otherwise the same long-form rules apply. ARM64 BTI (Linux `PROT_BTI` pages): indirect `BR` into guarded original code needs a landing pad there, so returns into guarded code must be direct `B`. That is one more reason `pool` is required on BTI systems. Trampoline and stub pages are mapped without `PROT_BTI` and carry a landing pad anyway: `BTI jc` at a trampoline's original() entry, `BTI j` at the start of a stub.
- **Every write to code is followed by an instruction-cache flush** (`FlushInstructionCache` on Windows, `__builtin___clear_cache` on POSIX except RV64 and ARM32; on RV64 Linux uses the `riscv_flush_icache` system call and FreeBSD, which has none, maps and faults in a fresh executable page so that its pmap flushes every hart; on ARM32 Linux uses the private `cacheflush` system call and FreeBSD `sysarch(ARM_SYNC_ICACHE)`). It is mandatory on ARM and RISC-V, and part of the protect/write policy contract on every architecture.
- **Patch sizes differ per architecture:** 4 bytes for a near form, and 12-16 bytes for an ARM64 long form. The relocator must relocate that many bytes of PC-relative-dense ARM64 prologues (ADRP is common), which is why the per-architecture relocator is a separate milestone in step 3.

### Internals

- **Decoder interface.**
  - Each decoded instruction gives its length, its kind (plain, relative branch or call, conditional branch, short branch, PC-relative memory, return, unsupported) and the resolved target.
  - It also gives field offsets and sizes; for x86 these come from `cs_x86_encoding`.
  - The caller passes an instruction-set mode for each target address; Thumb needs this.
- **Capstone build.**
  - Static, with hidden visibility.
  - `CAPSTONE_ARCHITECTURE_DEFAULT OFF`, with only the target architecture enabled, and diet mode off.
  - `SHNG_SYSTEM_CAPSTONE` lets a host supply its own Capstone.
  - The process-wide `CS_OPT_MEM` is set only when the user installs a heap hook.
- **x86 relocator.**
  - Handles rel32 jmp/call and jcc, widening short forms to near.
  - Handles RIP-relative memory, which needs the trampoline within +/-2 GB.
  - Returns explicit errors for unsupported forms.
- **Mid-hook stubs.**
  - One `.S` source per architecture and ABI, assembled offline by a script with the clang integrated assembler.
  - The output is checked-in `.inc` byte arrays with patch-slot offsets; CI regenerates them and diffs.
  - This avoids `naked` and inline-asm differences between compilers. The SysV stub must respect the red zone.
  - The Context layout the stub produces is checked with `static_assert`.

### Step 1 milestones

1. **Scaffolding.**
   - `git init`.
   - Tooling configs derived from PatchFix.
   - CMake plus presets: linux-x64, linux-x86, wine-x64 and wine-x86 (msvc-wine clang-cl), windows-*.
   - Capstone and Catch2 deps.
   - A CI skeleton covering format, tidy, and a library build without exceptions or RTTI.
2. OS layer plus the protect and alloc policies, for Windows and Linux.
3. Decoder, x86 relocator and inline hook.
4. Threads policies and batch install.
5. Mid hook: stubs, Context and callback forms.
6. VMT hook, easy API and observer.
7. Shared-library and module build forms, with a CI job for each.
8. Acceptance: a PatchFix migration branch (in the PatchFix repo, not pushed) builds and passes its tests on safetyhook-ng, with the NT-protect patch replaced by the protect policy and trampoline_pool replaced by the `pool` policy.

### Execution with agent teams

Agent teams are enabled (`CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1`, tmux is available). They are used only where teammates can own disjoint files:
- **Milestones 1, 3 and 5:** done sequentially by the lead. Each one defines interfaces or shared engine code.
- **Milestone 2:** two teammates. One owns `src/os/windows/` and the Windows policies; the other owns `src/os/linux/`, `src/os/posix/` and the Linux policies. Both work against the interface headers written first.
- **Milestone 4:** the same split, with Windows `trap`/`suspend_all` and Linux `signal_stop` assigned to separate teammates.
- **Milestone 7:** one teammate per build form.
- **Steps 3-7 of the build order:** one teammate per architecture relocator, or per OS backend.

Reviews use a separate reviewer teammate or workflow, never the implementer.

## Left to the builder

- Capstone handle lifetime: per call, or global with a lock. Avoid `thread_local` if it pulls in CRT TLS initialization.
- The name of the heap hook.
- How tests generate code: byte arrays, or xbyak (test-only) for x86.
- The exact field set of `Options`, provided it covers the axes above.

## Process after approval

1. `git init` in `SafetyHook++`, then commit this design to `main` as `docs/superpowers/specs/2026-11-28-safetyhook-ng-design.md`. `main` is fine here: it's a solo repo and this is the initial scaffolding.
2. Invoke superpowers:writing-plans for step 1 only.

## Verification (step 1)

- For linux-x64, linux-x86, wine-x64 and wine-x86: `cmake --preset <p> && cmake --build --preset <p>-release && ctest --preset <p>`. The Windows presets run in CI.
- The library builds without exceptions or RTTI.
- `clang-format --dry-run --Werror` and `clang-tidy --warnings-as-errors='*'` are clean.
- Thread-safety tests hook a function while worker threads spin inside it, on Windows (`trap`, `suspend_all`) and Linux (`signal_stop`), and repeated runs don't crash.
- The shared-library and module builds compile and link a small consumer.
- PatchFix's migration branch builds and passes its tests.
