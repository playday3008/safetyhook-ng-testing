# safetyhook-ng step 7 design: breakpoint hooks

Build-order step 7 from `2026-11-28-safetyhook-ng-design.md`: breakpoint hooks, software first, then hardware, for each OS and architecture. A breakpoint hook runs a callback at an arbitrary instruction, like a mid hook, but enters it through a trap instead of a jump. A software breakpoint overwrites one instruction with the architecture's trap instruction (1 byte on x86), so it needs no branch reach, steals no neighbouring instructions and never clobbers a register. A hardware breakpoint writes no code at all: a CPU debug register raises the trap. Both resume through the same out-of-line copy of the hooked instruction.

## Goals

- A new hook type, `shng::breakpoint_hook<Policies = default_policies>`, with the three callback forms of mid_hook (`void (*)(context &)`, `void (*)(context &, void *user)`, and a callable boxed on the library heap). The callback receives the same `shng::context` as a mid-hook callback and follows the same resume contract, so a callback written for a mid hook works unchanged on a breakpoint hook.
- `breakpoint_kind::software` (the default) and `breakpoint_kind::hardware`, chosen per hook at creation.
- Software breakpoints on every OS and architecture the library supports: Windows x86/x64/ARM64; Linux (glibc and musl) and FreeBSD x86/x64/ARM64/ARM32 (A32 and Thumb)/RV64.
- Hardware breakpoints where the OS lets a process arm the CPU's execute breakpoints on its own threads:
  - Linux, through `perf_event_open` (`PERF_TYPE_BREAKPOINT`, `HW_BREAKPOINT_X`) with synchronous `SIGTRAP` delivery (`attr.sigtrap`, Linux 5.13 and later) on every architecture whose kernel implements execute breakpoints for perf;
  - Windows x86/x64, through the debug registers in each thread's CONTEXT (`CONTEXT_DEBUG_REGISTERS`), and Windows ARM64 if its CONTEXT breakpoint registers can be set from user mode.
- Thread safety through the existing thread policies, and explicit errors instead of silent corruption, as for every other hook type.
- Tests on the existing matrix: host x64/x86, wine-x64/x86, the ARM64, RV64, ARM32 and musl containers, and the FreeBSD VMs.

## Non-goals

- Data (read/write) watchpoints. Only execute breakpoints are in scope.
- Hardware breakpoints on FreeBSD. FreeBSD exposes debug registers only to a tracing process (`PT_SETDBREGS`), so a process cannot arm its own. Creating one fails with `errc::not_supported`.
- Hardware breakpoints on threads created after the hook on Windows. Windows has no inheritance of debug registers; `breakpoint_hook::refresh()` re-arms every current thread, and the gap is documented.
- Hooks taken while a debugger is attached. A debugger sees the trap first; whether it passes it on is the debugger's choice. Documented, not tested.
- Batch installation of breakpoint hooks (`shng::batch`). A software breakpoint is one atomic store (see "Enable and disable"), so there is nothing to batch.
- Hooking inside an ARM32 IT block, or an IT instruction itself, as for mid hooks.

## Decisions (controller calls under the standing goal; recorded for the user)

Reviewed with the user on 2026-12-07: one breakpoint hook per target, manual `refresh()` for Windows hardware breakpoints, shadow stacks documented rather than detected, leak-on-doubt slot lifetime, and UDF/SIGILL on ARM32; all confirmed.

### The hook

- **Create.** `breakpoint_hook<P>::create(void *target, callback, const options &o = {}, breakpoint_kind kind = breakpoint_kind::software)`, in the three callback forms. A null target or callback is `errc::invalid_argument`. On ARM32 bit 0 of `target` selects Thumb, as for every other hook type. Unless `o.start_disabled`, the hook is enabled once, and an enable failure is returned as is.
- **One per target.** A second breakpoint hook on an address that already holds one fails with `errc::invalid_argument`, rather than relocate the first one's trap; the first keeps working.
- **Accessors and lifetime.** `target()`, `kind()`, `original_bytes()` (software: the bytes the trap replaced; hardware: empty), `enable()`, `disable()`, `enabled()`, `reset()`, move-only, destroying disables then frees. Hardware hooks also have `refresh()` (Windows: re-arm every current thread; elsewhere a no-op returning success).
- **errc.** `errc::not_supported` is appended to `shng::errc` for a hardware breakpoint the OS or CPU cannot provide (FreeBSD; Linux without `attr.sigtrap` or without perf execute breakpoints on the CPU; Windows ARM64 if its breakpoint registers cannot be set). `errc::not_enough_space` is returned when every hardware breakpoint slot is in use. `to_string` names it.
- **Observer.** `patch_kind::breakpoint` is appended. A software breakpoint reports its trap bytes through on_patch/on_unpatch like any patch. A hardware breakpoint writes no code and reports nothing.
- **Easy API.** `shng::hook_breakpoint(target, callback, o = {}, kind = software)` mirrors `hook_mid`.
- **Module.** The new names are exported from the `shng` module.

### Out-of-line execution

- **The slot.** At creation the instruction at the target is decoded and relocated alone, with the existing per-architecture relocator, into a slot allocated by `Policies::alloc` in reach of what the relocation needs (as for an inline-hook trampoline of one instruction). The slot ends with the way back to `target + length`:
  - x86/x64: `JMP rel32` when it reaches, else the 14-byte `FF 25` absolute form (x64), as the trampolines do;
  - ARM32: `B`/`B.W` when it reaches, else `LDR pc` (A32 8 bytes, T32 8 or 10), in the target's state;
  - ARM64: `B` when it reaches; RV64: `JAL x0` when it reaches;
  - otherwise (ARM64 or RV64 out of reach) a second trap, the "return trap", whose handler sets pc to `target + length`. Nothing is ever clobbered.
- **Unsupported targets.** An instruction the relocator refuses fails with its error. The ARM32 IT instruction and any instruction the decoder marks as ending inside an IT block are `errc::unsupported_instruction`. A target whose instruction writes pc from a register or memory (return, indirect branch) is fine: the copy runs and transfers control itself, so no way back is needed after it, but one is still emitted.
- **Resume.** The callback's context starts with pc (x86: `rip`/`eip`) set to the slot, so leaving it unchanged runs the hooked instruction out of line and continues after it; assigning pc redirects, exactly as for mid hooks. On ARM32 the T bit of `ctx.cpsr` starts as the target's state and selects the state pc is resumed in. On x86 `trampoline_rsp`/`trampoline_esp` starts pointing at `ctx.rip`/`ctx.eip`, so writing through it redirects; setting it to the address S of another slot resumes at `*S` with the stack pointer `S + 8` (x86: `S + 4`), as the mid-hook stub does, so `trampoline_rsp = rsp` at a function entry returns to the caller.
- **Registers.** The handler converts the OS's saved context to `shng::context` before the callback and back after it, for every field the mid-hook context documents, and writes back every field except the stack pointer, which, as for mid hooks, is the value at the hooked instruction and is never restored from. Fields the OS context does not carry (for example d16-d31 on a D16 ARM32 CPU, or the FP state when an OS reports none) read as zero and are not written back. Each OS/architecture pair's mapping is listed and tested field by field.

### Software breakpoints

- **Trap instruction per architecture.** The implementer reads the kernel sources and cites, for each OS, which encodings reach user space as which signal or exception and which are claimed by the kernel, then picks a user-reachable one:
  - x86/x64: `INT3` (`CC`). Linux and FreeBSD deliver `SIGTRAP` with the saved instruction pointer after the `CC`; Windows delivers `EXCEPTION_BREAKPOINT`. The handler normalises the reported address.
  - ARM64: `BRK #imm` with an immediate no kernel claims for itself (Linux delivers `SIGTRAP` for user `BRK`; Windows ARM64 delivers `EXCEPTION_BREAKPOINT` for `BRK #0xF000` and another exception for other immediates, to be checked).
  - RV64: `EBREAK` (4 bytes) over a 32-bit instruction and `C.EBREAK` (2 bytes) over a compressed one, so the trap never covers a following instruction. `SIGTRAP`.
  - ARM32: a permanently undefined encoding (A32 `UDF`, T32 16-bit `UDF`) whose immediate neither Linux (its undef hooks for ptrace, uprobes and kgdb) nor FreeBSD claims, delivered as `SIGILL`. A Thumb target gets the 16-bit trap over its first halfword.
  - The return trap: ARM64 `BRK` and ARM32 `UDF` use a second immediate to tell it from the hook's trap. RV64 `EBREAK` has no immediate, so the handler identifies the return trap by the trapping thread's own tracking entry, falling back to a marker literal after a 16-aligned `EBREAK`; x86 never needs one.
- **The handler.** One process-wide handler, installed the first time a breakpoint hook is enabled and kept for the process lifetime:
  - POSIX: `sigaction(SIGTRAP)` (and `SIGILL` on ARM32) with `SA_SIGINFO | SA_ONSTACK | SA_NODEFER` (`SA_NODEFER` so a callback that hits another breakpoint is not killed by a blocked synchronous trap), chaining to the action it replaced for every trap that is not one of ours (calling a previous `SA_SIGINFO` handler or plain handler, or re-raising with the default action restored for `SIG_DFL`). An application that later replaces the action loses its breakpoints; documented.
  - Windows: `AddVectoredExceptionHandler(1, ...)`, returning `EXCEPTION_CONTINUE_SEARCH` for everything that is not ours.
  - The handler takes no lock and allocates nothing. It finds the hook in a constinit, fixed-size registry (`k_max_breakpoints = 256` software breakpoints per process, `errc::not_enough_space` beyond) of atomically published `{trap address, slot address, record}` entries.
- **Stale traps.** A thread can take a trap just as another thread disables the hook. If the faulting address is not in the registry and the bytes there are no longer our trap, the handler resumes the thread at that address so it re-executes the restored instruction. If the bytes are still a trap, it is not ours and the handler chains.
- **Enable and disable.** The trap is written with `Policies::memory` inside `Policies::threads::run_frozen`, like every other patch; the write is one naturally aligned store where the architecture allows (x86 1 byte, ARM64 and A32 4, T32 and C.EBREAK 2, RV64 `EBREAK` 4 on a 4-aligned target) and the freeze covers the RV64 4-byte trap at a 2-mod-4 address, which is not single-copy atomic. Disable writes the original bytes back the same way and remaps every thread inside the slot back to the target (the relocator's ip maps), so the slot can be freed.
- **In-flight callbacks.** Each hook record counts the threads inside its callback (incremented before the callback, decremented after the context is written back). `reset()` disables first, then waits until that count is zero before freeing the slot and the callback box, so a handler never resumes into freed memory. Calling `reset()` (or destroying the hook) from inside its own callback is detected and leaks the slot and box instead of waiting forever; documented.

### Hardware breakpoints

- **Linux.** One `perf_event_open` event per thread of the process (listed as the signal freeze lists them), `type = PERF_TYPE_BREAKPOINT`, `bp_type = HW_BREAKPOINT_X`, `bp_addr = target` (bit 0 clear on ARM32), `bp_len = sizeof(long)`, `exclude_kernel = exclude_hv = 1`, `sigtrap = 1`, `remove_on_exec = 1`, `inherit = 1`, `inherit_thread = 1` (so threads created later by a hooked thread inherit it), `sig_data` = the registry entry. The handler recognises `si_code == TRAP_PERF` with that `si_perf_data`. `EINVAL` on the `sigtrap` field (kernels before 5.13), `ENOENT`/`EOPNOTSUPP` (no perf execute breakpoints on this CPU or under this emulator) are `errc::not_supported`; `ENOSPC` is `errc::not_enough_space`; `EACCES`/`EPERM` (for example `perf_event_paranoid` above 2) is `errc::not_supported` with the errno in `os_code`. Disable closes every event; enable opens them again.
- **Windows x86/x64.** A free slot among DR0-DR3 is chosen (the same slot on every thread), and every thread of the process gets it through `SuspendThread`/`GetThreadContext`/`SetThreadContext`/`ResumeThread`, with DR7's local-enable bit, an execute condition and length 1. The calling thread's own registers are set by a short-lived helper thread, because a thread cannot reliably set its own debug registers. The handler recognises `EXCEPTION_SINGLE_STEP` with the matching DR6 bit and resumes with RF set where the architecture needs it (x86 execute breakpoints are faults; resuming at the slot instead of the target avoids the refire, and the handler clears DR6). Four hardware breakpoints at most per process.
- **Windows ARM64.** If `CONTEXT_DEBUG_REGISTERS` with `Bvr`/`Bcr` can be set on a thread from user mode, the same scheme as x86/x64 with the ARM64 control encoding; otherwise `errc::not_supported`. The implementer documents which it is and how it was determined.
- **Resume** is through the same out-of-line slot as a software breakpoint, so the hardware breakpoint never has to be disabled to step past it.

### Thread policies and limits

- Software breakpoints use `Policies::threads` for enable and disable, so `threads::none` gives the same "caller rules out races" contract as for other hooks.
- Hardware breakpoints arm threads directly; `Policies::threads` is not used for them, because no code is written.
- The trap handler runs on the trapping thread. A breakpoint hook's callback may run on any thread, concurrently, and while that thread holds arbitrary locks, exactly as a mid-hook callback does.
- A breakpoint costs a kernel round trip per hit (a signal or an exception), typically microseconds, against nanoseconds for a mid hook. Documented.

## Verification

- **Host x64 and x86 (Linux):** software breakpoint tests (callback runs, registers read and written, pc redirect, `trampoline_rsp` return-to-caller, a relocated RIP-relative instruction and a relative call in the slot, stale-trap retry under a concurrent disable, chaining to a previous SIGTRAP handler, reset waiting for an in-flight callback, reset from inside the callback) and hardware breakpoint tests (same behaviour, inheritance by a thread created after the hook, slot exhaustion), skipped with the reason when `perf_event_open` is refused.
- **wine-x64 and wine-x86:** the software tests, and the hardware tests if Wine implements debug registers in SetThreadContext (otherwise skipped with the measured reason).
- **Containers:** ARM64, RV64 (glibc), ARM32 (glibc, both states), musl x64 and RV64/ARM32 musl: the software tests, with the return trap exercised on ARM64 and RV64 by forcing an out-of-reach slot; hardware tests are expected to report `errc::not_supported` under qemu-user and assert that.
- **FreeBSD VMs** (amd64 for x64 and i386, aarch64 for ARM64 and freebsd32 ARM32, riscv64): the software tests; the hardware tests assert `errc::not_supported`.
- **Existing matrix:** every step 1-6 test passes unchanged.
- **Lint:** clang-format and clang-tidy clean on every target compile database touched.
- **Not verifiable here:** native ARM64/ARM32/RV64 hardware breakpoints, Windows ARM64 at all, and Windows hardware breakpoints on real Windows. Each is listed as unverified at the end.
