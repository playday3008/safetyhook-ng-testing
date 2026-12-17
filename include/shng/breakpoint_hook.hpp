#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <concepts>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <type_traits>
#include <utility>

#include <shng/config.hpp>
#include <shng/context.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/detail/engine.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>
#include <shng/mid_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>

namespace shng {
    /// Runs a callback when execution reaches an instruction, by trapping on it. The callback
    /// has the mid-hook contract: it sees, and may change, the registers in shng::context, and
    /// execution resumes at ctx's pc, which starts as the hooked instruction's out-of-line copy
    /// in a slot, so leaving it alone runs that instruction and continues after it. On x86
    /// `trampoline_rsp`/`trampoline_esp` starts pointing at `rip`/`eip`; setting it to the
    /// address S of another slot resumes at `*S` with the stack pointer just above S, so
    /// `trampoline_rsp = rsp` at a function entry returns to the caller. The stack pointer is
    /// never restored from the context. A callback written for mid_hook works unchanged.
    ///
    /// A software breakpoint overwrites the start of the target instruction with the
    /// architecture's trap (x86: the one-byte `INT3`), so, unlike a mid hook, it needs no
    /// branch reach, steals no neighbouring instruction and clobbers no register. The price is
    /// a kernel round trip (a signal, or an exception on Windows) per hit: microseconds, against
    /// nanoseconds for a mid hook.
    /// The instruction must be one the relocator can move; creation fails with its error
    /// otherwise.
    ///
    /// The trap is taken by one process-wide handler, installed the first time a breakpoint
    /// hook is enabled and kept for the life of the process. On POSIX it is the SIGTRAP action
    /// (on ARM32 the SIGILL action as well), with SA_SIGINFO | SA_ONSTACK | SA_NODEFER; every
    /// such signal that is not a breakpoint hook's is passed to the action it replaced.
    /// Consequences:
    /// - An application that replaces the SIGTRAP action afterwards loses its breakpoint hooks:
    ///   a hit then reaches that action instead.
    /// - A thread that has SIGTRAP blocked (pthread_sigmask) when it hits a breakpoint kills
    ///   the process: the kernel does not deliver a blocked trap, it forces the default action.
    /// - A debugger sees the trap first; whether the hook runs is the debugger's choice.
    /// - Some functions cannot carry a breakpoint hook of either kind, because the handler
    ///   itself runs them and would trap again inside its own handling, without end: the errno
    ///   accessor (`__errno_location`, FreeBSD `__error`); `memcpy`, `memmove` and `memset`,
    ///   which the compiler may call to copy the context; `sigaction` and `raise`, on the way
    ///   to a SIG_DFL action; `sched_yield`, while the handler is being installed; on FreeBSD
    ///   `pthread_sigmask` and `thr_self`, where Linux issues the system calls directly; the
    ///   reclaim of a dead thread's tracking entry on a thread's first hit while all 1024 are
    ///   held (on Linux `syscall` for tgkill and the open/read/close of /proc, on FreeBSD
    ///   `thr_kill`); and anything the callback itself calls.
    /// - A process with a user shadow stack (x86 CET, arm64 GCS) faults on the return of an
    ///   emulated call: the slot of a hooked relative call puts the return address on the
    ///   stack (x86) or in x30 (ARM64) and jumps, so the callee's return matches no shadow
    ///   stack entry. A thread resumed in the slot by the handler can be refused as well.
    /// - On Linux x86 a trap is recognised as `INT3` by the kernel's siginfo and the registry.
    ///   A thread that took the trap of a hook that has since been disabled or destroyed
    ///   re-executes the restored instruction, and one that meets the hook's trap while the
    ///   hook is being enabled or disabled takes it again. Every other SIGTRAP reaches the
    ///   previous action: a foreign `INT3`, the two-byte `INT 3` (`CD 03`), the program's own
    ///   `INT3` under a hook that is disabled, and a trap that something else writes over the
    ///   address of a disabled or destroyed hook. The one exception is a hook placed inside an
    ///   instruction, on the `03` of a `CD 03` that is there when the hook is created: once the
    ///   hook is disabled or destroyed, that `INT 3` is taken for the hook's stale trap, and the
    ///   thread resumes at the `03`, in the middle of the instruction.
    /// - On Linux ARM64 the trap is `BRK #0x5348`, an immediate the kernel delivers as SIGTRAP
    ///   with TRAP_BRKPT and the pc on the BRK, and the same rules apply to every BRK
    ///   (`BRK #0` of a debugger, `__builtin_trap`, ...) as to `INT3` above.
    /// - On Linux ARM32 the trap is an undefined instruction, A32 `UDF #0x5348` or, over the first
    ///   halfword of a Thumb instruction, T16 `UDF #0x53`, which the kernel delivers as SIGILL
    ///   with ILL_ILLOPC and the pc on it; what is said of SIGTRAP above
    ///   holds for SIGILL there, and the rules for `INT3` apply to every UDF, read in the state
    ///   the thread executes it in. A hooked instruction that the CPU does not implement, and
    ///   so raises SIGILL itself without being a UDF, is taken for a stale trap once its hook is
    ///   disabled or destroyed and run again, once per thread and signal frame for each change of
    ///   the hook (or, for a destroyed one, of the set of hooks); when it faults again it reaches
    ///   the previous action. A thread beyond the 1024 tracked ones retries it for as long as the
    ///   hook's address is remembered.
    /// - On Linux RV64 the trap is `EBREAK`, or `C.EBREAK` over a compressed instruction, which
    ///   the kernel delivers as SIGTRAP with TRAP_BRKPT (SI_KERNEL while the process has
    ///   uprobes) and the pc on the trap; the same rules apply to every EBREAK and C.EBREAK
    ///   (`__builtin_trap` is one) as to `INT3` above.
    /// - On FreeBSD the traps are the same instructions, and the same rules apply. The kernel
    ///   delivers `INT3`, `BRK` and `EBREAK` as SIGTRAP with TRAP_BRKPT (x86 with the address
    ///   after the `INT3`, ARM64 and RV64 with the pc on the trap) and a `UDF` as SIGILL with the
    ///   pc on it, with ILL_ILLOPC from an arm kernel and ILL_ILLTRP from an arm64 kernel running
    ///   the process through freebsd32. A process cannot queue itself a signal with these codes
    ///   (sigqueue always reports SI_QUEUE).
    ///
    /// fork() on POSIX. In the child, hooks behave as in the parent, and only the forking
    /// thread's callbacks are in progress: the child can disable and reset a hook another
    /// thread was inside at the fork, and a callback that forks is still inside itself in the
    /// child. pthread_atfork handlers, registered the first time a breakpoint hook is created,
    /// bring this about; fork() waits while another thread creates or resets one, except a
    /// fork that starts before the process's first hook has registered the handlers, whose
    /// child can inherit the registry's writer lock held. vfork,
    /// posix_spawn and _Fork run no fork handlers, so a child they create must not use
    /// breakpoint hooks before it execs. A signal handler that forks while its thread is
    /// creating or resetting a breakpoint hook waits for itself forever. One that forks while
    /// its thread is in the trap handler but outside the callback (between the lookup and the
    /// callback, or between the callback and the handler's end) leaves the child counting
    /// that thread out of the hook; once the thread ends the handler in the child the count
    /// wraps, and resetting the hook then waits forever. When the forking thread has no
    /// tracking entry and all 1024 are taken (dead threads' entries included), it may be in a
    /// callback nothing tracks, so the child keeps every callback count from the fork, and
    /// resetting a hook another thread was inside waits forever. That child has free entries,
    /// so a second fork from the same callback leaves the grandchild counting the thread out of
    /// the hook it is inside, with the wrap described above.
    ///
    /// ARM64 slots. The slot is allocated within `B` reach of the target (and of a hooked
    /// branch's target) if the allocation policy finds memory there, and anywhere otherwise
    /// (an S/D/Q literal load only within reach of its literal). Within reach it ends in
    /// `B target + 4`; beyond reach it ends in a return trap, a second `BRK` (`#0x5349` on
    /// Linux and FreeBSD) whose handler sets pc to target + 4, at the cost of a second kernel round
    /// trip per hit. Nothing is clobbered either way. A hooked branch is re-encoded to its target:
    /// directly, as its inverse over a `B`, or beyond reach as a trap of the same kind; a
    /// hooked `BL` is not copied but emulated (x30 is loaded with target + 4 and the callee is
    /// branched or trapped to), so the callee returns to the original code and no slot address
    /// is ever left in x30 or on a stack. A hooked `BLR` (and its PAC forms) is copied, so its
    /// return address is the slot's, and the slot is never freed. A target that is a BTI
    /// landing pad is trapped like any instruction (BRK is valid wherever a pad is required);
    /// the slot runs the pad's copy, which is a NOP in the slot's unguarded page, and the
    /// thread resumes with PSTATE.BTYPE clear, so a redirected pc needs no landing pad.
    /// PACIASP and the like are copied and sign with the same sp and lr as at the target. A
    /// breakpoint between a load-exclusive and its store-exclusive makes that store fail
    /// every time (the trap clears the exclusive monitor), so a retry loop never completes.
    /// The handler knows a slot's return and branch traps from the trapping thread's own
    /// tracking entry, which it filled when it sent that thread into the slot, not from the
    /// hook, so a thread that takes one is safe however late it is. Only a thread whose entry
    /// does not name the trap (an untracked thread beyond the 1024, or one that entered a
    /// pinned slot some other way) reads the destination from the literal in the slot itself.
    ///
    /// ARM32 slots run in the target's state and never need a return trap: the way back is
    /// `B` (A32) or `B.W` (T32) when it reaches, else `LDR pc` from a literal, which clobbers
    /// nothing; the slot is allocated within that reach if the allocation policy finds memory
    /// there. A hooked branch is re-encoded to its target (`B<c>`, `LDR<c> pc`, T32 `B<c>.W` or
    /// its inverse, and `CBZ`/`CBNZ` as its inverse, over `B.W` or `LDR.W pc`), so a branch to
    /// itself goes back to the trap. A hooked `BL` or `BLX` (immediate) is emulated: lr is
    /// loaded from a literal with target + length, bit 0 set for a Thumb caller, and the
    /// callee is branched to or loaded into pc with its own state; an A32 call keeps its
    /// condition. A hooked `BLX` (register) is copied and its slot never freed. An `IT`
    /// instruction is refused (errc::unsupported_instruction), and so is the `ADD rX, pc` of a
    /// Thumb PIC pair (`LDR rX, =literal; ADD rX, pc`), whose value depends on where it runs
    /// (hook the `LDR` instead, which is relocated); an instruction inside an IT
    /// block cannot be told from outside it and must not be hooked, as for mid hooks. The
    /// callback's `cpsr` holds the target's state in its T bit, and the thread resumes at `pc`
    /// in the state that bit then names; bit 0 of `pc` is ignored. As on ARM64, a breakpoint
    /// between `LDREX` and `STREX` makes the `STREX` fail every time.
    ///
    /// RV64 slots work the same way with `JAL x0` (+/-1 MiB) in place of `B`: the slot is
    /// allocated within JAL reach of the target (and of a hooked jump's, branch's or call's
    /// target) if the allocation policy finds memory there, and otherwise ends in a return
    /// trap, an `EBREAK` followed by a marker word, which EBREAK's lack of an immediate makes
    /// necessary; the handler tells it from any other EBREAK by the thread's tracking entry
    /// as above, falling back to the marker and literal in the slot as on ARM64. As on ARM64, a
    /// breakpoint between `LR` and `SC` (or on an `LR` whose slot is out of reach) makes the
    /// `SC` fail every time, so a retry loop never completes. A hooked `JAL` with a link is
    /// emulated (the link register is loaded with target + length and the callee is jumped or
    /// trapped to), a hooked `JALR` or `C.JALR` with a link is copied and its slot never freed, and
    /// an AUIPC is rebuilt in the slot with the value it has at the target. An `EBREAK` over a
    /// 32-bit instruction at an address that is 2 mod 4 is not a single-copy atomic store; like
    /// every trap it is written while the thread policy holds the other threads stopped, so with
    /// threads::none a thread executing that instruction meanwhile can fetch half of each and must
    /// be ruled out by the caller, as below.
    ///
    /// On Windows the handler is a vectored exception handler, added first in the list
    /// (AddVectoredExceptionHandler(1, ...)). It knows a hook's trap by the exception code
    /// EXCEPTION_BREAKPOINT and the exception address, which for an `INT3` is the address of
    /// the instruction on x86 and x64 alike; the context's instruction pointer, which differs
    /// from it for some breakpoint exceptions raised by software, is not consulted. Every other
    /// exception, and every breakpoint that is not a hook's (the cases listed for Linux, and
    /// one raised with RaiseException), is answered with EXCEPTION_CONTINUE_SEARCH and so
    /// reaches the vectored handlers after it, the frame-based handlers and the debugger
    /// unchanged. Consequences:
    /// - A vectored handler added first afterwards sees a hook's trap before the library and
    ///   must pass it on.
    /// - A debugger sees the trap first; whether the hook runs is the debugger's choice.
    /// - A hooked thread resumes through a landing, a two-instruction stub of its own outside
    ///   the slot that touches no register, flag or stack. The context a vectored continue
    ///   handler sees has that stub as its instruction pointer.
    /// - The system code that dispatches an exception to the handler (KiUserExceptionDispatcher,
    ///   RtlDispatchException and ntdll's internal walk of the vectored handlers), the
    ///   function that resumes the thread afterwards (NtContinue) and what these run on the
    ///   way cannot be hooked this way: the trap would be taken on the way into or out of its
    ///   own handling, without end.
    /// - The handler reads the thread id and the last error in the thread environment block,
    ///   not through GetCurrentThreadId, GetLastError or SetLastError, so those can be hooked.
    ///   Before it knows a trap is a hook's it calls one export, and only for a breakpoint
    ///   exception at an address no hook owns: VirtualQuery (and so NtQueryVirtualMemory, and
    ///   GetLastError if the query fails), to see that the address can be read. A hook on one
    ///   of those runs once more from inside the handler, as it would from anywhere else.
    ///   Once the trap is a hook's the callback runs, and the first hit of a thread
    ///   while all 1024 tracking entries are held reclaims a dead thread's entry with
    ///   OpenThread, GetProcessIdOfThread, GetCurrentProcessId, WaitForSingleObject,
    ///   CloseHandle and GetLastError: a breakpoint hook on one of those then recurses without
    ///   end. So does one on `memcpy` or `memset` of the C runtime the library is linked
    ///   with, which the compiler may call to copy the context.
    /// - A process that enforces shadow stacks with strict context checks may refuse to
    ///   resume at the landing or the slot, as for any handler that redirects a thread.
    /// - If the library is part of a DLL, the handler is removed when the DLL is unloaded; a
    ///   hook still enabled then leaves a trap nobody handles.
    /// - On ARM64 the trap is `BRK #0xF000` (__debugbreak's, the only immediate that raises
    ///   EXCEPTION_BREAKPOINT), and the return trap the same instruction followed by a marker
    ///   word. There is no landing (AArch64 has no store and no indirect jump that leave every
    ///   register alone), so a hooked thread resumes at its destination directly, settle()
    ///   cannot follow it, and the slot of every hook that was ever hit is leaked at reset.
    ///   Built, not run: nothing here is verified on Windows ARM64.
    ///
    /// The callback runs on the trapping thread, inside the handler: on any thread,
    /// concurrently, and while that thread holds whatever locks the hooked code holds, as a
    /// mid-hook callback does. It may itself run code that holds a breakpoint hook. On x86 it
    /// sees the general-purpose registers, flags and xmm0-xmm15 (xmm0-xmm7 on x86); the rest of
    /// the FPU state is whatever the callback leaves, restored by the kernel on return. On ARM64
    /// it sees x0-x30, sp (not written back), nzcv, fpsr, fpcr and q0-q31; on Linux and FreeBSD the
    /// SVE bits above 128 of each Z register come back as they were. On ARM32 it sees r0-r12, sp
    /// (not written back), lr, pc, cpsr (N, Z, C, V, Q, GE and T), fpscr and d0-d31, d16-d31
    /// only on a CPU with 32 D registers. On RV64 it sees x1-x31 (sp
    /// not written back; gp and tp written back like the rest), f0-f31 as 64-bit values and
    /// fcsr; the vector state is not converted. A slot that ends in a return trap (or holds a
    /// branch trap) traps again with the gp and tp the callback left, and the handler needs the
    /// thread's own (its thread-local data hangs off tp), so a callback that changes them must
    /// also set pc away from the slot.
    ///
    /// On FreeBSD the kernel's sigreturn narrows what a callback can change:
    /// - x86: only the flags a process may set (PSL_USERCHANGE: the arithmetic flags, TF, DF,
    ///   NT, RF, AC and ID) are written back; the kernel would refuse any other change.
    /// - RV64: tp is never restored, so a write to it has no effect. f0-f31 and fcsr of a thread
    ///   that has not used the FPU yet read as zero; what the callback leaves in them is the
    ///   thread's from then on, and its FPU counts as started. FreeBSD's sigreturn does not load
    ///   the FP registers from the frame, so the handler loads them itself just before it
    ///   returns.
    /// - ARM32 in a 32-bit process under an arm64 kernel (freebsd32): a thread resumes in Thumb
    ///   state through a one-instruction A32 stub that pops its pc from just below its sp, as for
    ///   threads::freebsd_signal_stop, and the handler sets the live APSR flags to the ones it
    ///   resumes with before it returns, because sigreturn compares the two. The kernel's own
    ///   fpscr conversion is broken (releng/15.1): the callback sees only the control bits of
    ///   fpscr (N, Z, C, V, QC and the cumulative exception flags do not hold the thread's
    ///   status: they read as zero, or as AArch64-only FPCR bits the kernel left there), and on
    ///   resume AHP, DN, FZ and RMode are cleared whatever the callback left. So every hit resets
    ///   the thread's rounding mode and flush-to-zero, and a hook between a `VCMP` and the
    ///   `VMRS APSR_nzcv, FPSCR` that reads its result changes that result. A native arm kernel
    ///   has none of these limits.
    ///
    /// At most one breakpoint hook exists per target address, enabled or not, and at most 256
    /// breakpoint hooks, software and hardware, per process.
    ///
    /// Stacking. A breakpoint hook may be placed at the entry of another hook's target (an
    /// inline or mid hook's patched first instruction): the slot runs the patch's copy, and so
    /// the other hook, as long as the hooks are reset in reverse order of creation. Nothing may be
    /// created over a breakpoint hook: an inline hook, a mid hook or a call-site hook whose bytes
    /// would cover a breakpoint hook's address, of either kind, fails to be created or enabled
    /// (batch::enable() too) with errc::invalid_argument and that address. A breakpoint placed
    /// inside the bytes another hook has patched, other than at their start, remains misuse that
    /// nothing detects: there is no registry of inline hooks to check it against.
    ///
    /// Move-only. Destroying the hook (or reset()) disables it, waits until no thread is inside
    /// its callback, then makes sure no thread is still on its way from the handler into the
    /// slot: every thread that last left the handler for this hook is sent a probe signal,
    /// which it can take only once it is back from the handler. The probe's handler moves a
    /// thread it finds in the slot back to the target, and reset() waits for each thread to
    /// answer or to be gone. It then moves the threads that are in the slot for any other
    /// reason back to the target (one more freeze with the thread policy) and frees the slot
    /// and the callable.
    ///
    /// The probe signal is taken for the duration of that wait only, and only when some other
    /// thread has to be asked, by the rule of the freezing thread policies: the first
    /// real-time signal in [SIGRTMIN + Offset, SIGRTMAX] whose action is SIG_DFL, with Offset
    /// that of `Policies::threads` if it is threads::linux_signal_stop<Offset> or
    /// threads::freebsd_signal_stop<Offset> (or declares a `signal_offset`), else 0. Its handler
    /// runs with SA_RESTART. Before the previous action is restored, every probe still pending is
    /// discarded, so none arrives later; the freeze lock is held meanwhile, so no freeze competes
    /// for the signal. What threads::linux_signal_stop (threads::freebsd_signal_stop) documents for
    /// its stop signal holds for the probe as well: an application that uses a real-time signal
    /// with the action SIG_DFL, blocking it and reading it with sigwaitinfo or a signalfd, can have
    /// that signal taken and instances of it consumed or discarded; give such signals a lower
    /// number than SIGRTMIN + Offset.
    ///
    /// The slot is leaked instead of freed whenever that cannot be established:
    /// - reset() called from inside the hook's own callback, where the wait would never end
    ///   (the callable is leaked too). Such a reset() does not wait for other threads either,
    ///   so a thread that trapped before the disable may still enter the callback after
    ///   reset() has returned, on the leaked callable;
    /// - a thread that does not answer the probe within options::freeze_timeout_ms, which
    ///   reset() then waits out: one that keeps the probe signal blocked (a thread that
    ///   blocks every signal, say in sigwait, after having hit the hook), or is stopped, or
    ///   frozen by a cgroup freezer, or asleep in a fault another process has to resolve;
    /// - no free real-time signal in the range, or the freeze lock not taken within
    ///   options::lock_timeout_ms;
    /// - a thread that could not be tracked because more than 1024 threads have taken
    ///   breakpoint traps;
    /// - a failed freeze;
    /// - a hooked instruction that is a call through a register or memory, or a far call (ARM64:
    ///   `BLR`; RV64: `JALR` or `C.JALR` with a link; ARM32: `BLX` register): it runs from the
    ///   slot, so its return address is the slot's. A relative call (ARM64: `BL`; RV64: `JAL`
    ///   with a link; ARM32: `BL`, `BLX` immediate) does not: the slot pushes (loads into x30,
    ///   the link register or lr) the original return address and jumps to the callee.
    ///
    /// Not covered, as for every hook type: a thread that was interrupted in the slot by a
    /// signal handler of the application and is still inside that handler. Neither the probe
    /// nor a freeze sees the interrupted context.
    ///
    /// A thread that is stopped (SIGSTOP, a ptrace stop) while it runs the probe's handler holds
    /// reset() until it continues, without the timeout, and with it the freeze lock, so every
    /// other hook's freeze waits as long.
    ///
    /// On Windows there is no probe. reset() suspends, one at a time, each thread that last
    /// left the handler for this hook and reads its context: a thread that has not reached its
    /// landing yet is resumed and looked at again, one in the slot (or about to jump into it
    /// from its landing) is moved back to the target, and any other has left. The slot is
    /// leaked in the cases above that do not involve the probe or its signal, and when
    /// - a thread does not reach its landing within options::freeze_timeout_ms (it is
    ///   suspended or starved between the handler and its resumption), which reset() waits
    ///   out;
    /// - the hook was hit by code that the system runs between the handler's return and the
    ///   thread's resumption, such as a vectored continue handler: that thread's landing is
    ///   in use, so it cannot be followed;
    /// - a thread whose landing flag stays set for good: something after the handler (a
    ///   vectored continue handler, a debugger) resumes it elsewhere than its landing, or it
    ///   is terminated between the handler and its landing and its id is given to a new
    ///   thread of the process, which inherits the tracking entry. Every hook that thread
    ///   hits from then on is untracked and leaked at reset, and every reset of the hook it
    ///   last left the handler for waits out options::freeze_timeout_ms and leaks.
    /// Not covered there either: a thread whose exception or asynchronous procedure call
    /// interrupted it in the slot and has not returned yet; and a thread between the handler
    /// and its destination (its instruction pointer in the handler, in ntdll or on its
    /// landing) whose destination lies in bytes another hook's install is patching, which no
    /// freeze can remap.
    ///
    /// With threads::none the probe wait is the same but nothing moves a thread that was never
    /// in the handler's way out of the slot afterwards, so the caller must rule out that
    /// another thread is executing the hooked instruction while the hook is reset, as for
    /// every other hook type under that policy. If disabling fails, everything is leaked and
    /// the hook stays armed. Two hooks whose callbacks each reset the other from different
    /// threads wait for each other forever.
    ///
    /// A hardware breakpoint (breakpoint_kind::hardware) exists only where
    /// SHNG_HAS_HARDWARE_BREAKPOINTS is defined: Linux on x86, x64, ARM64 and ARM32, and Windows
    /// on x86 and x64. Elsewhere the enumerator is absent, so asking for one does not compile:
    /// FreeBSD lets only a tracing process set debug registers, Linux has no perf breakpoints
    /// on RV64, and Windows ARM64 has no implementation. It writes no code: a CPU debug register
    /// raises the trap, so original_bytes() is empty, the target's bytes never change and the
    /// observer is told nothing. The handler resumes the thread through the same slot, with the
    /// same callback contract and the same reset() protocol as a software breakpoint; disable()
    /// writes nothing and, on Linux, freezes no thread, so `Policies::threads` is used only by
    /// reset(). On Windows enable() and disable() suspend every thread from a helper thread to
    /// set or clear the register; see below.
    ///
    /// On Linux each enabled hardware hook is one perf_event_open execute breakpoint per thread
    /// (PERF_TYPE_BREAKPOINT, HW_BREAKPOINT_X, user mode only) that raises a synchronous SIGTRAP
    /// with si_code TRAP_PERF on the thread that hits it. The handler knows its own by the
    /// event's sig_data, which si_perf_data returns; every other perf SIGTRAP reaches the
    /// previous action. Requirements, else creation (or enable()) fails with
    /// errc::not_supported and perf_event_open's errno in os_code:
    /// - Linux 5.13 or later, for attr.sigtrap (older kernels: EINVAL or E2BIG);
    /// - perf_event_paranoid 2 or lower, or CAP_PERFMON (a distribution or Android kernel with 3
    ///   denies it: EACCES), and no security module or seccomp filter that refuses the call
    ///   (EACCES, EPERM);
    /// - a kernel and CPU with perf execute breakpoints: x86, arm64, and ARM32 v6/v7 with monitor
    ///   debug mode (ENOENT, EOPNOTSUPP or ENODEV otherwise), and a kernel with perf_event_open
    ///   at all (ENOSYS otherwise). RV64 has no breakpoint_kind::hardware (see config.hpp).
    ///
    /// Threads. Enabling arms every thread of the process, listed as threads::linux_signal_stop
    /// lists them and again until a listing finds nothing new (at most 64 times while threads
    /// keep appearing). The threads that exist when enabling starts, and every thread they
    /// create from then on, have the breakpoint: an armed thread passes it to the threads it
    /// creates, so refresh() has nothing to do. A thread created while enabling runs is armed
    /// too if a listing finds it, but cannot be told from one that inherited the breakpoint, so
    /// it gets a copy of its own that the threads it creates do not inherit: if it had inherited
    /// one, the copy occupies a second debug register while the thread lives (where there is no
    /// room for it, the thread is taken to have inherited it); if not, the threads it creates
    /// later do not trap. A thread created while enabling runs by a thread that was not armed
    /// yet, and gone or not yet listed when the listings end, does not trap either.
    ///
    /// Limits. A thread has as many breakpoint registers as the CPU (4 on x86, shared with data
    /// breakpoints; the CPU's count on ARM), shared by every hardware hook, the process's own
    /// perf breakpoints and a debugger. A hook that does not fit on every thread fails with
    /// errc::not_enough_space (os_code ENOSPC) and is armed on none; so does every hook on an
    /// ARM32 kernel whose debug architecture it does not support, which reports no registers at
    /// all. An enabled hook holds a file descriptor for each thread it armed itself: those that
    /// existed when it was enabled, and those the listings found created meanwhile, which under
    /// heavy thread creation can be many more, all kept until it is disabled. At most 4096, and
    /// errc::not_enough_space beyond that or past RLIMIT_NOFILE (EMFILE, ENFILE). ENOMEM from
    /// the kernel is errc::bad_allocation. (A kernel whose breakpoint bookkeeping failed at boot
    /// has no breakpoint PMU, and reports ENOENT: errc::not_supported.) Hardware hooks count
    /// toward the 256 breakpoint hooks a process can have.
    ///
    /// Signals. A hit on a thread that has SIGTRAP blocked kills the process on Linux 5.13 to
    /// 5.18, which force the signal as for a software breakpoint. From Linux 5.19 the thread
    /// runs the instruction and the signal waits until it unblocks SIGTRAP, when it is dropped:
    /// that hit is missed. On x86 an execute breakpoint is a fault, and the kernel sets RF in
    /// the context so the instruction can run once without trapping again; the thread resumes
    /// in the slot, where RF covers the copy, so the breakpoint fires again on the next pass. On
    /// every OS and architecture a callback that sets pc to the target itself resumes in the
    /// slot too, which runs the instruction from its copy. The handler leaves a thread on the
    /// target itself only for a hit of a hook whose events are already closed (disabled or
    /// destroyed meanwhile), where nothing can fire again. The ARM kernels step past a hit
    /// breakpoint themselves (arm64: a single step; ARM32: a mismatch breakpoint); that this
    /// combines with a context the handler moved into the slot, and with a return to the target
    /// after the event is gone, is verified on arm64 hardware, not on ARM32.
    ///
    /// ARM32 kernel limit. The ARM32 kernel runs the breakpoint handler with IRQs enabled
    /// (arch/arm/kernel/hw_breakpoint.c), so disabling or resetting a hardware hook while a thread
    /// of the process takes a hit on it can leave that CPU's debug register occupied until reboot
    /// ("Can't find any breakpoint slot"), and hardware hooks created later may then not be
    /// schedulable on that CPU. It was not observed on arm64, including AArch32 compat tasks.
    ///
    /// exec and fork. The events are removed on exec (attr.remove_on_exec, which the kernel
    /// requires with sigtrap), and their descriptors are close-on-exec. A child of fork() gets
    /// none of the events (attr.inherit_thread), so the hook never fires there although it
    /// reports enabled; the library closes the child's copies of the descriptors as the child
    /// starts (a pthread_atfork handler, registered the first time a hardware hook is enabled),
    /// so they neither keep the parent's events alive after the parent disables them nor hold
    /// debug registers. A child created without the fork handlers (a raw clone, vfork) keeps
    /// the copies until it execs or exits. fork() waits while another thread enables or
    /// disables a hardware hook. That wait is on a lock the enabling or disabling thread holds
    /// throughout, so a breakpoint callback that runs on that thread meanwhile (a hook on a
    /// function enabling or disabling calls: open, read, getdents, close, the perf_event_open
    /// system call) must not fork, nor enable or disable a hardware hook: it would wait for
    /// itself forever.
    ///
    /// On Windows x86 and x64 each enabled hardware hook is one debug register among DR0-DR3,
    /// the same on every thread, set to the target with an execute condition of length 1 and
    /// its local enable bit in DR7. Enabling, disabling and refresh() run on a short-lived
    /// helper thread, which takes the freeze lock, suspends every other thread of the process
    /// as threads::win_suspend_all does (the calling thread among them: a thread cannot reliably
    /// set its own debug registers), sets or clears the register on each through
    /// Get/SetThreadContext with CONTEXT_DEBUG_REGISTERS, reads it back, and resumes them. The
    /// calling thread waits for the helper, so it must not hold the loader lock (in DllMain),
    /// which the helper's start needs. Errors, with nothing armed on any thread:
    /// - errc::not_enough_space (no os_code) when no debug register is free both of the other
    ///   hardware hooks and on every thread (enabled in DR7 by a debugger or the application):
    ///   at most four hardware hooks per process; also when the table of threads a freeze wrote
    ///   at the library's addresses (1024 entries, see Hits) cannot hold the threads it may
    ///   write there;
    /// - errc::not_supported with the thread's error in os_code if a register cannot be set on
    ///   a thread that still exists, or ERROR_NOT_SUPPORTED if the system took it but it reads
    ///   back unset (reported on some virtual machines);
    /// - errc::thread_freeze_failed if the helper thread cannot be created (with its error), the
    ///   freeze lock is not free within options::lock_timeout_ms or the freeze does not settle
    ///   within options::freeze_timeout_ms.
    ///
    /// Threads. Debug registers belong to a thread, and a new thread starts with none, so only
    /// the threads that exist when the hook is enabled have it. A thread that has not started
    /// to run yet may lose the register when it starts: on Windows 11 a register set on a
    /// thread before it ran was gone once it had started in about one case in thirteen.
    /// refresh() arms the threads created since and those that lost it, with the same caveat: a
    /// thread that has still not started when it runs can lose it again, so call it once the new
    /// threads are running. It fails as enabling does, leaving the threads that had it armed. A
    /// thread also gets it when an exception whose context carries CONTEXT_DEBUG_REGISTERS, with
    /// the register's slot not enabled there, reaches the library's handler (below).
    ///
    /// Hits. An address is the library's in a slot while a hook is armed there for it, or while
    /// it is among the last eight addresses freed from that slot. The handler takes an
    /// EXCEPTION_SINGLE_STEP whose context carries the debug registers and whose Dr6 does not
    /// say it was a trap flag step (BS) in two cases. Usually a register that holds the
    /// exception address, as the library's in that slot, has its bit set in Dr6. But an
    /// enable, disable or refresh that sets a thread's debug registers between its hit and the
    /// dispatch leaves the context as it wrote them, with no register that accounts for the
    /// hit; so a single step with no such bit, at an address of the library's in any slot, is
    /// taken as well if a freeze wrote the debug registers of the dispatching thread while it
    /// stood at that address and the thread has dispatched no single step since, unless a
    /// register enabled in the context at a nonzero address has its Dr6 bit set or holds the
    /// address as somebody else's (one enabled at 0 is nobody's). Every other single step goes
    /// on to the next handler as it came. Two other single steps look the same in the context
    /// and are taken as the library's too. One is a trap flag step without BS (on a thread with
    /// no debug register enabled, Windows reports one with Dr6 and Dr7 clear) at an address of
    /// the library's, on a thread a freeze wrote while it stood there: either one in flight at
    /// that freeze or, for a thread the freeze found standing there with no exception on its
    /// way, a later one, if it is the next single step the thread dispatches and no freeze has
    /// found the thread gone since.
    /// The other is somebody else's data breakpoint that reports at an address of the
    /// library's, whose Dr6 a freeze that wrote the thread there overwrote while the exception
    /// was in flight.
    ///
    /// An execute breakpoint is a fault, taken before the instruction runs: the handler clears
    /// the bit in Dr6 and resumes through the slot, where nothing fires; so does a callback that
    /// sets the pc to the target itself, which runs the instruction from its copy in the slot.
    /// A hit of a hook that was disabled meanwhile, or of a register left over from one,
    /// resumes at the target with RF set and runs the instruction unhooked. Not verified on
    /// native Windows (Wine sets RF itself): that NtContinue keeps the RF the handler sets. A
    /// thread that still has a left-over register (from a context restored after the hook was
    /// disabled, or a disable that could not suspend the threads) takes its next hit there as a
    /// left-over one, also after the slot was given to another hook, while the address is among
    /// the last eight freed from that slot. So does a breakpoint that somebody else sets later
    /// at such an address in that slot: its hits never reach the next handler, and the handler
    /// clears or takes over its register as a left-over one. An address pushed out of the
    /// eight while a thread that a disable could not write still holds it is somebody else's
    /// to the handler again: that thread's hit there goes on to the next handler.
    ///
    /// Contexts in flight. The system resumes a thread from an exception with the debug
    /// registers of the context the handlers were given, saved when the exception was raised,
    /// which undoes for that thread an enable or disable that ran meanwhile. So the handler
    /// brings the hooks' debug registers in every exception context it is handed, taken or
    /// passed on, in line with what the hooks are now, but only in a slot that is not enabled
    /// there, is enabled at 0, or holds an address of the library's in that slot. A register
    /// left from a hook that is gone is cleared, or set to the hook now armed in its slot; one
    /// that somebody else enabled at a nonzero address is left as it is, unless that address is
    /// the library's in that slot (above). A later handler sees no other change than a hook's
    /// register added to a slot that was not enabled or was enabled at 0, and a left-over
    /// register cleared or taken over by the slot's current hook. Not covered: an exception
    /// that a vectored handler added in front of the library's handler takes before it, and a
    /// thread between the library's handler and its resumption while a hook is enabled: it
    /// misses the new hook until refresh() or its next exception.
    ///
    /// Under Wine (11.22) the debug registers work, but a thread suspended in the middle of
    /// Wine's handling of a hit never answers Get/SetThreadContext: enabling or disabling a
    /// hardware hook, or any freeze, while another thread hits one hangs.
    template<policy_pack Policies = default_policies>
    class breakpoint_hook {
      public:
        breakpoint_hook()                                            = default;
        breakpoint_hook(const breakpoint_hook &)                     = delete;
        auto operator=(const breakpoint_hook &) -> breakpoint_hook & = delete;
        breakpoint_hook(breakpoint_hook &&other) noexcept
            : s_(std::exchange(other.s_, {})),
              box_(std::exchange(other.box_, {})) {}
        auto operator=(breakpoint_hook &&other) noexcept -> breakpoint_hook & {
            if (this != &other) {
                reset();
                s_   = std::exchange(other.s_, {});
                box_ = std::exchange(other.box_, {});
            }
            return *this;
        }
        ~breakpoint_hook() { reset(); }

        /// Hooks the instruction at `target` so `fn` runs before it. Unless `o.start_disabled`,
        /// the hook is then enabled once, and an enable failure is returned as is. Fails with
        /// errc::invalid_argument for a null `target` or `fn` or a target that already has a
        /// breakpoint hook, errc::not_enough_space when the process has 256 already,
        /// errc::not_supported where breakpoint hooks are not implemented, and otherwise with the
        /// decoder's, the relocator's or the allocator's error; see the class description for what
        /// enabling a hardware breakpoint can fail with.
        [[nodiscard]] static auto create(void           *target,
                                         mid_fn          fn,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            if (fn == nullptr) {
                return make_error(errc::invalid_argument, reinterpret_cast<std::uintptr_t>(target));
            }
            return create_with(target, &call_fn, reinterpret_cast<void *>(fn), {}, o, kind);
        }

        /// As above, with `user` passed to `fn` on every call.
        [[nodiscard]] static auto create(void           *target,
                                         mid_user_fn     fn,
                                         void           *user,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            if (fn == nullptr) {
                return make_error(errc::invalid_argument, reinterpret_cast<std::uintptr_t>(target));
            }
            return create_with(target, fn, user, {}, o, kind);
        }

        /// As above, with a callable (such as a capturing lambda) moved or copied into a box
        /// allocated from shng::current_heap() and owned by the hook. Fails with
        /// errc::bad_allocation if the heap returns null.
        template<class F>
            requires std::invocable<F &, context &>
        [[nodiscard]] static auto create(void           *target,
                                         F             &&callable,
                                         const options  &o    = {},
                                         breakpoint_kind kind = breakpoint_kind::software)
            -> std::expected<breakpoint_hook, error> {
            using T = std::remove_cvref_t<F>;
            // Placement new writes through `space`, which the check does not see.
            // NOLINTNEXTLINE(misc-const-correctness)
            void *space = current_heap().allocate(sizeof(T), alignof(T));
            if (space == nullptr) {
                return make_error(errc::bad_allocation);
            }
            // The box owns the object and destroys it through destroy_box.
            // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
            T *obj = ::new (space) T(std::forward<F>(callable));
            return create_with(target, &call_box<T>, obj, box {obj, &destroy_box<T>}, o, kind);
        }

        [[nodiscard]] auto target() const -> std::uintptr_t { return s_.target; }
        [[nodiscard]] auto kind() const -> breakpoint_kind { return s_.kind; }
        /// Software: the bytes the trap replaced. Hardware: empty.
        [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t> {
            return {s_.original.data(), s_.trap_size};
        }

        /// Writes the trap (hardware: arms the breakpoint on every thread). errc::already_enabled
        /// if it is in place. A hardware breakpoint that cannot be armed on every thread is armed
        /// on none; a thread that reached it meanwhile may have run the callback.
        [[nodiscard]] auto enable() -> std::expected<void, error> {
            if (s_.rec == nullptr) {
                return make_error(errc::invalid_argument);
            }
            if (s_.enabled) {
                return make_error(errc::already_enabled, s_.target);
            }
            if (auto r = detail::bp::ensure_handler(); !r) {
                return r;
            }
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            if (s_.kind == breakpoint_kind::hardware) {
                // Armed before the first thread can trap on it. A thread may trap even if the
                // arming fails in the end, so from here on one may be in the slot.
                s_.was_enabled = true;
                s_.rec->armed.store(true);
                if (auto r = detail::bp::hw_arm(*s_.rec, s_.opts); !r) {
                    s_.rec->armed.store(false);
                    return r;
                }
                s_.enabled = true;
                return {};
            }
#endif
            // Counted as possibly in memory, and armed, before the trap exists: a thread that
            // traps on it finds it armed, or at least knows whose trap it is.
            s_.rec->trap_writes.fetch_add(1);
            s_.rec->armed.store(true);
            const std::span<const std::uint8_t> bytes {s_.trap.data(), s_.trap_size};
            if (auto r = write_frozen({}, bytes); !r) {
                s_.rec->armed.store(false);
                s_.rec->trap_writes.fetch_add(1);
                return r;
            }
            s_.enabled     = true;
            s_.was_enabled = true;
            Policies::observer::on_patch(s_.rec->trap_address,
                                         original_bytes(),
                                         bytes,
                                         patch_kind::breakpoint);
            return {};
        }

        /// Writes the original bytes back and moves every thread that is in the slot back to
        /// the target (hardware: disarms the breakpoint on every thread; a thread in the slot
        /// runs on through it). errc::not_enabled if the trap is not in place. A thread that
        /// trapped just before may still run the callback once. Hardware on Windows: if the
        /// threads cannot be suspended, or the table of threads a freeze wrote cannot take them
        /// (errc::not_enough_space; see the class description's errors), the hook is disabled
        /// all the same but the error is returned; threads that still have the register run the
        /// instruction unhooked at their next hit, which clears it or sets it to the hook armed
        /// in its slot by then.
        [[nodiscard]] auto disable() -> std::expected<void, error> {
            if (s_.rec == nullptr) {
                return make_error(errc::invalid_argument);
            }
            if (!s_.enabled) {
                return make_error(errc::not_enabled, s_.target);
            }
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            if (s_.kind == breakpoint_kind::hardware) {
                auto r = detail::bp::hw_disarm(*s_.rec, s_.opts);
                s_.rec->armed.store(false);
                s_.enabled = false;
                return r;
            }
#endif
            if (auto r = write_frozen({s_.back_maps.data(), s_.back_count}, original_bytes()); !r) {
                return r;
            }
            // Unarmed after the instruction is back, so a thread that trapped before the write
            // and looks the hook up after this re-executes the restored instruction. Only then
            // is the trap counted as gone: from here on a trap at the address is not the
            // hook's.
            s_.rec->armed.store(false);
            s_.rec->trap_writes.fetch_add(1);
            s_.enabled = false;
            Policies::observer::on_unpatch(s_.rec->trap_address,
                                           original_bytes(),
                                           patch_kind::breakpoint);
            return {};
        }

        [[nodiscard]] auto enabled() const -> bool { return s_.enabled; }
        /// Arms an enabled hardware breakpoint on threads that have not got it: on Windows the
        /// threads created since it was enabled, and those that lost it as they started. A thread
        /// that has not started yet can lose it again, so call this once the new threads run. On
        /// Linux, where every thread has it, and for a software or disabled hook, a no-op.
        [[nodiscard]] auto refresh() -> std::expected<void, error> {
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            if (s_.rec == nullptr || s_.kind != breakpoint_kind::hardware || !s_.enabled) {
                return {};
            }
            return detail::bp::hw_refresh(*s_.rec, s_.opts);
#else
            return {};
#endif
        }

        /// Disables, waits for the callbacks in flight, frees everything and leaves an empty
        /// hook; see the class description for what is leaked instead when that cannot be
        /// done.
        void reset() {
            const state s = std::exchange(s_, {});
            const box   b = std::exchange(box_, {});
            if (s.rec == nullptr) {
                destroy(b);
                return;
            }
            if (s.enabled) {
                s_                  = s;
                const bool disabled = disable().has_value();
                s_                  = {};
                if (!disabled && s.kind == breakpoint_kind::software) {
                    // The trap is still there and still dispatches to the record.
                    return;
                }
            }
            detail::bp::retract(*s.rec);
            if (detail::bp::inside_own_callback(*s.rec)) {
                // The handler under this call still uses the record and resumes into the slot.
                return;
            }
            detail::bp::wait_idle(*s.rec);
            if (s.slot.exec != 0 && can_free_slot(s)) {
                Policies::alloc::free(s.slot);
            }
            destroy(b);
            std::destroy_at(s.rec);
            current_heap().deallocate(s.rec,
                                      sizeof(detail::bp::record),
                                      alignof(detail::bp::record));
        }

        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return s_.rec != nullptr; }

      private:
        /// A heap-allocated callable and the function that destroys and frees it.
        struct box {
            void *object {};
            void (*destroy)(void *) {};
        };

        struct state {
            /// Heap-allocated, so the handler's pointer survives a move of the hook.
            detail::bp::record                          *rec {};
            std::uintptr_t                               target {};
            alloc::allocation                            slot {};
            decltype(detail::breakpoint_plan::trap)      trap {};
            decltype(detail::breakpoint_plan::original)  original {};
            std::size_t                                  trap_size {};
            decltype(detail::breakpoint_plan::back_maps) back_maps {};
            std::uint8_t                                 back_count {};
            breakpoint_kind                              kind {};
            bool                                         enabled {};
            /// Whether the trap was ever written, so a thread may be in the slot.
            bool was_enabled {};
            /// The slot holds an instruction that leaves a slot address behind; never freed.
            bool    slot_pinned {};
            options opts {};
        };

        static void SHNG_MID_CC call_fn(context &ctx, void *user) {
            reinterpret_cast<mid_fn>(user)(ctx);
        }

        template<class T>
        static void SHNG_MID_CC call_box(context &ctx, void *user) {
            (*static_cast<T *>(user))(ctx);
        }

        template<class T>
        static void destroy_box(void *object) {
            std::destroy_at(static_cast<T *>(object));
            current_heap().deallocate(object, sizeof(T), alignof(T));
        }

        /// The first real-time signal, counted from SIGRTMIN, the probe may take.
        static auto signal_offset() -> int {
            if constexpr (requires { Policies::threads::signal_offset; }) {
                return Policies::threads::signal_offset;
            } else {
                return 0;
            }
        }

        /// Whether no thread can still be in, or on its way into, the slot of the retracted
        /// and idle hook `s`. Moves the threads that are in it back to the target.
        static auto can_free_slot(const state &s) -> bool {
            if (!s.was_enabled) {
                return true;
            }
            if (s.slot_pinned) {
                return false;
            }
            const std::span<const threads::ip_map> maps {s.back_maps.data(), s.back_count};
            // No thread that left the handler for the slot returns into it any more...
            if (!detail::bp::settle(
                    *s.rec,
                    {.begin = s.slot.exec, .end = s.slot.exec + s.slot.size, .maps = maps},
                    signal_offset(),
                    s.opts)) {
                return false;
            }
            // ...so a thread still in it runs there with its own mask, and a freeze finds it at
            // one of the slot's instruction boundaries.
            auto nothing = [] -> std::expected<void, error> {
                return {};
            };
            return Policies::threads::template run_frozen<typename Policies::memory>(maps,
                                                                                     nothing,
                                                                                     s.opts)
                .has_value();
        }

        static void destroy(const box &b) {
            if (b.object != nullptr) {
                b.destroy(b.object);
            }
        }

        /// The address the trap for `target` is written at.
        static auto trap_address_of(std::uintptr_t target) -> std::uintptr_t {
#ifdef SHNG_ARCH_ARM32
            return target & ~std::uintptr_t {1};
#else
            return target;
#endif
        }

        /// Takes ownership of `b`, which is destroyed on failure.
        static auto create_with(
            void *target, mid_user_fn fn, void *user, box b, const options &o, breakpoint_kind kind)
            -> std::expected<breakpoint_hook, error> {
            // Destroyed on every failure below, which frees whatever it holds by then.
            breakpoint_hook out;
            out.box_     = b;
            const auto t = reinterpret_cast<std::uintptr_t>(target);
            if (t == 0) {
                return make_error(errc::invalid_argument, t);
            }
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
            if (kind != breakpoint_kind::software && kind != breakpoint_kind::hardware) {
#else
            if (kind != breakpoint_kind::software) {
#endif
                return make_error(errc::invalid_argument, t);
            }

            // NOLINTNEXTLINE(misc-const-correctness)
            void *space =
                current_heap().allocate(sizeof(detail::bp::record), alignof(detail::bp::record));
            if (space == nullptr) {
                return make_error(errc::bad_allocation);
            }
            // Owned by the hook and freed in reset().
            // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
            auto *rec         = ::new (space) detail::bp::record {};
            rec->fn           = fn;
            rec->user         = user;
            rec->trap_address = trap_address_of(t);
            rec->kind         = kind;
            rec->thumb        = rec->trap_address != t;
            // Published before the target is decoded, so a target that already holds another
            // hook's trap is refused instead of analysed.
            if (auto r = detail::bp::publish(*rec); !r) {
                std::destroy_at(rec);
                current_heap().deallocate(rec,
                                          sizeof(detail::bp::record),
                                          alignof(detail::bp::record));
                return std::unexpected {r.error()};
            }
            out.s_.rec    = rec;
            out.s_.target = t;
            out.s_.kind   = kind;
            out.s_.opts   = o;

            const auto a = detail::analyze_breakpoint(t);
            if (!a) {
                return std::unexpected {a.error()};
            }
            // Where the slot needs no return trap first, then wherever it works.
            auto mem = a->preferred_range.lo < a->preferred_range.hi
                           ? Policies::alloc::allocate(a->slot_size, a->preferred_range, o)
                           : Policies::alloc::allocate(a->slot_size, a->slot_range, o);
            if (!mem && a->preferred_range.lo < a->preferred_range.hi) {
                mem = Policies::alloc::allocate(a->slot_size, a->slot_range, o);
            }
            if (!mem) {
                return std::unexpected {mem.error()};
            }
            out.s_.slot     = *mem;
            const auto plan = detail::plan_breakpoint(*a, *mem);
            if (!plan) {
                return std::unexpected {plan.error()};
            }
            std::memcpy(reinterpret_cast<void *>(mem->write), plan->slot.data(), plan->slot_size);
            os::flush_icache(mem->exec, plan->slot_size);
            rec->slot_entry    = plan->slot_entry;
            rec->resume        = plan->resume;
            rec->return_trap   = plan->return_trap;
            rec->branch_trap   = plan->branch_trap;
            rec->branch_target = plan->branch_target;
            if (kind == breakpoint_kind::software) {
                out.s_.trap      = plan->trap;
                out.s_.original  = plan->original;
                out.s_.trap_size = plan->trap_size;
                rec->in_two_byte_int3.store(plan->in_two_byte_int3);
            }
            out.s_.back_maps   = plan->back_maps;
            out.s_.back_count  = plan->back_count;
            out.s_.slot_pinned = plan->slot_pinned;

            if (!o.start_disabled) {
                if (auto r = out.enable(); !r) {
                    return std::unexpected {r.error()};
                }
            }
            return out;
        }

        auto write_frozen(std::span<const threads::ip_map> maps,
                          std::span<const std::uint8_t>    bytes) -> std::expected<void, error> {
            if constexpr (requires { Policies::memory::prepare(); }) {
                Policies::memory::prepare();
            }
            const auto address = s_.rec->trap_address;
            auto       write   = [&] -> std::expected<void, error> {
                return Policies::memory::write(address, bytes);
            };
            return Policies::threads::template run_frozen<typename Policies::memory>(maps,
                                                                                     write,
                                                                                     s_.opts);
        }

        state s_ {};
        box   box_ {};
    };
} // namespace shng
