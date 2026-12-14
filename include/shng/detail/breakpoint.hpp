#pragma once

#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/mid_hook.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

namespace shng {
    /// How a breakpoint hook traps execution at its target.
    enum class breakpoint_kind : std::uint8_t {
#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
        /// A CPU debug register; no code is written. Only where SHNG_HAS_HARDWARE_BREAKPOINTS
        /// is defined.
        hardware = 1,
#endif
        /// A trap instruction written over the start of the target.
        software = 0,
    };
} // namespace shng

/// What breakpoint_hook shares with the process-wide trap handler.
namespace shng::detail::bp {
    /// Most breakpoint hooks, software and hardware, that can exist in one process at a time.
    inline constexpr std::size_t k_max_breakpoints = 256;

    /// Most threads one hardware breakpoint hook arms directly on Linux: those that exist when
    /// it is enabled and those created while it is being enabled that its listings find.
    /// Threads created later by armed threads inherit it and are not counted.
    inline constexpr std::size_t k_max_hw_threads = 4096;

    /// What arms a hardware breakpoint on the OS; defined per OS.
    struct hw_events;

    /// One breakpoint hook as the trap handler sees it. The hook owns the record and keeps it
    /// at one address from publish() until retract() and wait_idle() have returned. Every field
    /// but the atomics is written only while the record is unarmed and no thread is inside its
    /// callback.
    struct record {
        mid_user_fn fn {};
        void       *user {};
        /// Address of the trap instruction (ARM32: bit 0 clear).
        std::uintptr_t trap_address {};
        /// Where a trapped thread resumes: the hooked instruction's out-of-line copy.
        std::uintptr_t slot_entry {};
        /// `target + length`, where the slot's way back continues.
        std::uintptr_t resume {};
        /// Address of the slot's return trap, 0 if the slot ends in a branch.
        std::uintptr_t return_trap {};
        /// Address of the slot's branch trap (ARM64 and RV64: the hooked branch taken, beyond
        /// B or JAL reach), 0 if there is none; and where it continues.
        std::uintptr_t branch_trap {};
        std::uintptr_t branch_target {};
        /// Threads between finding this record in the handler and leaving the handler.
        std::atomic<std::uint32_t> active {0};
        /// Whether the trap is, or is about to be, in place. A trap taken while this is false
        /// is stale: the thread re-executes the restored instruction.
        std::atomic<bool> armed {false};
        /// Set when a thread left the handler toward the slot without being recorded, so
        /// settle() can never say the slot is free of it.
        std::atomic<bool> untracked {false};
        /// Odd while the hook's trap may be in memory: incremented before the trap is written
        /// and again once the original bytes are back (or the write failed). A trap at this
        /// address while the hook is not armed is the hook's own, still being written or
        /// removed, exactly when this is odd or changes while the handler looks; otherwise
        /// somebody else's.
        std::atomic<std::uint32_t> trap_writes {0};
        /// Software, x86: the hook found its trap address inside a two-byte `INT 3` (`CD 03`)
        /// when it was planned, so a `CD 03` reported there may be its own stale trap. Atomic
        /// because the record is published before it is filled in.
        std::atomic<bool> in_two_byte_int3 {false};
        breakpoint_kind   kind {};
        /// Hardware, ARM32: the target is Thumb code.
        bool thumb {};
        /// Hardware, Linux: what arms the breakpoint while it is armed, else null. Owned by
        /// hw_arm() and hw_disarm(); the handler never reads it.
        hw_events *events {};
    };

    /// The slot of a record, for settle(): its address range and the maps that move a thread
    /// from each of its instruction boundaries back to the original code.
    struct slot_exit {
        std::uintptr_t                   begin {};
        std::uintptr_t                   end {};
        std::span<const threads::ip_map> maps;
    };

    /// Enters `r` into the registry under `r.trap_address`, which must be set. From then on a
    /// trap at that address finds `r`, and dispatches to it once `r.armed` is set. Fails with
    /// errc::invalid_argument if the address already has a record (or is 0) and with
    /// errc::not_enough_space once k_max_breakpoints records are published. POSIX: registers
    /// the registry's fork handlers the first time, and fails with errc::bad_allocation
    /// (ENOMEM) or errc::not_supported, with the error in `os_code`, if pthread_atfork does.
    SHNG_API auto publish(record &r) -> std::expected<void, error>;

    /// Removes `r` from the registry and waits for every handler that is looking it up, so
    /// that afterwards a handler either never sees `r` or is counted in `r.active`. A no-op for
    /// a record that is not published.
    SHNG_API void retract(record &r);

    /// Waits until no thread is counted in `r.active`. With `r` retracted, the count cannot
    /// rise again, so `r` and what it points to are then out of every handler's reach. A thread
    /// that was counted may still be on its way out of the handler into the slot; settle()
    /// waits for those.
    SHNG_API void wait_idle(const record &r);

    /// After retract() and wait_idle(): makes sure that no thread that left the handler toward
    /// the slot of `r` will still return into it, so that afterwards only a thread executing
    /// in the slot with signals unblocked can be there, which a freeze that remaps `slot.maps`
    /// finds. Returns false, and the slot must then be leaked, if that is not established
    /// within `o.freeze_timeout_ms`, or cannot be at all (`r.untracked`, no free signal, the
    /// freeze lock not taken within `o.lock_timeout_ms`).
    ///
    /// POSIX. A thread on its way out has every signal blocked until the kernel restores its
    /// context and mask in one step, and it marked itself before it dropped out of `r.active`. If
    /// any thread but the caller is marked, settle(), holding the freeze lock:
    /// 1. claims a probe signal by the freeze's rule (first real-time signal in
    ///    [SIGRTMIN + signal_offset, SIGRTMAX] whose action is SIG_DFL) and installs the
    ///    probe handler on it;
    /// 2. publishes `r` and `slot` as the one settling record;
    /// 3. queues the probe to every marked thread and waits for each mark to clear, or the
    ///    thread to be gone;
    /// 4. retracts the settling record and waits for every probe handler that may have read
    ///    it;
    /// 5. discards the probes still pending and restores the signal's previous action.
    /// The probe handler acts only on a thread whose mark is the settling record: if the
    /// context it interrupted is in the slot, it moves it through `slot.maps`, and only then
    /// clears the mark (a context in the slot that no map covers keeps the mark). It can run
    /// only once the thread has signals unblocked again, which for a thread on its way out is
    /// after it has returned, possibly straight from that return, at the slot entry. A
    /// cleared mark therefore means the thread does not return into the slot. A probe that
    /// is delivered late, or while another record is settling, finds no mark that matches
    /// and does nothing. Nothing is inferred from what the OS reports about the thread. A
    /// marked thread that keeps the probe signal blocked, or is stopped or frozen, never
    /// answers, and costs the timeout and the slot. The calling thread is never waited for.
    ///
    /// Windows. The handler returns to the system, which resumes the thread later, after
    /// code of its own; where the thread's context is meanwhile says nothing. So the handler
    /// resumes a thread not at its destination but at the thread's landing, two instructions
    /// that clear the thread's in-tail flag and jump to the destination, and it marked the
    /// thread and set that flag before it dropped out of `r.active`. settle(), holding the
    /// freeze lock, suspends each marked thread but the caller in turn and reads its context,
    /// which is exact for a thread that is stopped:
    /// - the flag is set: the thread has not landed and may still come; it is resumed and
    ///   looked at again;
    /// - it stands on its landing's jump: it is where the jump leads, for what follows;
    /// - it is in the slot at an address `slot.maps` covers: it is moved through the map and
    ///   the mark cleared; at one they do not cover, it is resumed and looked at again;
    /// - anywhere else, or the thread no longer exists, or it has been marked for another
    ///   record since (it took that trap outside the slot): the mark is cleared.
    /// A thread that does not land in time costs the timeout and the slot. The calling thread
    /// is not suspended: it has left, unless its flag is set (the call comes from code the
    /// system ran on its way back from the handler), which fails at once. `signal_offset` is
    /// not used.
    SHNG_API auto
        settle(const record &r, const slot_exit &slot, int signal_offset, const options &o) -> bool;

    /// Whether the calling thread is inside the callback of `r` (at any nesting depth), where
    /// wait_idle(r) would never return.
    SHNG_API auto inside_own_callback(const record &r) -> bool;

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
    /// Arms the hardware breakpoint of `r` (kind hardware, published) on every thread of the
    /// process, so that a thread reaching `r.trap_address` traps into the handler, which runs it
    /// as for a software breakpoint once `r.armed` is set. Arms nothing and fails on any error:
    /// errc::not_supported (with the OS error in os_code where there is one) where the OS, the
    /// CPU or an emulator provides no hardware breakpoint this process can use,
    /// errc::not_enough_space when a thread has no free one (or, on Linux, the process no free
    /// file descriptor, or more than k_max_hw_threads threads have to be armed). Linux: one
    /// perf_event_open execute breakpoint per thread, which threads it creates later inherit; the
    /// table of events is allocated from the library heap; `o` is not used. Windows: one debug
    /// register, free on every thread, set on all of them from a helper thread while they are
    /// suspended as threads::win_suspend_all suspends them, within `o`'s timeouts
    /// (errc::thread_freeze_failed otherwise).
    SHNG_API auto hw_arm(record &r, const options &o) -> std::expected<void, error>;

    /// Undoes hw_arm(): afterwards no thread takes the hardware breakpoint of `r` any more, apart
    /// from a trap already taken, which the handler sees `r` unarmed for or cannot find. A no-op
    /// when `r` is not armed. Linux: always succeeds. Windows: if the threads cannot be
    /// suspended within `o`'s timeouts (or the helper thread cannot be created), fails with
    /// that error, but the debug register is freed all the same, without being cleared: the
    /// slot remembers the address among the last few it was freed from, and a thread that still
    /// has it takes its next hit as a left-over one, which runs the instruction unhooked and
    /// clears the register on that thread.
    SHNG_API auto hw_disarm(record &r, const options &o) -> std::expected<void, error>;

    /// Arms the hardware breakpoint of armed `r` on threads that have not got it. Windows:
    /// threads created since it was armed; fails as hw_arm() does, leaving the threads it
    /// armed before as they were. Elsewhere a no-op, as every thread has it.
    SHNG_API auto hw_refresh(record &r, const options &o) -> std::expected<void, error>;
#endif

    /// Installs the process-wide trap handler, once; later calls only report the first
    /// result's success. POSIX: sigaction(SIGTRAP), and on ARM32 sigaction(SIGILL), with
    /// SA_SIGINFO | SA_ONSTACK | SA_NODEFER,
    /// chaining to the action it replaced for every trap that is not a breakpoint hook's.
    /// Windows: AddVectoredExceptionHandler(1, ...), answering EXCEPTION_CONTINUE_SEARCH to
    /// every exception that is not a breakpoint hook's trap, and the memory for the threads'
    /// landings. Fails with errc::not_supported where there is no handler for this OS and
    /// architecture, or with the OS error in os_code if the handler cannot be installed.
    SHNG_API auto ensure_handler() -> std::expected<void, error>;
} // namespace shng::detail::bp
