#pragma once

#include <cstdint>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/detail/breakpoint.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>

// Whether this OS and architecture have a trap handler and a context conversion.
#if defined(SHNG_OS_LINUX) && (defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64))
// Selects code at preprocessing time.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define SHNG_DETAIL_BP_HANDLER 1
#    include <ucontext.h>
#endif

/// The handler's side of the breakpoint registry. Everything here is async-signal-safe: it
/// takes no lock, touches no heap and reads only the constinit registry and the records it
/// points to.
namespace shng::detail::bp {
    /// What the registry knows about a trap address.
    enum class lookup : std::uint8_t {
        /// An armed hook: run its callback. The record is counted in its `active`.
        dispatch,
        /// A hook that is not armed. A trap taken there is stale if the instruction is back,
        /// and otherwise the hook's own or somebody else's, by `found::trap_writes`.
        unarmed,
        /// No hook now, but the last one an entry held was at this address.
        retired,
        /// Nothing is known about the address.
        unknown,
    };

    struct found {
        lookup  state {lookup::unknown};
        record *rec {};
        /// lookup::unarmed: the record's `trap_writes`, read after `armed`.
        std::uint32_t trap_writes {};
    };

    /// Counts publish() calls, twice each: odd while one is in progress. Two equal even
    /// readings mean no record entered the registry in between, so what two acquire() calls
    /// between them saw at one address is one record, or none.
    auto publications() -> std::uint32_t;

    /// Looks `trap_address` up. For lookup::dispatch the record is counted in its `active`, so
    /// the hook cannot free it, and the caller calls release() once it is done with the record
    /// and the thread's context; otherwise `rec` is null.
    auto acquire(std::uintptr_t trap_address) -> found;

    /// Ends what acquire() began. The last thing the handler does with `r`.
    void release(record &r);

    /// Records that the calling thread is about to leave the handler toward the slot of `r`,
    /// for settle(). Called while `r` is still counted and with every signal blocked, so the
    /// mark is never visible on a thread that could still take a signal before it has left.
    /// The mark stays until answer_probe() clears it or the thread's next callback.
    void begin_exit(record &r);

    /// The probe handler's work, on the thread that took the probe; `ip` is where the context
    /// it interrupted resumes. If the thread is marked for the record that is settling: when
    /// `ip` is outside that record's slot the mark is cleared; when it is at a boundary the
    /// slot's maps cover, `move` is called with the address to resume at instead and then the
    /// mark is cleared; otherwise the mark stays. Does nothing for any other thread, and when
    /// no record is settling. settle() does not return while a call is in progress.
    void answer_probe(std::uintptr_t ip, function_ref<void(std::uintptr_t)> move);

    enum class probe_result : std::uint8_t {
        /// Queued: the thread calls answer_probe() when it takes it.
        sent,
        /// The thread no longer exists.
        gone,
        /// Not queued now (no probe signal claimed, or the OS refused); may be tried again.
        failed,
    };

    /// Whether the bytes at `address` are this architecture's breakpoint trap.
    auto is_trap(std::uintptr_t address) -> bool;

#ifdef SHNG_DETAIL_BP_HANDLER
    /// The register state the OS saved for the trapped thread.
    using native_context = ucontext_t;

    /// Fills `ctx` from `native` for the callback: every field the mid-hook context documents,
    /// with pc (x86: rip/eip) set to `slot_entry` and, on x86, trampoline_rsp/trampoline_esp
    /// pointing at it. Fields the OS context does not carry read as zero. Defined per OS and
    /// architecture.
    void load(const native_context &native, context &ctx, std::uintptr_t slot_entry);

    /// Writes `ctx` back to `native`: every field load() filled except the stack pointer, with
    /// the thread resuming at ctx's pc. Defined per OS and architecture.
    void store(const context &ctx, native_context &native);

    /// Sets the stack pointer `native` resumes with. Defined per OS and architecture.
    void set_sp(native_context &native, std::uintptr_t sp);

    /// Claims the probe signal for one settle() and installs the handler that calls
    /// answer_probe() on it; false if no signal is free. The caller holds the freeze lock from
    /// before this until after close_probe(). Defined per OS.
    auto open_probe(int signal_offset) -> bool;

    /// Ends what open_probe() began: no probe queued before this call is delivered after it,
    /// and the signal has the action it had before. Defined per OS.
    void close_probe();

    /// Queues the probe to thread `tid`; `failed` unless a probe signal is claimed. Defined
    /// per OS.
    auto send_exit_probe(std::uint32_t tid) -> probe_result;

    /// Whether thread `tid` no longer exists. Defined per OS.
    auto thread_gone(std::uint32_t tid) -> bool;

    /// Runs the callback of `r`, which the caller holds through acquire(), on the trapped
    /// thread: load, callback, store, with the mid-hook resume rules. On x86, a
    /// trampoline_rsp/trampoline_esp the callback pointed at another slot S resumes at `*S`
    /// with the stack pointer just above S; otherwise the stack pointer is left as the OS
    /// saved it.
    void dispatch(record &r, native_context &native);
#endif
} // namespace shng::detail::bp
