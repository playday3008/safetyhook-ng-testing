#pragma once

#include <cstddef>
#include <cstdint>

#include <optional>
#include <span>

#include <shng/config.hpp>
#include <shng/context.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/detail/function_ref.hpp>
#include <shng/options.hpp>

// Whether this OS and architecture have a trap handler and a context conversion.
#if ((defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD) || defined(SHNG_OS_WINDOWS)) && \
     (defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64))) ||  \
    ((defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)) &&                             \
     (defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)))
// Selects code at preprocessing time.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define SHNG_DETAIL_BP_HANDLER 1
#    if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
// Whether a slot can end in a return trap (or hold a branch trap).
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#        define SHNG_DETAIL_BP_RETURN_TRAPS 1
#    endif
#    ifdef SHNG_OS_WINDOWS
#        include <windows.h>
#    else
#        include <ucontext.h>
#    endif
#endif

/// The handler's side of the breakpoint registry. Everything here is async-signal-safe: it
/// takes no lock, touches no heap and reads only the constinit registry and the records it
/// points to.
namespace shng::detail::bp {
    /// Software hook removals whose address the registry remembers: the evidence that a trap
    /// at an address with no hook is a stale one of a removed hook.
    inline constexpr std::size_t k_max_tombstones = 256;

    /// What the registry knows about a trap address.
    enum class lookup : std::uint8_t {
        /// An armed hook: run its callback. The record is counted in its `active`.
        dispatch,
        /// A hook that is not armed. A trap taken there is stale if the instruction is back,
        /// and otherwise the hook's own or somebody else's, by `found::trap_writes`.
        unarmed,
        /// No hook of this kind now, but a software hook at this address was among the last
        /// k_max_tombstones removed.
        retired,
        /// Nothing is known about the address.
        unknown,
    };

    struct found {
        lookup  state {lookup::unknown};
        record *rec {};
        /// lookup::unarmed: the record's `trap_writes`, read after `armed`.
        std::uint32_t trap_writes {};
        /// lookup::unarmed and lookup::retired: the hook at the address found it inside a
        /// two-byte `INT 3` (record::in_two_byte_int3).
        bool in_two_byte_int3 {};
    };

    /// Counts publish() calls, twice each: odd while one is in progress. Two equal even
    /// readings mean no record entered the registry in between, so what two acquire() calls
    /// between them saw at one address is one record, or none.
    auto publications() -> std::uint32_t;

    /// Looks `trap_address` up among the hooks of `kind`; a hook of the other kind there is not
    /// seen. For lookup::dispatch the record is counted in its `active`, so the hook cannot free
    /// it, and the caller calls release() once it is done with the record and the thread's
    /// context; otherwise `rec` is null. Only a software hook leaves the address behind when it
    /// is retracted (lookup::retired).
    auto acquire(std::uintptr_t trap_address, breakpoint_kind kind = breakpoint_kind::software)
        -> found;

    /// Ends what acquire() began. The last thing the handler does with `r`.
    void release(record &r);

    /// Records that the calling thread is about to leave the handler toward the slot of `r`,
    /// for settle(), and keeps the slot's return and branch traps for return_destination().
    /// Called while `r` is still counted. POSIX: with every signal blocked, so
    /// the mark is never visible on a thread that could still take a signal before it has
    /// left; the mark stays until answer_probe() clears it or the thread's next callback.
    /// Windows: the mark stays until settle() clears it or the thread's next begin_exit().
    void begin_exit(record &r);

    /// What the trap handler does with a trap.
    enum class verdict : std::uint8_t {
        /// An armed hook owns it: run its callback. `rec` is held as by acquire().
        run,
        /// A breakpoint hook's own trap that is stale (the instruction is back) or cannot be
        /// told from one while the hook is enabled, disabled, created or removed under the
        /// handler: resume at the trap address. The thread runs the restored instruction, or
        /// takes the trap again and is judged afresh.
        resume,
        /// Certainly not a breakpoint hook's: pass it to whoever handled traps before.
        pass,
        /// ARM64 and RV64: a slot's return or branch trap, on the thread's way out of the
        /// slot: continue at `to`.
        leave,
    };

    struct resolution {
        verdict what {verdict::pass};
        record *rec {};
        /// verdict::leave: where the thread continues.
        std::uintptr_t to {};
    };

    /// The address of the trap instruction a trap address names: on ARM32, where bit 0 of a
    /// trap address is the state the trap was taken in (set for Thumb), with that bit clear;
    /// elsewhere the address itself.
    constexpr auto trap_code(std::uintptr_t trap_address) -> std::uintptr_t {
#ifdef SHNG_ARCH_ARM32
        return trap_address & ~std::uintptr_t {1};
#else
        return trap_address;
#endif
    }

    /// Decides what a trap taken at `trap_address` is. Looks the address up twice around
    /// reading the instruction there, since a hook is armed before its trap is written; a
    /// trap byte no armed hook owned at either look is passed on only if nothing changed in
    /// the registry or in the hook at that address meanwhile. An armed hook is found before
    /// anything is read. A trap whose instruction cannot be read (unmapped since,
    /// inaccessible or execute-only) is passed on. ARM64 and RV64: a slot's return or branch
    /// trap is verdict::leave, known by return_destination(), which reads no memory, before
    /// the lookup, and by return_literal() only once the first lookup found no armed hook.
    /// `trapped_sp` is the stack pointer of the context that took the trap; it tells one
    /// signal frame of a thread from a nested one. x86: a two-byte `INT 3` reported at
    /// `trap_address` is passed on unless the hook there found it when it was planned
    /// (found::in_two_byte_int3); then it may be that hook's stale trap.
    auto resolve(std::uintptr_t trap_address, std::uintptr_t trapped_sp) -> resolution;

#ifndef SHNG_OS_WINDOWS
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

#endif

    /// The smallest page size of any system this runs on: whether memory can be read changes
    /// only at a multiple of it.
    inline constexpr std::uintptr_t k_min_page = 0x1000;

    /// Copies up to `out.size()` bytes from `address` without faulting; returns how many were
    /// readable before the first byte that is not (0 if that is the first). Async-signal-safe;
    /// on FreeBSD it may change errno, which the trap handler saves and restores. Defined per
    /// OS.
    auto peek(std::uintptr_t address, std::span<std::uint8_t> out) -> std::size_t;

    /// Whether `bytes`, read from trap_code(address), start with this architecture's breakpoint
    /// trap, anybody's (ARM32: any UDF, decoded in the state bit 0 of `address` names). Too few
    /// bytes for the instruction is not a trap.
    auto is_trap(std::uintptr_t address, std::span<const std::uint8_t> bytes) -> bool;

    /// is_trap() on the bytes peek() reads at trap_code(address); false if none can be read.
    auto is_trap(std::uintptr_t address) -> bool;

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    /// Whether the trap the system reports at an address is a two-byte `INT 3` (CD 03) whose
    /// `03` is at that address, given the byte before it and the byte at it: the system
    /// reports it as it reports an `INT3` there. The byte before is left out when it is on
    /// another k_min_page page, so one that starts on the page before is not seen; with only
    /// the byte at the address it is not one.
    auto is_two_byte_int3(std::span<const std::uint8_t> before_and_at) -> bool;

    /// is_two_byte_int3() on the bytes peek() reads around `address`. Asked of a target by
    /// the planner before any trap is written there.
    auto is_two_byte_int3_at(std::uintptr_t address) -> bool;
#endif

#ifdef SHNG_DETAIL_BP_RETURN_TRAPS
    /// Where a thread that took a trap at `trap` continues if that is one of the return and
    /// branch traps its own tracking entry holds, else 0.
    ///
    /// begin_exit() filled the entry from the record whose slot the thread left the handler
    /// for: a thread gets into a slot only that way, and this reads neither the record nor
    /// the slot. Taking one clears both, which the thread's next way into a slot fills again.
    /// Neither may still exist: once the thread is in this handler, a probe it answers here
    /// finds it outside the slot, and the slot may be freed under the handler. A thread that
    /// had no entry when it left (more than k_max_threads tracked; the record is then marked
    /// untracked and its slot never freed) is known by the trap itself: resolve() reads it
    /// with return_literal().
    auto return_destination(std::uintptr_t trap) -> std::uintptr_t;

    /// Copies the return and branch traps of the slot of `r` into the calling thread's
    /// tracking entry, as begin_exit() does, without marking the thread as leaving; false if
    /// the thread has no entry and none can be claimed.
    auto keep_exit_traps(const record &r) -> bool;

    /// The destination stored in the return trap at `address` (`BRK` with the return
    /// immediate, then the marker, then the literal), or 0 if the bytes there are not one.
    /// Defined per architecture.
    auto return_literal(std::uintptr_t address) -> std::uintptr_t;
#endif

    /// Threads that can be tracked at once: each thread that takes a breakpoint trap keeps
    /// one tracking entry. One beyond that runs its callback untracked: inside_own_callback()
    /// does not see it, and the slot of a hook it resumes into is leaked rather than freed.
    inline constexpr std::size_t k_max_threads = 1024;

#ifdef SHNG_DETAIL_BP_HANDLER
    /// The register state the OS saved for the trapped thread.
#    ifdef SHNG_OS_WINDOWS
    using native_context = CONTEXT;
#    else
    using native_context = ucontext_t;
#    endif

    /// The calling thread's tracking entry.
    struct tracked {
        /// Below k_max_threads; the thread keeps it for its lifetime.
        std::size_t index {};
        /// Whether this call claimed the entry, so whatever is kept per index elsewhere is a
        /// dead thread's, or nothing.
        bool fresh {};
    };

    /// The calling thread's tracking entry, claimed if it has none; empty if every entry
    /// belongs to a live thread.
    auto own_thread() -> std::optional<tracked>;

    /// The id of the thread that owns tracking entry `index` if it is marked as leaving
    /// toward `r`, else 0.
    auto marked_thread(std::size_t index, const record &r) -> std::uint32_t;

    /// Clears the mark of tracking entry `index` if it is still `r`.
    void clear_mark(std::size_t index, const record &r);

    /// settle()'s work once some thread other than the caller is marked for `r`, with the
    /// freeze lock held: true once no marked thread can still return into the slot. Defined
    /// per mechanism: the probe signal on POSIX, suspension on Windows.
    auto settle_marked(const record &r, const slot_exit &slot, int signal_offset, const options &o)
        -> bool;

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

    /// The stack pointer `native` was saved with. Defined per OS and architecture.
    auto get_sp(const native_context &native) -> std::uintptr_t;

#    ifndef SHNG_OS_WINDOWS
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

    /// In the child of fork(): if the trap handler was being installed at the fork, puts back
    /// the actions of the signals it had replaced so far and leaves it not installed, for the
    /// child's next ensure_handler(). Async-signal-safe. Defined per OS.
    void handler_after_fork_child();

#    endif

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
