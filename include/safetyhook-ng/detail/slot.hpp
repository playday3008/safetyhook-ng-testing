#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

namespace shng::detail {
    /// A memory policy's protect and restore, passed to the slot engine so it stays a
    /// non-template, and the bound on the wait for the freeze lock (options::lock_timeout_ms).
    struct slot_io {
        function_ref<std::expected<memory::restore_token, error>(
            std::uintptr_t, std::size_t, os::access)>
                                                          protect;
        function_ref<void(const memory::restore_token &)> restore;
        std::uint32_t                                     lock_timeout_ms;
    };

    /// Reads the `width`-byte word at `slot`, 4 or the size of a pointer, with an acquire load.
    /// On x86 and x64 a 4-byte word may be at any alignment (lld-link can leave an export
    /// address table unaligned); within a cache line it is read with one load, which x86 does
    /// atomically. Across a line it is read as the two aligned words it straddles, re-reading
    /// the first until it is unchanged around the read of the second; a writer that changed
    /// the first word and changed it back (A-B-A) within those loads would go unnoticed and
    /// could yield a torn value. Slot words change only through hook install and reset, so
    /// this needs two such writes to one word racing the load. A pointer-sized word must be
    /// naturally aligned; on x86, where both are 4 bytes, the caller checks pointer alignment.
    /// Fails with errc::invalid_argument for a null slot, another width, a misaligned slot that is
    /// not allowed, or one with a byte outside a mapped, readable region, and with the query error
    /// if the region cannot be queried.
    SHNG_API auto slot_load(std::uintptr_t slot, std::size_t width)
        -> std::expected<std::uintptr_t, error>;

    /// Writes `desired` into the pointer-sized word at `slot` if it holds `expected`, with a
    /// release compare-exchange. The page gains read and write access through `io.protect` for
    /// the exchange, and `io.restore` puts its protection back. The query, protect, exchange and
    /// restore all run under the process-wide freeze lock (detail/freeze_lock.hpp), so two
    /// slots on one page, or a slot and a frozen code write on that page, never interleave their
    /// protection changes. Returns true if the slot was swapped, false if it held something
    /// else. Fails with errc::invalid_argument for a null, misaligned or unmapped slot, with
    /// errc::thread_freeze_failed if the freeze lock is not free within `io.lock_timeout_ms`,
    /// and with the query or protect error otherwise.
    SHNG_API auto slot_cas(std::uintptr_t slot,
                           std::uintptr_t expected,
                           std::uintptr_t desired,
                           const slot_io &io) -> std::expected<bool, error>;

    /// slot_cas for a 4-byte word, such as an export address table RVA. On x86 and x64 the word
    /// may be at any alignment; a misaligned one is swapped with `lock cmpxchg`, which is
    /// atomic at any alignment. A word that crosses a 64-byte cache line makes that a split
    /// lock: it stalls every core's memory access, and a Linux kernel booted with
    /// split_lock_detect=fatal sends SIGBUS for it. That cost falls on hook install and reset
    /// only. A word straddling two pages has both made writable.
    SHNG_API auto slot_cas32(std::uintptr_t slot,
                             std::uint32_t  expected,
                             std::uint32_t  desired,
                             const slot_io &io) -> std::expected<bool, error>;
} // namespace shng::detail
