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
    /// non-template.
    struct slot_io {
        function_ref<std::expected<memory::restore_token, error>(
            std::uintptr_t, std::size_t, os::access)>
                                                          protect;
        function_ref<void(const memory::restore_token &)> restore;
    };

    /// Reads the `width`-byte word at `slot`, 4 or the size of a pointer, with an acquire load.
    /// Fails with errc::invalid_argument for a null slot, another width, a slot not aligned to
    /// `width`, or one that is not in a mapped, readable region, and with the query error if the
    /// region cannot be queried.
    SHNG_API auto slot_load(std::uintptr_t slot, std::size_t width)
        -> std::expected<std::uintptr_t, error>;

    /// Writes `desired` into the pointer-sized word at `slot` if it holds `expected`, with a
    /// release compare-exchange. The page gains read and write access through `io.protect` for
    /// the exchange, and `io.restore` puts its protection back. Returns true if the slot was
    /// swapped, false if it held something else. Fails with errc::invalid_argument for a null,
    /// misaligned or unmapped slot, and with the query or protect error otherwise.
    SHNG_API auto slot_cas(std::uintptr_t slot,
                           std::uintptr_t expected,
                           std::uintptr_t desired,
                           const slot_io &io) -> std::expected<bool, error>;

    /// slot_cas for a 4-byte word, such as an export address table RVA.
    SHNG_API auto slot_cas32(std::uintptr_t slot,
                             std::uint32_t  expected,
                             std::uint32_t  desired,
                             const slot_io &io) -> std::expected<bool, error>;
} // namespace shng::detail
