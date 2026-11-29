#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/patch.hpp>

// The AArch64 half of the inline engine, as pure computation on bytes already read, so test
// builds run it on every host. detail::analyze_inline and detail::plan_inline call it on ARM64.
namespace shng::detail::arm64 {
    /// `BTI jc`: original_entry is reached through BLR (user code calling original()) or BR.
    inline constexpr std::uint32_t k_bti_jc = 0xD503'24DFU;

    /// detail::analyze_inline for the instruction bytes `code` read at `target`.
    /// trampoline_range is +/-128 MiB around the stolen bytes, less the trampoline size, for
    /// rel32 (both the patch and the jump back are `B imm26`), narrowed so that the target of
    /// every B and conditional branch among them is in B reach too, and anywhere for
    /// abs_indirect. A `BTI c`/`j`/`jc` at `target` is kept and stealing starts after it; a
    /// `PACIASP`/`PACIBSP` there is stolen with the instructions after it, the patch then
    /// needing one word more for the `BTI c` that plan() puts in its place.
    auto analyze(std::uintptr_t                target,
                 jump_form                     form,
                 bool                          allow_scratch_clobber,
                 std::span<const std::uint8_t> code) -> std::expected<inline_analysis, error>;

    /// detail::plan_inline. The original bytes are taken from the decoded instructions, so
    /// nothing is read at the target. Fails with errc::invalid_argument for an empty analysis,
    /// a null destination or a null or unaligned trampoline; with errc::ip_relative_out_of_range
    /// if the patch or the jump back does not reach and no x16 form is allowed; with the
    /// relocator's error; and with errc::not_enough_space if the trampoline is too small.
    auto plan(const inline_analysis &a, std::uintptr_t destination, const alloc::allocation &t)
        -> std::expected<inline_plan, error>;
} // namespace shng::detail::arm64
