#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/patch.hpp>

// The RV64 half of the inline engine, as pure computation on bytes already read, so test builds
// run it on every host. detail::analyze_inline and detail::plan_inline call it on RV64.
namespace shng::detail::rv64 {
    /// Bytes analyze() may need at the target: the widest patch (26), the 2 bytes a final 32-bit
    /// instruction can overhang it, and the 4-byte instruction after the stolen ones.
    inline constexpr std::size_t k_analyze_window = 32;

    /// detail::analyze_inline for the instruction bytes `code` read at `target`.
    ///
    /// The scratch register s is `scratch_register` when it is not 0, else t1 at a function
    /// entry, else none. With s, rel32 is the 8-byte `AUIPC s; JALR x0` and abs_indirect the
    /// abs_jump_size(target)-byte absolute form through s, and the jump-back register R is
    /// pick_scratch(insns, s, allow_fallbacks), with the t3..t6 fallbacks allowed only at a
    /// function entry with no `scratch_register`; it fails with errc::unsupported_instruction
    /// when R is 0. Without s, rel32 is `JAL x0` (4 bytes) with no R, and abs_indirect fails
    /// with errc::ip_relative_out_of_range.
    ///
    /// trampoline_range is +/-2 GiB (less a page and the trampoline size) around the stolen
    /// bytes for rel32 with s; +/-1 MiB (less the trampoline size) without s, narrowed so that
    /// the target of every jump and conditional branch among them is in JAL reach too, since
    /// their relocated copies cannot use R; and anywhere for abs_indirect.
    ///
    /// Fails with errc::invalid_argument for a null or odd target, hot_patch, or a
    /// `scratch_register` of 2, 3, 4 or above 31; errc::failed_to_query when `code` ends before
    /// the patch is covered, partway through an instruction included; the decoder's error;
    /// errc::not_enough_space when the function ends (or more than 8 instructions are needed)
    /// before the patch is covered, or when the worst-case trampoline or its ip maps would not
    /// fit an inline_plan.
    auto analyze(std::uintptr_t                target,
                 jump_form                     form,
                 std::uint8_t                  scratch_register,
                 patch_site                    site,
                 std::span<const std::uint8_t> code) -> std::expected<inline_analysis, error>;

    /// detail::plan_inline. The original bytes are taken from the decoded instructions, so
    /// nothing is read at the target. Fails with errc::invalid_argument for an empty analysis, a
    /// null destination or a null or odd trampoline; errc::ip_relative_out_of_range if the patch
    /// or the jump back does not reach and no scratch register allows a longer form; the
    /// relocator's error; and errc::not_enough_space if the trampoline is too small.
    auto plan(const inline_analysis &a, std::uintptr_t destination, const alloc::allocation &t)
        -> std::expected<inline_plan, error>;
} // namespace shng::detail::rv64
