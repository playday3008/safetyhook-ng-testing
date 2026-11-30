#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/patch.hpp>

// The ARM32 half of the inline engine, as pure computation on bytes already read, so test
// builds run it on every host. detail::analyze_inline and detail::plan_inline call it on ARM32.
namespace shng::detail::arm32 {
    /// Bytes analyze() may need at the target: the widest patch (10) ends at most 2 bytes into
    /// a 32-bit T32 instruction, or right after an IT whose block of up to four 32-bit
    /// instructions is stolen with it.
    inline constexpr std::size_t k_analyze_window = 32;

    /// detail::analyze_inline for the instruction bytes `code` read at the code address of
    /// `target`, whose bit 0 selects T32 (set) or A32 (clear); the instructions are decoded in
    /// that state. rel32 steals 4 bytes (`B` or `B.W`) and abs_indirect
    /// abs_jump_size(target, thumb), 8 or 10. An `IT` among them extends the stolen range to the
    /// end of its block. The analysis keeps `target` as given, bit 0 included.
    ///
    /// trampoline_range is the B (A32, +/-32 MiB) or B.W (T32, +/-16 MiB) reach of the stolen
    /// bytes, less the trampoline size, for rel32, since the patch may branch to a thunk at the
    /// head of the trampoline; anywhere for abs_indirect. Nothing else in the trampoline needs
    /// reach: the jump back and every relocated branch have a clobber-free far form.
    ///
    /// Fails with errc::invalid_argument for a null target, an A32 target that is not 4-byte
    /// aligned, or hot_patch; errc::failed_to_query when `code` ends before the stolen range
    /// does, partway through an instruction included; the decoder's error; and
    /// errc::not_enough_space when the function ends (or more than 8 instructions are needed)
    /// before the patch and any IT block it starts are covered.
    auto analyze(std::uintptr_t target, jump_form form, std::span<const std::uint8_t> code)
        -> std::expected<inline_analysis, error>;

    /// detail::plan_inline. The original bytes are taken from the decoded instructions, and
    /// `literal_source` holds the bytes of literal_window_of(a.insns) as relocate() takes them,
    /// so nothing is read at the target. `destination` carries its state in bit 0.
    ///
    /// The trampoline at `t.exec` is, in order:
    ///   1. for rel32 only, when `destination` is out of B/B.W reach of the target or in the
    ///      other state: the destination thunk, encode_abs_jump in the target's state loading
    ///      `destination` with its bit 0, so it interworks;
    ///   2. the relocated instructions, at original_entry (with bit 0 set for a Thumb target);
    ///   3. the jump back to the end of the stolen bytes: `B`/`B.W` when it reaches, else
    ///      encode_abs_jump to that address with bit 0 set for Thumb;
    ///   4. padding to a word, then the relocated instructions' literal pool.
    ///
    /// The rel32 patch is `B`/`B.W` to `destination` or to the thunk; abs_indirect is
    /// encode_abs_jump to `destination`. T32 stolen bytes past the patch are filled with the
    /// 16-bit `NOP`.
    ///
    /// Fails with errc::invalid_argument for an empty analysis, a null destination, or a null
    /// trampoline not aligned for the target's state (4 for A32, 2 for T32);
    /// errc::ip_relative_out_of_range if the rel32 patch does not reach the thunk; the
    /// relocator's error; and errc::not_enough_space if the trampoline is too small.
    auto plan(const inline_analysis        &a,
              std::uintptr_t                destination,
              const alloc::allocation      &t,
              std::span<const std::uint8_t> literal_source) -> std::expected<inline_plan, error>;
} // namespace shng::detail::arm32
