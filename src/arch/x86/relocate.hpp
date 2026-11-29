#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "decode/decoder.hpp"

namespace shng::detail::x86 {
    inline constexpr std::size_t k_max_reloc = 192;

    struct relocated {
        std::array<std::uint8_t, k_max_reloc> code {};
        std::size_t                           size {};
        /// Original instruction start -> relocated start, one entry per input instruction.
        std::array<threads::ip_map, 16> maps {};
        std::uint8_t                    map_count {};
        /// Every instruction boundary in the copy -> the original address a thread stopped
        /// there resumes at. An expansion emits at most two instructions per input instruction.
        std::array<threads::ip_map, 32> back_maps {};
        std::uint8_t                    back_count {};
    };

    /// Relocates `insns`, the contiguous stolen range [first.address, end), so the copy runs at
    /// `dest`. Branches into the stolen range are retargeted to their relocated copy; nothing is
    /// appended after the last instruction (the caller adds the jump back).
    /// On x86 a `call` to a readable `mov r32, [esp]; ret` (get_pc_thunk) becomes
    /// `mov r32, <original return address>`, and `call $+5` becomes `push <original return
    /// address>`, so a PIC base derived from either still points at the original code.
    /// Fails with errc::unsupported_instruction for loop-like, 66-prefixed (x86) branches and other
    /// non-relocatable instructions or for a branch into the middle of a stolen instruction,
    /// errc::ip_relative_out_of_range for a pc-relative operand out of reach, and
    /// errc::not_enough_space if the output exceeds k_max_reloc bytes or 16 instructions.
    auto relocate(std::span<const decode::insn> insns, std::uintptr_t dest)
        -> std::expected<relocated, error>;
} // namespace shng::detail::x86
