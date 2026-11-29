#pragma once

#include <cstdint>

#include <array>

namespace shng::detail::decode {
    enum class kind : std::uint8_t {
        plain,
        rel_jump,
        rel_call,
        cond_jump,
        loop_like,
        pc_rel_mem,
        ret,
        indirect_branch,
        /// pc-relative instruction the relocator cannot rewrite (xbegin, EIP-based memory).
        unsupported,
    };

    /// `kind` says nothing about the immediate width: a 66-prefixed rel16 branch keeps its
    /// rel_* kind with imm_size 2.
    struct insn {
        std::uintptr_t address {};
        std::uint8_t   length {};
        decode::kind   kind {};
        /// Branch target or pc-relative effective address, 0 otherwise.
        std::uintptr_t target {};
        std::uint8_t   disp_offset {};
        std::uint8_t   disp_size {};
        std::uint8_t   imm_offset {};
        std::uint8_t   imm_size {};
        /// x86 condition code 0..15, meaningful for cond_jump only.
        std::uint8_t cond {};
        /// Inline analysis stops here: set for ret, for unconditional jumps of every operand
        /// form (rel, register, memory and RIP-relative memory) and for indirect calls.
        bool                         ends_flow {};
        std::array<std::uint8_t, 15> bytes {};
    };
} // namespace shng::detail::decode
