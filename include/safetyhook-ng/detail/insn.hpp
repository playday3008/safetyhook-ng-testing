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
        /// AArch64 ADR/ADRP: `target` is the computed address (page base for ADRP), `reg` is Rd.
        pc_rel_addr,
        /// AArch64 LDR/LDRSW/PRFM literal: `target` is the loaded address. `reg` is Rt, or the
        /// prefetch operation for PRFM. `simd_literal` marks the S/D/Q register forms.
        pc_rel_load,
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
        /// Condition code 0..15 (the AArch64 cc field for B.cond), meaningful for cond_jump only.
        /// CBZ/CBNZ and TBZ/TBNZ leave it 0; re-encode those from `raw`. On AArch64 cond_jump also
        /// covers BC.cond (raw bit 4 set), whose bit 4 a relocator must preserve.
        std::uint8_t cond {};
        /// Inline analysis stops here: set for ret, for unconditional jumps of every operand
        /// form (rel, register, memory and RIP-relative memory). x86: also indirect calls.
        /// AArch64: B, BR and the BRAA family, RET and the RETAA family; never BL or BLR*. The
        /// pc-relative RETAASPPC/RETABSPPC are kind::unsupported with ends_flow set.
        bool                         ends_flow {};
        std::array<std::uint8_t, 15> bytes {};
        /// AArch64 only: the instruction word, little-endian. 0 on x86.
        std::uint32_t raw {};
        /// AArch64 only: Rd (ADR/ADRP), Rt (LDR literal, CBZ/CBNZ, TBZ/TBNZ). For PRFM literal
        /// it is the prefetch operation field. 0 otherwise.
        std::uint8_t reg {};
        /// AArch64 only: pc_rel_load of an S/D/Q register.
        bool simd_literal {};
    };
} // namespace shng::detail::decode
