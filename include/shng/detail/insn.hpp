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
        /// RV64 AUIPC: `target` is pc + (imm << 12), `reg` is rd (x0 for hints and `lpad`).
        /// ARM32 ADR and A32 ADD/SUB rd, pc, #imm: `target` is the value, `reg` is Rd.
        pc_rel_addr,
        /// AArch64 LDR/LDRSW/PRFM literal: `target` is the loaded address. `reg` is Rt, or the
        /// prefetch operation for PRFM. `simd_literal` marks the S/D/Q register forms.
        /// ARM32 LDR*/LDRD/VLDR/PLD/PLI [pc, #imm]: `target` is the literal's address (from
        /// pc + 8 in A32, Align(pc + 4, 4) in T32), `reg` is Rt (0 for PLD/PLI), `literal_size`
        /// the bytes read, `simd_literal` marks VLDR.
        pc_rel_load,
    };

    /// `kind` says nothing about the immediate width: a 66-prefixed rel16 branch keeps its
    /// rel_* kind with imm_size 2.
    struct insn {
        std::uintptr_t address {};
        std::uint8_t   length {};
        decode::kind   kind {};
        /// Branch target or pc-relative effective address, 0 otherwise. ARM32: a rel_call
        /// target has bit 0 set when the callee runs in Thumb (T32 BL, A32 BLX imm).
        std::uintptr_t target {};
        std::uint8_t   disp_offset {};
        std::uint8_t   disp_size {};
        std::uint8_t   imm_offset {};
        std::uint8_t   imm_size {};
        /// Condition code 0..15 (the AArch64 cc field for B.cond), meaningful for cond_jump only.
        /// CBZ/CBNZ and TBZ/TBNZ leave it 0; re-encode those from `raw`. On AArch64 cond_jump also
        /// covers BC.cond (raw bit 4 set), whose bit 4 a relocator must preserve.
        /// ARM32 sets it on every instruction: the condition field of A32 instructions and of
        /// T32 B<c> (T1/T3), 14 (AL) for everything else, including A32's unconditional space
        /// and CBZ/CBNZ.
        std::uint8_t cond {};
        /// Inline analysis stops here: set for ret, for unconditional jumps of every operand
        /// form (rel, register, memory and RIP-relative memory). x86: also indirect calls.
        /// AArch64: B, BR and the BRAA family, RET and the RETAA family; never BL or BLR*. The
        /// pc-relative RETAASPPC/RETABSPPC are kind::unsupported with ends_flow set.
        /// RV64: JAL, JALR, C.J and C.JR with rd = x0.
        /// ARM32: when cond is AL, B and every pc write except the calls (BL, BLX imm and BLX
        /// register), including the pc-relative ones (LDR pc literal, ADR/ADD pc, and unsupported
        /// forms such as BX pc). A T32 instruction counts as unconditional: IT state is not known
        /// to the decoder.
        bool                         ends_flow {};
        std::array<std::uint8_t, 15> bytes {};
        /// AArch64 and RV64: the instruction word, little-endian; on RV64 the low 16 bits for a
        /// compressed instruction (`length` 2). ARM32: the A32 word; for T32 the first halfword
        /// in bits 15:0 and, when `length` is 4, the second in bits 31:16. 0 on x86.
        std::uint32_t raw {};
        /// AArch64: Rd (ADR/ADRP), Rt (LDR literal, CBZ/CBNZ, TBZ/TBNZ). For PRFM literal it is
        /// the prefetch operation field. RV64: rd for AUIPC, JAL and JALR (x1 for C.JALR, x0 for
        /// C.J and C.JR), rs1 for C.BEQZ/C.BNEZ. ARM32: Rt for literal loads (the D or S
        /// register number for VLDR), Rd for pc_rel_addr, Rn for CBZ/CBNZ. 0 otherwise.
        std::uint8_t reg {};
        /// AArch64: pc_rel_load of an S/D/Q register. ARM32: VLDR literal.
        bool simd_literal {};
        /// RV64 only: bitmask over x0..x31 of every register the instruction may read or write,
        /// computed from the encoding as a superset that never misses one: every register field,
        /// plus implicit sp/ra, the ecall argument and number registers and lpad's x7. 0 on x86,
        /// AArch64 and ARM32.
        ///
        /// A 32-bit instruction marks the register fields of its major opcode's format: rd for
        /// U/J (LUI, AUIPC, JAL), plus x7 for AUIPC with rd = x0 (the Zicfilp lpad); rd and rs1
        /// for I (JALR, LOAD, OP-IMM, OP-IMM-32, MISC-MEM) and for SYSTEM with funct3 1-3 or 5-7
        /// (the CSR forms); rs1 and rs2 for S/B (STORE, BRANCH); rd, rs1 and rs2 for OP, OP-32,
        /// AMO, OP-FP, LOAD-FP and STORE-FP (whose vector forms take an x-register rs2) and for
        /// SYSTEM with funct3 0 or 4, plus t0 and a0..a7 for ecall and, for the AMO Q width
        /// (amocas.q), the odd partners rd|1 and rs2|1 of its register pairs; rd, rs1, rs2 and
        /// rs3 for R4 (FMADD family) and every other major opcode (vector, custom, reserved). A
        /// field is marked even when it names an f- or v-register or holds a sub-opcode or
        /// immediate.
        ///
        /// A compressed instruction marks the register field positions of its quadrant and
        /// funct3 format: rd'/rs1' (bits 9:7) and rd'/rs2' (bits 4:2) in quadrant 0; rd/rs1
        /// (bits 11:7) for C.ADDI, C.ADDIW, C.LI, C.LUI and C.ADDI16SP, both primed fields for
        /// the C.SRLI..C.ADDW group and rs1' for C.BEQZ/C.BNEZ in quadrant 1 (C.J marks none);
        /// rd/rs1 (bits 11:7) and rs2 (bits 6:2) in quadrant 2 as the format has them. Implicit
        /// sp is added for C.ADDI4SPN and the sp-relative loads and stores, implicit ra for the
        /// quadrant 2 funct3 100 forms with bit 12 set (C.JALR, C.ADD, C.EBREAK).
        std::uint32_t regs {};
        /// ARM32 only: decoded as T32.
        bool thumb {};
        /// ARM32 only: on an IT instruction, the number of instructions in its block (1-4); 0
        /// on every other instruction.
        std::uint8_t it_mask {};
        /// ARM32 only: bytes read by a pc_rel_load (1, 2, 4 or 8); 0 for PLD/PLI and otherwise.
        std::uint8_t literal_size {};
    };
} // namespace shng::detail::decode
