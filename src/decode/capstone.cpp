#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <bit>
#include <iterator>
#include <span>
#include <tuple>

#include <capstone/capstone.h>

#include "decode/decoder.hpp"
#include "engine/heap_internal.hpp"

namespace shng::detail::decode {
    namespace {
        auto is_loop_like(unsigned id) -> bool {
            return id == X86_INS_LOOP || id == X86_INS_LOOPE || id == X86_INS_LOOPNE ||
                   id == X86_INS_JCXZ || id == X86_INS_JECXZ || id == X86_INS_JRCXZ;
        }

        auto has_group(const cs_detail &d, std::uint8_t group) -> bool {
            const auto groups = std::span {d.groups}.first(d.groups_count);
            return std::ranges::find(groups, group) != groups.end();
        }

        // A flat dispatch over instruction ids; splitting it would scatter one decision table.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto classify(const cs_insn &ci, insn &out) -> void {
            const cs_detail &d   = *ci.detail;
            const cs_x86    &x86 = d.x86;
            const unsigned   id  = ci.id;

            // Execution never falls through an unconditional jump, whatever its operand.
            out.ends_flow = id == X86_INS_JMP || id == X86_INS_LJMP;

            for (const cs_x86_op &op : std::span {x86.operands}.first(x86.op_count)) {
                if (op.type == X86_OP_MEM &&
                    (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_EIP)) {
                    // A 67-prefixed EIP base wraps at 32 bits, which the relocator cannot rewrite.
                    const bool eip = op.mem.base == X86_REG_EIP;
                    out.kind       = eip ? kind::unsupported : kind::pc_rel_mem;
                    out.target     = static_cast<std::uintptr_t>(
                        static_cast<std::int64_t>(ci.address + ci.size) + op.mem.disp);
                    if (eip) {
                        out.target &= 0xFFFF'FFFFU;
                    }
                    return;
                }
            }

            if (id == X86_INS_RET || id == X86_INS_RETF || id == X86_INS_RETFQ) {
                out.kind      = kind::ret;
                out.ends_flow = true;
                return;
            }

            const bool has_imm_target = x86.op_count > 0 && x86.operands[0].type == X86_OP_IMM;
            const auto target         = [&]() -> std::uintptr_t {
                return static_cast<std::uintptr_t>(x86.operands[0].imm);
            };

            if (id == X86_INS_JMP || id == X86_INS_CALL || id == X86_INS_LJMP ||
                id == X86_INS_LCALL) {
                if (!has_imm_target) {
                    out.kind      = kind::indirect_branch;
                    out.ends_flow = true;
                    return;
                }
                // Far pointer forms (EA, 9A) also carry an immediate and stay plain.
                const std::uint8_t op0 = x86.opcode[0];
                if (op0 == 0xEB || op0 == 0xE9) {
                    out.kind   = kind::rel_jump;
                    out.target = target();
                } else if (op0 == 0xE8) {
                    out.kind   = kind::rel_call;
                    out.target = target();
                }
                return;
            }

            if (has_imm_target && has_group(d, X86_GRP_BRANCH_RELATIVE)) {
                out.target = target();
                if (is_loop_like(id)) {
                    out.kind = kind::loop_like;
                    return;
                }
                const std::uint8_t op0 = x86.opcode[0];
                const std::uint8_t op1 = x86.opcode[1];
                if ((op0 >= 0x70 && op0 <= 0x7F) || (op0 == 0x0F && op1 >= 0x80 && op1 <= 0x8F)) {
                    out.kind = kind::cond_jump;
                    out.cond = (op0 == 0x0F ? op1 : op0) & 0x0F;
                } else {
                    out.kind = kind::unsupported;
                }
            }
        }

#if defined(SHNG_ARCH_ARM64) && !defined(SHNG_CAPSTONE_AARCH64)
#    error "an ARM64 build needs a Capstone with the AArch64 module"
#endif

#if defined(SHNG_ARCH_RV64) && !defined(SHNG_CAPSTONE_RISCV)
#    error "an RV64 build needs a Capstone with the RISC-V module"
#endif

#if defined(SHNG_ARCH_ARM32) && !defined(SHNG_CAPSTONE_ARM32)
#    error "an ARM32 build needs a Capstone with the ARM module"
#endif

#if defined(SHNG_CAPSTONE_AARCH64) || defined(SHNG_CAPSTONE_RISCV) || defined(SHNG_CAPSTONE_ARM32)
        /// Sign-extends the low `bits` of `v`.
        constexpr auto sext(std::uint32_t v, unsigned bits) -> std::int64_t {
            const std::uint64_t sign = 1ULL << (bits - 1);
            return static_cast<std::int64_t>((static_cast<std::uint64_t>(v) ^ sign) - sign);
        }

        constexpr auto field(std::uint32_t w, unsigned lo, unsigned bits) -> std::uint32_t {
            return (w >> lo) & ((1U << bits) - 1U);
        }

        auto add_offset(std::uintptr_t pc, std::int64_t off) -> std::uintptr_t {
            return static_cast<std::uintptr_t>(static_cast<std::uint64_t>(pc) +
                                               static_cast<std::uint64_t>(off));
        }
#endif

#ifdef SHNG_CAPSTONE_AARCH64
        // The word is already known to be a valid encoding (Capstone accepted it); this only
        // sorts it into relocation classes, from the bits rather than from operand values.
        // FEAT_CMPBR's CB<cc>, CBB<cc> and CBH<cc> (0x74xxxxxx/0x75xxxxxx, sf at bit 31, a
        // pc-relative imm9) are not handled: Capstone 6.0.0-Alpha11 does not decode them, so
        // they fail as failed_to_decode before reaching here. A Capstone that decodes them
        // needs a case here returning kind::unsupported (tests/test_decode.cpp checks that).
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto classify_aarch64(std::uint32_t w, std::uintptr_t pc, insn &out) -> void {
            const auto rt = static_cast<std::uint8_t>(field(w, 0, 5));

            if ((w & 0x7C00'0000U) == 0x1400'0000U) {
                out.kind      = (w & 0x8000'0000U) != 0 ? kind::rel_call : kind::rel_jump;
                out.target    = add_offset(pc, sext(field(w, 0, 26), 26) * 4);
                out.ends_flow = out.kind == kind::rel_jump;
            } else if ((w & 0xFF00'0000U) == 0x5400'0000U) {
                out.kind   = kind::cond_jump;
                out.target = add_offset(pc, sext(field(w, 5, 19), 19) * 4);
                out.cond   = static_cast<std::uint8_t>(field(w, 0, 4));
            } else if ((w & 0x7E00'0000U) == 0x3400'0000U) {
                out.kind   = kind::cond_jump;
                out.target = add_offset(pc, sext(field(w, 5, 19), 19) * 4);
                out.reg    = rt;
            } else if ((w & 0x7E00'0000U) == 0x3600'0000U) {
                out.kind   = kind::cond_jump;
                out.target = add_offset(pc, sext(field(w, 5, 14), 14) * 4);
                out.reg    = rt;
            } else if ((w & 0x1F00'0000U) == 0x1000'0000U) {
                const std::int64_t imm = sext((field(w, 5, 19) << 2) | field(w, 29, 2), 21);
                out.kind               = kind::pc_rel_addr;
                out.reg                = rt;
                if ((w & 0x8000'0000U) != 0) {
                    out.target = add_offset(pc & ~static_cast<std::uintptr_t>(0xFFF), imm * 4096);
                } else {
                    out.target = add_offset(pc, imm);
                }
            } else if ((w & 0x3B00'0000U) == 0x1800'0000U) {
                out.kind         = kind::pc_rel_load;
                out.target       = add_offset(pc, sext(field(w, 5, 19), 19) * 4);
                out.reg          = rt;
                out.simd_literal = (w & 0x0400'0000U) != 0;
            } else if ((w & 0xFFFF'FC1FU) == 0xD61F'0000U || (w & 0xFEFF'F800U) == 0xD61F'0800U) {
                out.kind      = kind::indirect_branch;
                out.ends_flow = true;
            } else if ((w & 0xFFFF'FC1FU) == 0xD63F'0000U || (w & 0xFEFF'F800U) == 0xD63F'0800U) {
                out.kind = kind::indirect_branch;
            } else if ((w & 0xFFDF'001FU) == 0x5500'001FU || (w & 0xFFDF'001FU) == 0xF380'001FU) {
                // RETAASPPC/RETABSPPC and AUTIASPPC/AUTIBSPPC take a backward pc-relative imm16.
                // The first is also a return, but it still counts as pc-relative: a relocator
                // must refuse to move it.
                out.kind      = kind::unsupported;
                out.target    = add_offset(pc, -sext(field(w, 5, 16), 16) * 4);
                out.ends_flow = (w & 0xFF00'0000U) == 0x5500'0000U;
            } else if ((w & 0xFFFF'FBFFU) == 0xDAC1'A3FEU) {
                // PACIASPPC/PACIBSPPC sign with the instruction's own address.
                out.kind = kind::unsupported;
            } else if ((w & 0xFFFF'FC1FU) == 0xD65F'0000U || (w & 0xFFFF'FBE0U) == 0xD65F'0BE0U) {
                out.kind      = kind::ret;
                out.ends_flow = true;
            }
        }
#endif

#ifdef SHNG_CAPSTONE_RISCV
        constexpr auto xbit(std::uint32_t r) -> std::uint32_t {
            return 1U << r;
        }

        constexpr std::uint32_t reg_ra = xbit(1);
        constexpr std::uint32_t reg_sp = xbit(2);

        /// insn::regs of a 32-bit instruction word.
        auto rv64_regs(std::uint32_t w) -> std::uint32_t {
            const std::uint32_t rd  = xbit(field(w, 7, 5));
            const std::uint32_t rs1 = xbit(field(w, 15, 5));
            const std::uint32_t rs2 = xbit(field(w, 20, 5));
            const std::uint32_t rs3 = xbit(field(w, 27, 5));
            switch (field(w, 0, 7)) {
                case 0x17: // AUIPC; with rd = x0 it is also the Zicfilp lpad, which reads x7
                    return rd == xbit(0) ? rd | xbit(7) : rd;
                case 0x37: // LUI
                case 0x6F: // JAL
                    return rd;
                case 0x67: // JALR
                case 0x03: // LOAD
                case 0x13: // OP-IMM
                case 0x1B: // OP-IMM-32
                case 0x0F: // MISC-MEM
                    return rd | rs1;
                case 0x23: // STORE
                case 0x63: // BRANCH
                    return rs1 | rs2;
                case 0x2F: // AMO; the Q width (Zacas amocas.q) uses the pairs rd/rd+1, rs2/rs2+1
                    if (field(w, 12, 3) == 4) {
                        return rd | rs1 | rs2 | xbit(field(w, 7, 5) | 1U) |
                               xbit(field(w, 20, 5) | 1U);
                    }
                    return rd | rs1 | rs2;
                case 0x07: // LOAD-FP: vector strided loads take an x-register rs2
                case 0x27: // STORE-FP: likewise
                case 0x33: // OP
                case 0x3B: // OP-32
                case 0x53: // OP-FP
                    return rd | rs1 | rs2;
                case 0x73: { // SYSTEM: funct3 0 and 4 (privileged, HLV/HSV, MOPs) may use rs2
                    if (w == 0x0000'0073U) {
                        // ecall reads its arguments a0..a7 and the syscall number (a7, or t0 on
                        // FreeBSD).
                        return rd | rs1 | rs2 | xbit(5) | (0xFFU << 10U);
                    }
                    const std::uint32_t funct3 = field(w, 12, 3);
                    return funct3 == 0 || funct3 == 4 ? rd | rs1 | rs2 : rd | rs1;
                }
                default: // R4 (FMADD family), vector, custom and reserved opcodes
                    return rd | rs1 | rs2 | rs3;
            }
        }

        /// insn::regs of a compressed instruction.
        auto rv64c_regs(std::uint32_t h) -> std::uint32_t {
            const std::uint32_t funct3 = field(h, 13, 3);
            const std::uint32_t r11    = xbit(field(h, 7, 5));
            const std::uint32_t r6     = xbit(field(h, 2, 5));
            const std::uint32_t p9     = xbit(8U + field(h, 7, 3));
            const std::uint32_t p4     = xbit(8U + field(h, 2, 3));
            switch (field(h, 0, 2)) {
                case 0: // C.ADDI4SPN and the rs1'-relative loads and stores
                    return p9 | p4 | (funct3 == 0 ? reg_sp : 0U);
                case 1:
                    switch (funct3) {
                        case 4: // C.SRLI .. C.ADDW
                            return p9 | p4;
                        case 5: // C.J
                            return 0;
                        case 6: // C.BEQZ
                        case 7: // C.BNEZ
                            return p9;
                        default: // C.ADDI, C.ADDIW, C.LI, C.LUI, C.ADDI16SP (rd = sp)
                            return r11;
                    }
                default:
                    switch (funct3) {
                        case 0: // C.SLLI
                            return r11;
                        case 1: // C.FLDSP
                        case 2: // C.LWSP
                        case 3: // C.LDSP
                            return r11 | reg_sp;
                        case 4: // C.JR, C.MV, C.EBREAK, C.JALR, C.ADD
                            return r11 | r6 | (field(h, 12, 1) != 0 ? reg_ra : 0U);
                        default: // C.FSDSP, C.SWSP, C.SDSP
                            return r6 | reg_sp;
                    }
            }
        }

        // Like classify_aarch64, this sorts an encoding Capstone accepted, from its bits.
        // Capstone enables any feature it maps to no mode flag, so some vendor tables (CORE-V
        // XCValu on 0x2B/0x5B) decode too; none of those is pc-relative, so they are plain with
        // all fields in regs. The pc-relative XCVbi does not decode in RV64 mode.
        auto classify_rv64(std::uint32_t w, std::uintptr_t pc, insn &out) -> void {
            const auto rd = static_cast<std::uint8_t>(field(w, 7, 5));
            switch (field(w, 0, 7)) {
                case 0x17:
                    out.kind   = kind::pc_rel_addr;
                    out.target = add_offset(pc, sext(w & 0xFFFF'F000U, 32));
                    out.reg    = rd;
                    break;
                case 0x6F: {
                    const std::uint32_t imm = (field(w, 31, 1) << 20) | (field(w, 12, 8) << 12) |
                                              (field(w, 20, 1) << 11) | (field(w, 21, 10) << 1);
                    out.kind                = rd == 0 ? kind::rel_jump : kind::rel_call;
                    out.target              = add_offset(pc, sext(imm, 21));
                    out.reg                 = rd;
                    out.ends_flow           = rd == 0;
                    break;
                }
                case 0x63: {
                    const std::uint32_t imm = (field(w, 31, 1) << 12) | (field(w, 7, 1) << 11) |
                                              (field(w, 25, 6) << 5) | (field(w, 8, 4) << 1);
                    out.kind                = kind::cond_jump;
                    out.target              = add_offset(pc, sext(imm, 13));
                    break;
                }
                case 0x67:
                    out.kind      = w == 0x0000'8067U ? kind::ret : kind::indirect_branch;
                    out.reg       = rd;
                    out.ends_flow = rd == 0;
                    break;
                default:
                    break;
            }
        }

        auto classify_rv64c(std::uint32_t h, std::uintptr_t pc, insn &out) -> void {
            if ((h & 0xE003U) == 0xA001U) {
                // C.J: imm[11|4|9:8|10|6|7|3:1|5] in bits 12..2.
                const std::uint32_t imm = (field(h, 12, 1) << 11) | (field(h, 11, 1) << 4) |
                                          (field(h, 9, 2) << 8) | (field(h, 8, 1) << 10) |
                                          (field(h, 7, 1) << 6) | (field(h, 6, 1) << 7) |
                                          (field(h, 3, 3) << 1) | (field(h, 2, 1) << 5);
                out.kind                = kind::rel_jump;
                out.target              = add_offset(pc, sext(imm, 12));
                out.ends_flow           = true;
            } else if ((h & 0xC003U) == 0xC001U) {
                // C.BEQZ/C.BNEZ: imm[8|4:3] in bits 12..10, imm[7:6|2:1|5] in bits 6..2.
                const std::uint32_t imm = (field(h, 12, 1) << 8) | (field(h, 10, 2) << 3) |
                                          (field(h, 5, 2) << 6) | (field(h, 3, 2) << 1) |
                                          (field(h, 2, 1) << 5);
                out.kind                = kind::cond_jump;
                out.target              = add_offset(pc, sext(imm, 9));
                out.reg                 = static_cast<std::uint8_t>(8U + field(h, 7, 3));
            } else if ((h & 0xE07FU) == 0x8002U && field(h, 7, 5) != 0) {
                // C.JR (bit 12 clear) and C.JALR (bit 12 set); rs2 = 0 and rs1 != 0.
                const bool link = field(h, 12, 1) != 0;
                out.kind        = !link && field(h, 7, 5) == 1 ? kind::ret : kind::indirect_branch;
                out.reg         = link ? 1 : 0;
                out.ends_flow   = !link;
            }
        }
#endif

#ifdef SHNG_CAPSTONE_ARM32
        constexpr std::uint8_t cond_al = 14;
        constexpr std::uint8_t reg_pc  = 15;

        /// A pc-relative literal: `base` is the pc value the instruction reads.
        auto set_literal(insn          &out,
                         std::uintptr_t base,
                         bool           add,
                         std::uint32_t  imm,
                         std::uint8_t   reg,
                         std::uint8_t   size) -> void {
            out.kind         = kind::pc_rel_load;
            out.target       = add ? base + imm : base - imm;
            out.reg          = reg;
            out.literal_size = size;
        }

        /// VLDR (literal) in its A32 word form; T32 matches with cond = 1110.
        auto classify_vldr(std::uint32_t w, std::uintptr_t base, insn &out) -> bool {
            if ((w & 0x0F3F'0E00U) != 0x0D1F'0A00U && (w & 0x0F3F'0F00U) != 0x0D1F'0900U) {
                return false;
            }
            const bool          add  = field(w, 23, 1) != 0;
            const std::uint32_t d    = field(w, 22, 1);
            const std::uint32_t vd   = field(w, 12, 4);
            const std::uint32_t imm8 = field(w, 0, 8);
            if (field(w, 8, 4) == 0x9) { // .16: Sd, imm8 * 2
                set_literal(out, base, add, imm8 * 2, static_cast<std::uint8_t>((vd << 1) | d), 2);
            } else if (field(w, 8, 1) != 0) { // .64: D(d:vd)
                set_literal(out, base, add, imm8 * 4, static_cast<std::uint8_t>((d << 4) | vd), 8);
            } else { // .32: S(vd:d)
                set_literal(out, base, add, imm8 * 4, static_cast<std::uint8_t>((vd << 1) | d), 4);
            }
            out.simd_literal = true;
            return true;
        }

        // Like classify_aarch64, these sort an encoding Capstone accepted, from its bits; they
        // return false for an instruction that is none of the pc-relative or return forms.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto classify_a32(std::uint32_t w, std::uintptr_t address, insn &out) -> bool {
            const std::uintptr_t pc  = address + 8;
            const bool           al  = out.cond == cond_al;
            const bool           add = field(w, 23, 1) != 0;
            const auto           rt  = static_cast<std::uint8_t>(field(w, 12, 4));

            // The unconditional space (cond = 1111) reuses the conditional opcodes below.
            if (field(w, 28, 4) == 0xF) {
                if ((w & 0xFE00'0000U) == 0xFA00'0000U) {
                    // BLX imm: always to Thumb, H selects the halfword.
                    out.kind                = kind::rel_call;
                    const std::uint32_t imm = (field(w, 0, 24) << 2) | (field(w, 24, 1) << 1);
                    out.target              = add_offset(pc, sext(imm, 26)) | 1U;
                } else if ((w & 0xFF3F'F000U) == 0xF51F'F000U ||
                           (w & 0xFF7F'F000U) == 0xF45F'F000U) {
                    set_literal(out, pc, add, field(w, 0, 12), 0, 0); // PLD, PLDW, PLI
                } else {
                    return false;
                }
                return true;
            }
            if (classify_vldr(w, pc, out)) {
                return true;
            }

            if ((w & 0x0E00'0000U) == 0x0A00'0000U) {
                const bool link = field(w, 24, 1) != 0;
                if (link) {
                    out.kind = kind::rel_call;
                } else {
                    out.kind = al ? kind::rel_jump : kind::cond_jump;
                }
                out.target    = add_offset(pc, sext(field(w, 0, 24), 24) * 4);
                out.ends_flow = out.kind == kind::rel_jump;
            } else if ((w & 0x0F7F'0000U) == 0x051F'0000U || (w & 0x0F7F'0000U) == 0x055F'0000U) {
                const bool byte = field(w, 22, 1) != 0; // LDR, LDRB
                set_literal(out, pc, add, field(w, 0, 12), rt, byte ? 1 : 4);
                out.ends_flow = !byte && rt == reg_pc && al;
            } else if ((w & 0x0F7F'0090U) == 0x015F'0090U && field(w, 5, 2) != 0) {
                // LDRH (op2 01), LDRSB (10), LDRSH (11)
                const std::uint32_t imm = (field(w, 8, 4) << 4) | field(w, 0, 4);
                set_literal(out, pc, add, imm, rt, field(w, 5, 2) == 2 ? 1 : 2);
            } else if ((w & 0x0F7F'00F0U) == 0x014F'00D0U) {
                const std::uint32_t imm = (field(w, 8, 4) << 4) | field(w, 0, 4); // LDRD
                set_literal(out, pc, add, imm, rt, 8);
            } else if ((w & 0x0FFF'0000U) == 0x028F'0000U || (w & 0x0FFF'0000U) == 0x024F'0000U) {
                // ADR: ADD/SUB rd, pc, #ARMExpandImm(imm12) without S.
                const std::uint32_t imm =
                    std::rotr(field(w, 0, 8), static_cast<int>(field(w, 8, 4) * 2));
                out.kind      = kind::pc_rel_addr;
                out.target    = field(w, 23, 1) != 0 ? pc + imm : pc - imm;
                out.reg       = rt;
                out.ends_flow = rt == reg_pc && al;
            } else if ((w & 0x0FFF'FFFFU) == 0x012F'FF1EU || // BX lr
                       (w & 0x0FFF'8000U) == 0x08BD'8000U || // LDMIA sp!, {..., pc}
                       (w & 0x0FFF'FFFFU) == 0x049D'F004U || // LDR pc, [sp], #4
                       (w & 0x0FEF'FFFFU) == 0x01A0'F00EU) { // MOV{S} pc, lr
                out.kind      = kind::ret;
                out.ends_flow = al;
            } else {
                return false;
            }
            return true;
        }

        auto classify_t16(std::uint32_t h, std::uintptr_t address, insn &out) -> bool {
            const std::uintptr_t pc      = address + 4;
            const std::uintptr_t aligned = pc & ~static_cast<std::uintptr_t>(3);
            const auto           r8      = static_cast<std::uint8_t>(field(h, 8, 3));

            if ((h & 0xF000U) == 0xD000U && field(h, 8, 4) < 0xE) {
                out.kind   = kind::cond_jump;
                out.target = add_offset(pc, sext(field(h, 0, 8), 8) * 2);
                out.cond   = static_cast<std::uint8_t>(field(h, 8, 4));
            } else if ((h & 0xF800U) == 0xE000U) {
                out.kind      = kind::rel_jump;
                out.target    = add_offset(pc, sext(field(h, 0, 11), 11) * 2);
                out.ends_flow = true;
            } else if ((h & 0xF500U) == 0xB100U) {
                // CBZ/CBNZ: i:imm5:0, forward only.
                out.kind   = kind::cond_jump;
                out.target = pc + ((field(h, 9, 1) << 6) | (field(h, 3, 5) << 1));
                out.reg    = static_cast<std::uint8_t>(field(h, 0, 3));
            } else if ((h & 0xF800U) == 0x4800U) {
                set_literal(out, aligned, true, field(h, 0, 8) * 4, r8, 4);
            } else if ((h & 0xF800U) == 0xA000U) {
                out.kind   = kind::pc_rel_addr;
                out.target = aligned + (field(h, 0, 8) << 2);
                out.reg    = r8;
            } else if ((h & 0xFF00U) == 0xBF00U && field(h, 0, 4) != 0) {
                // IT: the lowest set bit of the mask ends the block.
                out.it_mask = static_cast<std::uint8_t>(4 - std::countr_zero(field(h, 0, 4)));
            } else if (h == 0x4770U || (h & 0xFF00U) == 0xBD00U || h == 0x46F7U) {
                out.kind      = kind::ret; // BX lr, POP {..., pc}, MOV pc, lr
                out.ends_flow = true;
            } else {
                return false;
            }
            return true;
        }

        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto classify_t32(std::uint32_t raw, std::uintptr_t address, insn &out) -> bool {
            const std::uint32_t  hw1     = field(raw, 0, 16);
            const std::uint32_t  hw2     = field(raw, 16, 16);
            const std::uintptr_t pc      = address + 4;
            const std::uintptr_t aligned = pc & ~static_cast<std::uintptr_t>(3);
            const bool           add     = field(hw1, 7, 1) != 0;
            const auto           rt      = static_cast<std::uint8_t>(field(hw2, 12, 4));

            // VLDR is 1110 1101 in T32; 1111 1101 is LDC2, which Capstone decodes for p9.
            if ((hw1 & 0xF000U) == 0xE000U && classify_vldr((hw1 << 16) | hw2, aligned, out)) {
                return true;
            }
            if ((hw1 & 0xF800U) == 0xF000U && (hw2 & 0x8000U) != 0) {
                const std::uint32_t s  = field(hw1, 10, 1);
                const std::uint32_t j1 = field(hw2, 13, 1);
                const std::uint32_t j2 = field(hw2, 11, 1);
                // S:I1:I2:imm10 with I = NOT(J XOR S), shared by T4, BL and BLX.
                const std::uint32_t hi = (s << 12) | ((~(j1 ^ s) & 1U) << 11) |
                                         ((~(j2 ^ s) & 1U) << 10) | field(hw1, 0, 10);
                if ((hw2 & 0xD000U) == 0x8000U && field(hw1, 6, 4) < 0xE) {
                    // B<c> T3: S:J2:J1:imm6:imm11:0
                    const std::uint32_t imm = (s << 20) | (j2 << 19) | (j1 << 18) |
                                              (field(hw1, 0, 6) << 12) | (field(hw2, 0, 11) << 1);
                    out.kind                = kind::cond_jump;
                    out.target              = add_offset(pc, sext(imm, 21));
                    out.cond                = static_cast<std::uint8_t>(field(hw1, 6, 4));
                } else if ((hw2 & 0xD000U) == 0x9000U) {
                    out.kind      = kind::rel_jump;
                    out.target    = add_offset(pc, sext((hi << 12) | (field(hw2, 0, 11) << 1), 25));
                    out.ends_flow = true;
                } else if ((hw2 & 0xD000U) == 0xD000U) {
                    out.kind   = kind::rel_call; // BL stays in Thumb
                    out.target = add_offset(pc, sext((hi << 12) | (field(hw2, 0, 11) << 1), 25)) |
                                 1U;
                } else if ((hw2 & 0xD001U) == 0xC000U) {
                    out.kind = kind::rel_call; // BLX imm switches to A32
                    out.target =
                        add_offset(aligned, sext((hi << 12) | (field(hw2, 1, 10) << 2), 25));
                } else {
                    return false;
                }
            } else if ((hw1 & 0xFE1FU) == 0xF81FU && field(hw1, 5, 2) != 3) {
                // LDR{S}{B,H} (literal); with Rt = pc the byte forms are PLD and PLI, and the
                // halfword forms are unallocated hints that Capstone does not decode.
                const std::uint32_t size = field(hw1, 5, 2);
                const bool          sign = field(hw1, 8, 1) != 0;
                const bool          hint = rt == reg_pc && size == 0;
                if (sign && size == 2) {
                    return false;
                }
                set_literal(out,
                            aligned,
                            add,
                            field(hw2, 0, 12),
                            hint ? 0 : rt,
                            hint ? 0 : static_cast<std::uint8_t>(1U << size));
                out.ends_flow = rt == reg_pc && size == 2;
            } else if ((hw1 & 0xFF7FU) == 0xE95FU) {
                set_literal(out, aligned, add, field(hw2, 0, 8) * 4, rt, 8); // LDRD
            } else if (((hw1 & 0xFBFFU) == 0xF20FU || (hw1 & 0xFBFFU) == 0xF2AFU) &&
                       (hw2 & 0x8000U) == 0) {
                // ADR T3 (ADDW) and T2 (SUBW): i:imm3:imm8.
                const std::uint32_t imm = (field(hw1, 10, 1) << 11) | (field(hw2, 12, 3) << 8) |
                                          field(hw2, 0, 8);
                const auto          rd  = static_cast<std::uint8_t>(field(hw2, 8, 4));
                out.kind                = kind::pc_rel_addr;
                out.target              = field(hw1, 7, 1) != 0 ? aligned - imm : aligned + imm;
                out.reg                 = rd;
                out.ends_flow           = rd == reg_pc;
            } else if ((hw1 == 0xE8BDU && (hw2 & 0x8000U) != 0) || // POP.W {..., pc}
                       (hw1 == 0xF85DU && hw2 == 0xFB04U)) {       // LDR pc, [sp], #4
                out.kind      = kind::ret;
                out.ends_flow = true;
            } else {
                return false;
            }
            return true;
        }

        /// Every other instruction, from Capstone's operands: a pc read makes it unsupported,
        /// a pc write an indirect branch. Capstone lists no pc operand for BX, BLX, BXJ, TBB
        /// and TBH, and reports ERET's pc write only as an implicit one.
        auto classify_arm_operands(const cs_insn &ci, bool unconditional, insn &out) -> void {
            const cs_detail &d         = *ci.detail;
            bool             reads_pc  = false;
            bool             writes_pc = false;
            for (const cs_arm_op &op : std::span {d.arm.operands}.first(d.arm.op_count)) {
                if (op.type == ARM_OP_REG && op.reg == ARM_REG_PC) {
                    reads_pc  = reads_pc || (op.access & CS_AC_READ) != 0;
                    writes_pc = writes_pc || (op.access & CS_AC_WRITE) != 0;
                } else if (op.type == ARM_OP_MEM &&
                           (op.mem.base == ARM_REG_PC || op.mem.index == ARM_REG_PC)) {
                    reads_pc = true;
                }
            }
            const auto     implicit = std::span {d.regs_write}.first(d.regs_write_count);
            const unsigned id       = ci.id;
            const bool     call     = id == ARM_INS_BLX;
            writes_pc               = writes_pc || call || id == ARM_INS_BX || id == ARM_INS_BXJ ||
                                      id == ARM_INS_TBB || id == ARM_INS_TBH ||
                                      std::ranges::find(implicit, ARM_REG_PC) != implicit.end();
            if (reads_pc) {
                out.kind = kind::unsupported;
            } else if (writes_pc) {
                out.kind = kind::indirect_branch;
            }
            out.ends_flow = writes_pc && !call && unconditional;
        }

        auto classify_arm32(const cs_insn &ci, bool thumb, insn &out) -> void {
            const std::uint32_t w = out.raw;
            // Capstone's cc is not used: it reports 15 for some unconditional A32 forms (BL,
            // BX r3), and in Thumb mode it carries IT state over from earlier decode calls.
            out.cond = cond_al;
            if (!thumb && field(w, 28, 4) != 0xF) {
                out.cond = static_cast<std::uint8_t>(field(w, 28, 4));
            }
            bool matched = false;
            if (!thumb) {
                matched = classify_a32(w, out.address, out);
            } else if (out.length == 2) {
                matched = classify_t16(w, out.address, out);
            } else {
                matched = classify_t32(w, out.address, out);
            }
            if (!matched) {
                classify_arm_operands(ci, out.cond == cond_al, out);
            }
            // ARM32 addresses wrap at 32 bits.
            out.target = static_cast<std::uint32_t>(out.target);
        }
#endif
    } // namespace

    auto decoder::open(isa mode) -> std::expected<decoder, error> {
        mark_heap_in_use();

        cs_arch cs_architecture = CS_ARCH_X86;
        cs_mode cs_flags        = mode == isa::x86_64 ? CS_MODE_64 : CS_MODE_32;
        if (mode == isa::aarch64) {
#ifdef SHNG_CAPSTONE_AARCH64
            cs_architecture = CS_ARCH_AARCH64;
            cs_flags        = CS_MODE_LITTLE_ENDIAN;
#else
            return make_error(errc::invalid_argument);
#endif
        } else if (mode == isa::rv64) {
#ifdef SHNG_CAPSTONE_RISCV
            cs_architecture = CS_ARCH_RISCV;
            // cs_mode is a flag set; Capstone expects OR-ed values outside its enumerators.
            // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
            cs_flags = static_cast<cs_mode>(CS_MODE_RISCV64 | CS_MODE_RISCV_C | CS_MODE_RISCV_FD |
                                            CS_MODE_RISCV_A | CS_MODE_RISCV_ZBA |
                                            CS_MODE_RISCV_ZBB | CS_MODE_RISCV_ZBS);
#else
            return make_error(errc::invalid_argument);
#endif
        } else if (mode == isa::arm || mode == isa::thumb) {
#ifdef SHNG_CAPSTONE_ARM32
            cs_architecture = CS_ARCH_ARM;
            cs_flags        = mode == isa::thumb ? CS_MODE_THUMB : CS_MODE_ARM;
#else
            return make_error(errc::invalid_argument);
#endif
        }

        csh          handle = 0;
        const cs_err cs     = cs_open(cs_architecture, cs_flags, &handle);
        if (cs != CS_ERR_OK) {
            return make_error(errc::bad_allocation, 0, static_cast<std::uint32_t>(cs));
        }
        if (const cs_err err = cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON); err != CS_ERR_OK) {
            cs_close(&handle);
            return make_error(errc::bad_allocation, 0, static_cast<std::uint32_t>(err));
        }
        cs_insn *scratch = cs_malloc(handle);
        if (scratch == nullptr) {
            cs_close(&handle);
            return make_error(errc::bad_allocation);
        }
        return decoder {handle, scratch, mode};
    }

    auto decoder::decode(std::uintptr_t address, std::span<const std::uint8_t> bytes) const
        -> std::expected<insn, error> {
        const std::uint8_t *code = bytes.data();
        std::size_t         size = bytes.size();
        std::uint64_t       addr = address;
        auto               *ci   = static_cast<cs_insn *>(scratch_);

        if (size == 0 || !cs_disasm_iter(handle_, &code, &size, &addr, ci) ||
            ci->size > std::tuple_size_v<decltype(insn::bytes)>) {
            return make_error(errc::failed_to_decode, address);
        }

        insn out {};
        out.address = address;
        out.length  = static_cast<std::uint8_t>(ci->size);
        out.kind    = kind::plain;
        std::memcpy(out.bytes.data(), std::data(ci->bytes), ci->size);
#ifdef SHNG_CAPSTONE_AARCH64
        if (mode_ == isa::aarch64) {
            std::memcpy(&out.raw, out.bytes.data(), sizeof out.raw);
            if constexpr (std::endian::native == std::endian::big) {
                out.raw = std::byteswap(out.raw);
            }
            classify_aarch64(out.raw, address, out);
            return out;
        }
#endif
#ifdef SHNG_CAPSTONE_RISCV
        if (mode_ == isa::rv64) {
            // bytes past `length` are zero, so a compressed instruction leaves the high half 0.
            std::memcpy(&out.raw, out.bytes.data(), sizeof out.raw);
            if constexpr (std::endian::native == std::endian::big) {
                out.raw = std::byteswap(out.raw);
            }
            if (ci->size == 2) {
                out.regs = rv64c_regs(out.raw);
                classify_rv64c(out.raw, address, out);
            } else {
                out.regs = rv64_regs(out.raw);
                classify_rv64(out.raw, address, out);
            }
            return out;
        }
#endif
#ifdef SHNG_CAPSTONE_ARM32
        if (mode_ == isa::arm || mode_ == isa::thumb) {
            // The A32 word, or the T32 halfwords first to last, each little-endian; bytes past
            // `length` are zero, so a 16-bit instruction leaves the high half 0.
            std::memcpy(&out.raw, out.bytes.data(), sizeof out.raw);
            if constexpr (std::endian::native == std::endian::big) {
                out.raw = std::byteswap(out.raw);
            }
            out.thumb = mode_ == isa::thumb;
            classify_arm32(*ci, out.thumb, out);
            return out;
        }
#endif
        out.disp_offset = ci->detail->x86.encoding.disp_offset;
        out.disp_size   = ci->detail->x86.encoding.disp_size;
        out.imm_offset  = ci->detail->x86.encoding.imm_offset;
        out.imm_size    = ci->detail->x86.encoding.imm_size;
        classify(*ci, out);
        if (mode_ == isa::x86_32) {
            out.target = static_cast<std::uint32_t>(out.target);
        }
        return out;
    }

    decoder::decoder(decoder &&other) noexcept
        : handle_(other.handle_),
          scratch_(other.scratch_),
          mode_(other.mode_) {
        other.handle_  = 0;
        other.scratch_ = nullptr;
    }

    auto decoder::operator=(decoder &&other) noexcept -> decoder & {
        if (this != &other) {
            this->~decoder();
            handle_        = other.handle_;
            scratch_       = other.scratch_;
            mode_          = other.mode_;
            other.handle_  = 0;
            other.scratch_ = nullptr;
        }
        return *this;
    }

    decoder::~decoder() {
        if (handle_ != 0) {
            cs_free(static_cast<cs_insn *>(scratch_), 1);
            auto h = static_cast<csh>(handle_);
            cs_close(&h);
        }
    }
} // namespace shng::detail::decode
