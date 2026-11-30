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

#ifdef SHNG_CAPSTONE_AARCH64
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
            return make_error(errc::unsupported_instruction);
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
