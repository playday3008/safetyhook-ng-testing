#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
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
    } // namespace

    auto decoder::open(isa mode) -> std::expected<decoder, error> {
        mark_heap_in_use();

        csh          handle = 0;
        const cs_err cs =
            cs_open(CS_ARCH_X86, mode == isa::x86_64 ? CS_MODE_64 : CS_MODE_32, &handle);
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
        out.address     = address;
        out.length      = static_cast<std::uint8_t>(ci->size);
        out.kind        = kind::plain;
        out.disp_offset = ci->detail->x86.encoding.disp_offset;
        out.disp_size   = ci->detail->x86.encoding.disp_size;
        out.imm_offset  = ci->detail->x86.encoding.imm_offset;
        out.imm_size    = ci->detail->x86.encoding.imm_size;
        std::memcpy(out.bytes.data(), std::data(ci->bytes), ci->size);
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
