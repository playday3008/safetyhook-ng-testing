#include "arch/x86/relocate.hpp"

#include <cstring>

#include <array>
#include <optional>
#include <tuple>

#include <shng/os.hpp>

#include "arch/x86/jumps.hpp"

namespace shng::detail::x86 {
    namespace {
        using decode::insn;
        using decode::kind;

        constexpr std::size_t k_max_insns = std::tuple_size_v<decltype(relocated::maps)>;

        enum class form : std::uint8_t {
            copy,
            pc_rel_mem,
            jmp,
            call,
            jcc,
#ifdef SHNG_ARCH_X64
            jmp_abs,
            call_abs,
            jcc_abs,
#else
            /// `call` to a get_pc_thunk, replaced by `mov r32, original return address`.
            pc_thunk,
            /// `call $+5`, replaced by `push <original return address>`.
            push_ret,
#endif // NOLINT(readability-trailing-comma)
        };

        struct slot {
            form         shape {};
            std::uint8_t offset {};
            /// Index of the stolen instruction an internal branch lands on, or k_max_insns.
            std::size_t internal {k_max_insns};
            /// Destination register of a pc_thunk form.
            std::uint8_t reg {};
        };

        constexpr std::size_t k_jmp_size  = 5;
        constexpr std::size_t k_call_size = 5;
        constexpr std::size_t k_jcc_size  = 6;
#ifdef SHNG_ARCH_X64
        // FF 15 02 00 00 00; EB 08; u64
        constexpr std::size_t k_call_abs_size       = 16;
        constexpr std::size_t k_call_abs_jmp_offset = 6;
        // 7x^1 0E; FF 25 00 00 00 00; u64
        constexpr std::size_t k_jcc_abs_size       = 16;
        constexpr std::size_t k_jcc_abs_jmp_offset = 2;
#else
        // B8+r imm32
        constexpr std::size_t k_mov_imm32_size = 5;
        // 68 imm32
        constexpr std::size_t k_push_imm32_size = 5;

        /// True if the legacy prefixes of `i` include 66 (operand size), which makes a branch
        /// truncate EIP to 16 bits.
        auto has_operand_size_prefix(const insn &i) -> bool {
            for (std::size_t n = 0; n < i.length; ++n) {
                switch (i.bytes[n]) {
                    case 0x66:
                        return true;
                    case 0x26:
                    case 0x2E:
                    case 0x36:
                    case 0x3E:
                    case 0x64:
                    case 0x65:
                    case 0x67:
                    case 0xF0:
                    case 0xF2:
                    case 0xF3:
                        continue;
                    default:
                        return false;
                }
            }
            return false;
        }

        /// Register r if `target` starts with `mov r32, [esp]; ret` (8B /r, SIB 24; C3), the body
        /// of a get_pc_thunk. The 16 bytes at `target` must be readable before they are inspected.
        auto pc_thunk_register(std::uintptr_t target) -> std::optional<std::uint8_t> {
            constexpr std::uintptr_t k_probe = 16;
            for (std::uintptr_t at = target; at - target < k_probe;) {
                const auto r = os::query(at);
                if (!r || r->free || !os::has(r->prot, os::access::read)) {
                    return std::nullopt;
                }
                const std::uintptr_t next = r->base + r->size;
                if (next <= at) {
                    return std::nullopt;
                }
                at = next;
            }
            std::array<std::uint8_t, 4> b {};
            std::memcpy(b.data(), reinterpret_cast<const void *>(target), b.size());
            // mod 00, rm 100 (SIB); SIB 24 is [esp] with no index.
            if (b[0] != 0x8B || (b[1] & 0xC7) != 0x04 || b[2] != 0x24 || b[3] != 0xC3) {
                return std::nullopt;
            }
            const auto reg = static_cast<std::uint8_t>((b[1] >> 3) & 7);
            // mov esp, [esp]; ret does not return to the caller.
            if (reg == 4) {
                return std::nullopt;
            }
            return reg;
        }
#endif

        auto size_of(form shape, const insn &i) -> std::size_t {
            switch (shape) {
                case form::copy:
                case form::pc_rel_mem:
                    return i.length;
                case form::jmp:
                    return k_jmp_size;
                case form::call:
                    return k_call_size;
                case form::jcc:
                    return k_jcc_size;
#ifdef SHNG_ARCH_X64
                case form::jmp_abs:
                    return k_abs_size;
                case form::call_abs:
                    return k_call_abs_size;
                case form::jcc_abs:
                    return k_jcc_abs_size;
#else
                case form::pc_thunk:
                    return k_mov_imm32_size;
                case form::push_ret:
                    return k_push_imm32_size;
#endif
            }
            return 0;
        }

        class writer {
          public:
            explicit writer(std::uint8_t *at) : at_(at) {}

            auto u8(std::uint8_t v) -> void { *at_++ = v; }

            auto u32(std::uint32_t v) -> void {
                for (int i = 0; i < 4; ++i) {
                    u8(static_cast<std::uint8_t>(v >> (8 * i)));
                }
            }

            auto u64(std::uint64_t v) -> void {
                for (int i = 0; i < 8; ++i) {
                    u8(static_cast<std::uint8_t>(v >> (8 * i)));
                }
            }

            /// rel32 from the end of a field ending `tail` bytes after the current position.
            auto rel32(std::uintptr_t here, std::size_t tail, std::uintptr_t to) -> void {
                u32(static_cast<std::uint32_t>(to - (here + tail)));
            }

            auto bytes(const std::uint8_t *src, std::size_t n) -> void {
                std::memcpy(at_, src, n);
                at_ += n;
            }

          private:
            std::uint8_t *at_;
        };

        auto is_branch(kind k) -> bool {
            return k == kind::rel_jump || k == kind::rel_call || k == kind::cond_jump;
        }
    } // namespace

    // Plans every instruction, then emits them; the plan and the emission share the slot table.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto relocate(std::span<const decode::insn> insns, std::uintptr_t dest)
        -> std::expected<relocated, error> {
        if (insns.empty()) {
            return make_error(errc::invalid_argument, dest);
        }
        if (insns.size() > k_max_insns) {
            return make_error(errc::not_enough_space, insns.front().address);
        }

        const std::uintptr_t begin = insns.front().address;
        const std::uintptr_t end   = insns.back().address + insns.back().length;

        // Pass 1: choose a form for every instruction. Forms only depend on the instruction's
        // own relocated address (internal branches always use rel32), so one forward sweep fixes
        // every offset before anything is encoded.
        std::array<slot, k_max_insns> slots {};
        std::size_t                   size = 0;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn &i = insns[n];
            slot       &s = slots[n];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::uintptr_t here = dest + size;

            // A 66-prefixed branch (rel16, or rel8 with 16-bit operand size, x86_32 only)
            // truncates EIP and a 66-prefixed call pushes a 16-bit return address.
            if (i.kind == kind::loop_like || i.kind == kind::unsupported ||
                (is_branch(i.kind) && i.imm_size == 2)) {
                return make_error(errc::unsupported_instruction, i.address);
            }
#ifndef SHNG_ARCH_X64
            if (is_branch(i.kind) && has_operand_size_prefix(i)) {
                return make_error(errc::unsupported_instruction, i.address);
            }
#endif

            bool internal = false;
            if (is_branch(i.kind) && i.target >= begin && i.target < end) {
                for (std::size_t t = 0; t < insns.size(); ++t) {
                    // Index bounded by the loop or capacity guard.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    if (insns[t].address == i.target) {
                        s.internal = t;
                        break;
                    }
                }
                if (s.internal == k_max_insns) {
                    return make_error(errc::unsupported_instruction, i.address);
                }
                internal = true;
            }
            const auto reaches = [&](std::size_t near_size) -> bool {
                return internal || fits_rel32(here + near_size, i.target);
            };

            switch (i.kind) {
                case kind::pc_rel_mem:
                    if (!fits_rel32(here + i.length, i.target)) {
                        return make_error(errc::ip_relative_out_of_range, i.address);
                    }
                    s.shape = form::pc_rel_mem;
                    break;
                case kind::rel_jump:
                    s.shape = form::jmp;
#ifdef SHNG_ARCH_X64
                    if (!reaches(k_jmp_size)) {
                        s.shape = form::jmp_abs;
                    }
#endif
                    break;
                case kind::rel_call:
                    s.shape = form::call;
#ifdef SHNG_ARCH_X64
                    if (!reaches(k_call_size)) {
                        s.shape = form::call_abs;
                    }
#else
                    // call $+5; pop r32 reads the return address as the PIC base.
                    if (i.target == i.address + i.length) {
                        s.shape = form::push_ret;
                    } else if (const auto reg = pc_thunk_register(i.target)) {
                        s.shape = form::pc_thunk;
                        s.reg   = *reg;
                    }
#endif
                    break;
                case kind::cond_jump:
                    s.shape = form::jcc;
#ifdef SHNG_ARCH_X64
                    if (!reaches(k_jcc_size)) {
                        s.shape = form::jcc_abs;
                    }
#endif
                    break;
                default:
                    s.shape = form::copy;
                    break;
            }
            static_cast<void>(reaches);

            s.offset = static_cast<std::uint8_t>(size);
            size += size_of(s.shape, i);
            if (size > k_max_reloc) {
                return make_error(errc::not_enough_space, i.address);
            }
        }

        // Pass 2: encode.
        relocated out {};
        out.size = size;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn          &i    = insns[n];
            const slot          &s    = slots[n];
            const std::uintptr_t here = dest + s.offset;
            const std::uintptr_t to   = s.internal != k_max_insns ? dest + slots[s.internal].offset
                                                                  : i.target;
            writer               w {out.code.data() + s.offset};

            out.maps[n]     = threads::ip_map {.from = i.address, .to = here};
            const auto back = [&](std::size_t at, std::uintptr_t original) -> void {
                out.back_maps[out.back_count++] =
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    threads::ip_map {.from = here + at, .to = original};
            };
            back(0, i.address);

            switch (s.shape) {
                case form::copy:
                    w.bytes(i.bytes.data(), i.length);
                    break;
                case form::pc_rel_mem: {
                    std::array<std::uint8_t, sizeof(i.bytes)> copy {};
                    std::memcpy(copy.data(), i.bytes.data(), i.length);
                    writer {copy.data() + i.disp_offset}.rel32(here, i.length, i.target);
                    w.bytes(copy.data(), i.length);
                    break;
                }
                case form::jmp:
                    w.u8(0xE9);
                    w.rel32(here, k_jmp_size, to);
                    break;
                case form::call:
                    w.u8(0xE8);
                    w.rel32(here, k_call_size, to);
                    break;
                case form::jcc:
                    w.u8(0x0F);
                    w.u8(static_cast<std::uint8_t>(0x80 | i.cond));
                    w.rel32(here, k_jcc_size, to);
                    break;
#ifdef SHNG_ARCH_X64
                case form::jmp_abs: {
                    const auto abs = encode_jmp_abs(to);
                    w.bytes(abs.data(), abs.size());
                    break;
                }
                case form::call_abs:
                    // call [rip+2]; jmp +8; dq target
                    for (const std::uint8_t b : std::to_array<std::uint8_t>(
                             {0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08})) {
                        w.u8(b);
                    }
                    w.u64(to);
                    // The jmp runs once the call has returned, so the thread resumes after it.
                    back(k_call_abs_jmp_offset, i.address + i.length);
                    break;
                case form::jcc_abs: {
                    // Inverted short jcc skips the 14-byte absolute jmp when the branch is not
                    // taken.
                    w.u8(static_cast<std::uint8_t>(0x70 | (i.cond ^ 1)));
                    w.u8(static_cast<std::uint8_t>(k_abs_size));
                    const auto abs = encode_jmp_abs(to);
                    w.bytes(abs.data(), abs.size());
                    // Reaching the absolute jmp means the original branch is taken.
                    back(k_jcc_abs_jmp_offset, to);
                    break;
                }
#else
                case form::pc_thunk:
                    w.u8(static_cast<std::uint8_t>(0xB8 + s.reg));
                    w.u32(static_cast<std::uint32_t>(i.address + i.length));
                    break;
                case form::push_ret:
                    w.u8(0x68);
                    w.u32(static_cast<std::uint32_t>(i.address + i.length));
                    break;
#endif
            }
        }
        out.map_count = static_cast<std::uint8_t>(insns.size());
        return out;
    }
} // namespace shng::detail::x86
