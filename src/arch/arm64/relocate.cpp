#include "arch/arm64/relocate.hpp"

#include "arch/arm64/jumps.hpp"

namespace shng::detail::arm64 {
    namespace {
        using decode::insn;
        using decode::kind;

        constexpr std::size_t k_max_insns = k_max_reloc_insns;

        enum class form : std::uint8_t {
            copy,
            /// B or BL re-encoded for the new address.
            branch,
            /// B.cond, CBZ/CBNZ or TBZ/TBNZ re-encoded for the new address.
            cond,
            /// LDR (literal) re-encoded for the new address.
            load,
            nop,
            /// B.AL/B.NV as a plain B.
            b_near,
            b_abs,
            bl_abs,
            /// Inverted conditional branch over a plain B.
            cond_b,
            /// Inverted conditional branch over the x16 literal branch.
            cond_abs,
            adr_abs,
            /// GPR literal load through its own destination register.
            load_abs,
            /// S/D/Q literal load through x17.
            load_simd_abs,
        };

        enum class branch_class : std::uint8_t { none, b, bl, bcond, cb, tb };

        struct slot {
            form          shape {};
            branch_class  branch {};
            std::uint16_t offset {};
            /// Index of the stolen instruction an internal branch lands on, or k_max_insns.
            std::size_t internal {k_max_insns};
        };

        constexpr std::uint32_t k_x17 = 17;
        constexpr std::uint32_t k_xzr = 31;

        // LDR Xt, #imm (literal) with the literal `words` instructions ahead.
        constexpr auto ldr_literal_x(std::uint32_t t, std::uint32_t words) -> std::uint32_t {
            return 0x5800'0000U | (words << 5) | t;
        }

        constexpr auto b_words(std::uint32_t words) -> std::uint32_t {
            return 0x1400'0000U | words;
        }

        // B.cond/BC.cond and CBZ/CBNZ keep imm19 at bits 23:5, TBZ/TBNZ imm14 at bits 18:5.
        constexpr std::uint32_t k_imm19_mask = 0x7FFFFU << 5;
        constexpr std::uint32_t k_imm14_mask = 0x3FFFU << 5;
        // CBZ<->CBNZ, TBZ<->TBNZ.
        constexpr std::uint32_t k_cb_tb_op = 1U << 24;
        // Words from an inverted conditional branch to the instruction after its expansion:
        // over one B, or over the 16-byte literal branch.
        constexpr std::uint32_t k_skip_b   = 2;
        constexpr std::uint32_t k_skip_abs = 5;

        auto classify_branch(const insn &i) -> branch_class {
            const std::uint32_t w = i.raw;
            switch (i.kind) {
                case kind::rel_jump:
                    return (w & 0xFC00'0000U) == 0x1400'0000U ? branch_class::b
                                                              : branch_class::none;
                case kind::rel_call:
                    return (w & 0xFC00'0000U) == 0x9400'0000U ? branch_class::bl
                                                              : branch_class::none;
                case kind::cond_jump:
                    if ((w & 0xFF00'0000U) == 0x5400'0000U) {
                        return branch_class::bcond;
                    }
                    if ((w & 0x7E00'0000U) == 0x3400'0000U) {
                        return branch_class::cb;
                    }
                    if ((w & 0x7E00'0000U) == 0x3600'0000U) {
                        return branch_class::tb;
                    }
                    return branch_class::none;
                default:
                    return branch_class::none;
            }
        }

        auto reaches(branch_class c, std::uintptr_t from, std::uintptr_t to) -> bool {
            switch (c) {
                case branch_class::b:
                case branch_class::bl:
                    return fits_b26(from, to);
                case branch_class::bcond:
                case branch_class::cb:
                    return fits_imm19(from, to);
                case branch_class::tb:
                    return fits_imm14(from, to);
                case branch_class::none:
                    break;
            }
            return false;
        }

        /// `w` with its branch displacement replaced by the one from `from` to `to`.
        auto rebranch(branch_class c, std::uint32_t w, std::uintptr_t from, std::uintptr_t to)
            -> std::uint32_t {
            switch (c) {
                case branch_class::b:
                case branch_class::bl:
                    return (w & 0xFC00'0000U) | imm_field(from, to, 26);
                case branch_class::bcond:
                case branch_class::cb:
                    return (w & ~k_imm19_mask) | (imm_field(from, to, 19) << 5);
                case branch_class::tb:
                    return (w & ~k_imm14_mask) | (imm_field(from, to, 14) << 5);
                case branch_class::none:
                    break;
            }
            return w;
        }

        /// The inverse of conditional branch `w`, branching `skip` words ahead. BC.cond keeps its
        /// bit 4.
        auto inverted_skip(branch_class c, std::uint32_t w, std::uint32_t skip) -> std::uint32_t {
            switch (c) {
                case branch_class::bcond:
                    return ((w & ~k_imm19_mask) ^ 1U) | (skip << 5);
                case branch_class::cb:
                    return ((w & ~k_imm19_mask) ^ k_cb_tb_op) | (skip << 5);
                case branch_class::tb:
                    return ((w & ~k_imm14_mask) ^ k_cb_tb_op) | (skip << 5);
                default:
                    break;
            }
            return w;
        }

        // LDR (literal) opc at bits 31:30 and V at bit 26.
        auto literal_opc(std::uint32_t w) -> std::uint32_t {
            return w >> 30;
        }

        auto literal_simd(std::uint32_t w) -> bool {
            return (w & (1U << 26)) != 0;
        }

        constexpr std::uint32_t k_opc_prfm = 3;

        /// LDR (immediate, unsigned offset 0) of the literal's width: `t` loaded from [Xn].
        auto load_from(std::uint32_t literal, std::uint32_t t, std::uint32_t n) -> std::uint32_t {
            // Indexed by opc: W, X, SW for GPRs; S, D, Q for SIMD.
            constexpr std::array<std::uint32_t, 3> k_gpr {0xB940'0000U, 0xF940'0000U, 0xB980'0000U};
            constexpr std::array<std::uint32_t, 3> k_simd {0xBD40'0000U,
                                                           0xFD40'0000U,
                                                           0x3DC0'0000U};
            const std::uint32_t                    opc = literal_opc(literal);
            // opc 3 is PRFM or unallocated, both handled before an expansion is chosen.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::uint32_t base = literal_simd(literal) ? k_simd[opc] : k_gpr[opc];
            return base | (n << 5) | t;
        }

        auto size_of(form shape) -> std::size_t {
            switch (shape) {
                case form::copy:
                case form::branch:
                case form::cond:
                case form::load:
                case form::nop:
                case form::b_near:
                    return k_insn_size;
                case form::cond_b:
                    return 2 * k_insn_size;
                case form::b_abs:
                case form::adr_abs:
                    return 16;
                case form::bl_abs:
                case form::cond_abs:
                case form::load_abs:
                case form::load_simd_abs:
                    return 20;
            }
            return 0;
        }

        class writer {
          public:
            explicit writer(std::uint8_t *at) : at_(at) {}

            auto u32(std::uint32_t v) -> void {
                for (int i = 0; i < 4; ++i) {
                    // Bounded by the size planned for the slot.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                    *at_++ = static_cast<std::uint8_t>(v >> (8 * i));
                }
            }

            auto u64(std::uintptr_t v) -> void {
                const auto wide = static_cast<std::uint64_t>(v);
                u32(static_cast<std::uint32_t>(wide));
                u32(static_cast<std::uint32_t>(wide >> 32));
            }

          private:
            std::uint8_t *at_;
        };
    } // namespace

    // Plans every instruction, then emits them; the plan and the emission share the slot table.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto relocate(std::span<const decode::insn> insns,
                  std::uintptr_t                dest,
                  bool allow_scratch_clobber) -> std::expected<relocated, error> {
        if (insns.empty() || dest % k_insn_size != 0) {
            return make_error(errc::invalid_argument, dest);
        }
        if (insns.size() > k_max_insns) {
            return make_error(errc::not_enough_space, insns.front().address);
        }

        const std::uintptr_t begin = insns.front().address;
        const std::uintptr_t end   = insns.back().address + insns.back().length;

        // Pass 1: choose a form for every instruction. Internal branches span at most
        // k_max_reloc bytes and always keep their direct form, so each form depends only on the
        // instruction's own relocated address and one forward sweep fixes every offset.
        std::array<slot, k_max_insns> slots {};
        std::size_t                   size = 0;
        for (std::size_t n = 0; n < insns.size(); ++n) {
            // Index bounded by the loop or capacity guard.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const insn &i = insns[n];
            slot       &s = slots[n];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const std::uintptr_t here = dest + size;

            switch (i.kind) {
                case kind::plain:
                case kind::ret:
                case kind::indirect_branch:
                    s.shape = form::copy;
                    break;
                case kind::rel_jump:
                case kind::rel_call:
                case kind::cond_jump: {
                    s.branch = classify_branch(i);
                    if (s.branch == branch_class::none) {
                        return make_error(errc::unsupported_instruction, i.address);
                    }
                    bool internal = false;
                    if (i.target >= begin && i.target < end) {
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
                    const bool direct = internal || reaches(s.branch, here, i.target);
                    if (s.branch == branch_class::b || s.branch == branch_class::bl) {
                        s.shape = direct ? form::branch : form::b_abs;
                        if (!direct && s.branch == branch_class::bl) {
                            s.shape = form::bl_abs;
                        }
                    } else if (direct) {
                        s.shape = form::cond;
                    } else if (s.branch == branch_class::bcond && (i.raw & 0xEU) == 0xEU) {
                        // AL and NV always branch.
                        s.shape = fits_b26(here, i.target) ? form::b_near : form::b_abs;
                    } else {
                        // The skipped B sits one instruction after the inverted branch. Only a
                        // target beyond B reach costs x16, which may be live inside the function.
                        s.shape = fits_b26(here + k_insn_size, i.target) ? form::cond_b
                                                                         : form::cond_abs;
                    }
                    break;
                }
                case kind::pc_rel_addr:
                    // The stolen bytes hold the patch once the hook is enabled. ADRP is exempt:
                    // its value is only a page base, and the address the code goes on to use
                    // (page + lo12) is not visible here.
                    if ((i.raw & 0x8000'0000U) == 0 && i.target >= begin && i.target < end) {
                        return make_error(errc::unsupported_instruction, i.address);
                    }
                    s.shape = form::adr_abs;
                    break;
                case kind::pc_rel_load:
                    if (!literal_simd(i.raw) && literal_opc(i.raw) == k_opc_prfm) {
                        s.shape = form::nop;
                    } else if (i.target >= begin && i.target < end) {
                        return make_error(errc::unsupported_instruction, i.address);
                    } else if (fits_imm19(here, i.target)) {
                        s.shape = form::load;
                    } else if (literal_simd(i.raw)) {
                        if (!allow_scratch_clobber) {
                            return make_error(errc::unsupported_instruction, i.address);
                        }
                        s.shape = form::load_simd_abs;
                    } else {
                        // The expansion would use Rt 31 as the base register, which is SP.
                        if ((i.raw & 0x1FU) == k_xzr) {
                            return make_error(errc::unsupported_instruction, i.address);
                        }
                        s.shape = form::load_abs;
                    }
                    break;
                default:
                    return make_error(errc::unsupported_instruction, i.address);
            }

            s.offset = static_cast<std::uint16_t>(size);
            size += size_of(s.shape);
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
            const std::uint32_t  rt = i.raw & 0x1FU;

            out.maps[n]     = threads::ip_map {.from = i.address, .to = here};
            const auto back = [&](std::size_t at, std::uintptr_t original) -> void {
                out.back_maps[out.back_count++] =
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    threads::ip_map {.from = here + at, .to = original};
            };
            back(0, i.address);

            switch (s.shape) {
                case form::copy:
                    w.u32(i.raw);
                    break;
                case form::branch:
                case form::cond:
                    w.u32(rebranch(s.branch, i.raw, here, to));
                    break;
                case form::load:
                    // LDR (literal) keeps imm19 where CBZ does.
                    w.u32(rebranch(branch_class::cb, i.raw, here, i.target));
                    break;
                case form::nop:
                    w.u32(k_nop);
                    break;
                case form::b_near:
                    w.u32(b_words(imm_field(here, to, 26)));
                    break;
                case form::b_abs:
                    for (const std::uint32_t word : encode_abs_branch(to)) {
                        w.u32(word);
                    }
                    back(4, i.address);
                    break;
                case form::bl_abs:
                    for (const std::uint32_t word : encode_abs_call(to)) {
                        w.u32(word);
                    }
                    back(4, i.address);
                    // The B #12 runs once the call has returned.
                    back(8, i.address + i.length);
                    break;
                case form::cond_b:
                    w.u32(inverted_skip(s.branch, i.raw, k_skip_b));
                    w.u32(b_words(imm_field(here + k_insn_size, to, 26)));
                    // Reaching the B means the original branch is taken.
                    back(4, to);
                    break;
                case form::cond_abs:
                    w.u32(inverted_skip(s.branch, i.raw, k_skip_abs));
                    for (const std::uint32_t word : encode_abs_branch(to)) {
                        w.u32(word);
                    }
                    // Reaching the absolute branch means the original branch is taken, and
                    // re-evaluating it could test a register the LDR x16 overwrote.
                    back(4, to);
                    back(8, to);
                    break;
                case form::adr_abs:
                    w.u32(ldr_literal_x(rt, 2));
                    w.u32(b_words(3));
                    w.u64(i.target);
                    back(4, i.address);
                    break;
                case form::load_abs:
                case form::load_simd_abs: {
                    const std::uint32_t base = s.shape == form::load_abs ? rt : k_x17;
                    w.u32(ldr_literal_x(base, 3));
                    w.u32(load_from(i.raw, rt, base));
                    w.u32(b_words(3));
                    w.u64(i.target);
                    back(4, i.address);
                    back(8, i.address);
                    break;
                }
            }
        }
        out.map_count = static_cast<std::uint8_t>(insns.size());
        return out;
    }
} // namespace shng::detail::arm64
