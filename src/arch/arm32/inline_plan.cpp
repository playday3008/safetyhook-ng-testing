#include "arch/arm32/inline_plan.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <expected>
#include <span>
#include <tuple>

#include "arch/arm32/jumps.hpp"
#include "arch/arm32/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::arm32 {
    namespace {
        using decode::kind;

        constexpr std::size_t k_max_insns = std::tuple_size_v<decltype(inline_analysis::insns)>;
        constexpr std::size_t k_tramp_cap = std::tuple_size_v<decltype(inline_plan::trampoline)>;
        constexpr std::size_t k_back_cap  = std::tuple_size_v<decltype(inline_plan::back_maps)>;

        constexpr std::uintptr_t k_mib = 0x10'0000;
        /// `IT` with firstcond AL: every instruction of its block is unconditional.
        constexpr std::uint32_t k_it_firstcond_al = 0xE;

        /// The widest pool slot one relocated instruction takes: an 8-byte literal.
        constexpr std::size_t k_max_pool_slot = 8;
        /// Padding that word-aligns the pool after the jump back.
        constexpr std::size_t k_pool_align = 3;

        // The widest trampoline: thunk, every instruction at its widest expansion with an 8-byte
        // pool slot, the gap relocate() leaves for the jump back, and the pool alignment.
        static_assert(k_abs_jump_max + (k_max_insns * (k_max_insn_expansion + k_max_pool_slot)) +
                          k_jump_back_max + k_pool_align <=
                      k_tramp_cap);
        // Thunk (NOP and LDR), the relocated instructions, the jump back (NOP and LDR) and the
        // LDR of a 10-byte abs_indirect patch.
        static_assert(2 + (k_max_insns * k_max_back_per_insn) + 2 + 1 <= k_back_cap);
        static_assert(k_max_insns <= std::tuple_size_v<decltype(inline_plan::maps)>);
        static_assert(k_max_insns <= k_max_reloc_insns);
        // An IT block can start at the last halfword the widest patch needs and then take four
        // 32-bit instructions.
        static_assert(k_abs_jump_max + (4 * k_t32_size) <=
                      std::tuple_size_v<decltype(inline_plan::patch)>);
        static_assert(k_abs_jump_max + (4 * k_t32_size) <=
                      std::tuple_size_v<decltype(inline_plan::original)>);
        static_assert(k_abs_jump_max + (4 * k_t32_size) <= k_analyze_window);

        auto copied(const decode::insn &i) -> bool {
            return i.kind == kind::plain || i.kind == kind::ret || i.kind == kind::indirect_branch;
        }

        auto relocated_bound(const decode::insn &i) -> std::size_t {
            return copied(i) ? i.length : k_max_insn_expansion;
        }

        auto pool_bound(const decode::insn &i) -> std::size_t {
            if (i.kind == kind::pc_rel_load) {
                return i.literal_size == k_max_pool_slot ? k_max_pool_slot : 4;
            }
            return i.kind == kind::pc_rel_addr ? 4 : 0;
        }

        /// True if `rest` starts with a whole instruction of the given state: 4 bytes in A32;
        /// in T32 2, or 4 when the first halfword's top five bits are 11101, 11110 or 11111.
        auto whole_insn(std::span<const std::uint8_t> rest, bool thumb) -> bool {
            if (!thumb || rest.size() < k_t16_size) {
                return rest.size() >= k_a32_size;
            }
            // Bounded by the size check above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const auto top = static_cast<std::uint32_t>(rest[1]) >> 3;
            return top < 0x1DU || rest.size() >= k_t32_size;
        }

        /// Appends to a fixed buffer; callers size the output before writing.
        class emitter {
          public:
            explicit emitter(std::span<std::uint8_t> out) : out_(out) {}

            auto bytes(std::span<const std::uint8_t> b) -> void {
                std::ranges::copy(b, out_.begin() + static_cast<std::ptrdiff_t>(off_));
                off_ += b.size();
            }

            auto u16(std::uint32_t v) -> void {
                // Bounded by the static_asserts above.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                code_writer {out_.data() + off_}.u16(v);
                off_ += k_t16_size;
            }

            auto u32(std::uint32_t v) -> void {
                // Bounded by the static_asserts above.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                code_writer {out_.data() + off_}.u32(v);
                off_ += k_a32_size;
            }

            auto abs(const abs_jump &j) -> void { bytes(std::span {j.bytes}.first(j.size)); }

            auto skip_to(std::size_t off) -> void { off_ = off; }

            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

          private:
            std::span<std::uint8_t> out_;
            std::size_t             off_ {};
        };
    } // namespace

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto analyze(std::uintptr_t target, jump_form form, std::span<const std::uint8_t> code)
        -> std::expected<inline_analysis, error> {
        const bool           thumb = (target & 1U) != 0;
        const std::uintptr_t at    = target & ~std::uintptr_t {1};
        if (at == 0 || (!thumb && at % k_a32_size != 0) || form == jump_form::hot_patch) {
            return make_error(errc::invalid_argument, target);
        }
        const std::size_t need = form == jump_form::rel32 ? k_a32_size : abs_jump_size(at, thumb);
        if (code.empty()) {
            return make_error(errc::failed_to_query, at);
        }

        auto dec = decode::decoder::open(thumb ? decode::isa::thumb : decode::isa::arm);
        if (!dec) {
            return std::unexpected {dec.error()};
        }

        inline_analysis out {.target = target, .form = form, .patch_size = need};
        std::size_t     covered = 0;
        // Instructions left in the current IT block, and whether they are unconditional.
        std::size_t it_left = 0;
        bool        it_al   = false;
        while (covered < need || it_left != 0) {
            const auto rest = code.subspan(std::min(covered, code.size()));
            if (!whole_insn(rest, thumb)) {
                return make_error(errc::failed_to_query, at + covered);
            }
            if (out.insn_count == k_max_insns) {
                return make_error(errc::not_enough_space, at + covered);
            }
            const auto i = dec->decode(at + covered, rest);
            if (!i) {
                return std::unexpected {i.error()};
            }
            // Index bounded by the capacity guard above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            out.insns[out.insn_count++] = *i;
            covered += i->length;
            // The decoder classifies a T32 instruction as unconditional; inside an IT block a
            // pc write is conditional unless the block's condition is AL, so the code after it
            // still runs.
            bool ends = i->ends_flow;
            if (it_left != 0) {
                --it_left;
                ends = ends && it_al;
            } else if (i->it_mask != 0) {
                it_left = i->it_mask;
                it_al   = ((i->raw >> 4) & 0xFU) == k_it_firstcond_al;
            }
            // The bytes after a flow end may belong to something else, such as a literal pool
            // or the next function.
            if (ends && (covered < need || it_left != 0)) {
                return make_error(errc::not_enough_space, i->address);
            }
        }

        std::size_t size = k_jump_back_max + k_pool_align;
        for (const auto &i : std::span {out.insns}.first(out.insn_count)) {
            size += relocated_bound(i) + pool_bound(i);
        }
        if (form == jump_form::rel32) {
            // The destination thunk. The patch branches to it, so it must be in B (A32) or B.W
            // (T32) reach of the target; pc reads 8 or 4 bytes ahead.
            size += k_abs_jump_max;
            const std::uintptr_t reach = (thumb ? 16 * k_mib : 32 * k_mib) - size - 8;
            out.trampoline_range       = alloc::range_around(at, at + covered, reach);
        } else {
            out.trampoline_range = alloc::anywhere;
        }
        out.trampoline_size = size;
        return out;
    }

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto plan(const inline_analysis        &a,
              std::uintptr_t                destination,
              const alloc::allocation      &t,
              std::span<const std::uint8_t> literal_source) -> std::expected<inline_plan, error> {
        // Bit 0 clear selects A32, which is word-aligned code.
        if (a.insn_count == 0 || a.insn_count > k_max_insns || destination == 0 ||
            (destination & 3U) == 2U) {
            return make_error(errc::invalid_argument, a.target);
        }
        const auto           insns = std::span {a.insns}.first(a.insn_count);
        const bool           thumb = insns.front().thumb;
        const std::uintptr_t at    = insns.front().address;
        if (t.exec == 0 || t.exec % (thumb ? k_t16_size : k_a32_size) != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        const std::uintptr_t state = thumb ? 1U : 0U;

        std::size_t stolen = 0;
        inline_plan p {.patch_address = at};
        emitter     original {p.original};
        for (const auto &i : insns) {
            original.bytes(std::span {i.bytes}.first(i.length));
            stolen += i.length;
        }
        p.patch_size = stolen;

        // The patch, and the destination thunk it may need.
        emitter     patch {p.patch};
        emitter     tramp {p.trampoline};
        std::size_t ahead = 0;
        if (a.form == jump_form::abs_indirect) {
            const abs_jump j = encode_abs_jump(at, destination, thumb);
            patch.abs(j);
            // A leading NOP runs before the LDR.
            ahead = j.size == k_abs_jump_max ? 1 : 0;
        } else {
            const std::uintptr_t dest_code = destination & ~std::uintptr_t {1};
            const bool           same      = (destination & 1U) == state;
            auto                 b         = encode_b(at, dest_code, thumb);
            if (!same || !b) {
                tramp.abs(encode_abs_jump(t.exec, destination, thumb));
                b = encode_b(at, t.exec, thumb);
            }
            if (!b) {
                return make_error(errc::ip_relative_out_of_range, a.target);
            }
            patch.u32(*b);
        }
        if (patch.offset() > stolen) {
            return make_error(errc::invalid_argument, a.target);
        }
        // Never executed. A32 instructions are 4 bytes, so only T32 leaves a remainder.
        while (patch.offset() < stolen) {
            patch.u16(k_nop_t16);
        }

        const std::size_t    thunk = tramp.offset();
        const std::uintptr_t entry = t.exec + thunk;
        p.original_entry           = entry | state;
        const auto rel             = relocate(insns, entry, literal_source);
        if (!rel) {
            return std::unexpected {rel.error()};
        }

        const std::uintptr_t resume    = at + stolen;
        const std::uintptr_t jump_back = entry + rel->size;
        const auto           back_b    = encode_b(jump_back, resume, thumb);
        const abs_jump       back_abs  = encode_abs_jump(jump_back, resume | state, thumb);
        const std::size_t    end       = rel->pool_size != 0
                                             ? thunk + rel->pool_offset + rel->pool_size
                                             : thunk + rel->size + (back_b ? 4 : back_abs.size);
        if (end > t.size || end > k_tramp_cap) {
            return make_error(errc::not_enough_space, t.exec);
        }

        tramp.bytes(std::span {rel->code}.first(rel->size));
        if (back_b) {
            tramp.u32(*back_b);
        } else {
            tramp.abs(back_abs);
        }
        if (rel->pool_size != 0) {
            tramp.skip_to(thunk + rel->pool_offset);
            tramp.bytes(std::span {rel->pool}.first(rel->pool_size));
        }
        p.trampoline_size = tramp.offset();

        std::ranges::copy(std::span {rel->maps}.first(rel->map_count), p.maps.begin());
        p.map_count = rel->map_count;

        const auto back = [&](std::uintptr_t from_ip, std::uintptr_t to_ip) -> void {
            // Bounded by the static_asserts above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.back_maps[p.back_count++] = threads::ip_map {.from = from_ip, .to = to_ip};
        };
        // A thread on the destination thunk has run no original instruction.
        if (thunk != 0) {
            back(t.exec, at);
            if (thunk == k_abs_jump_max) {
                back(t.exec + k_t16_size, at);
            }
        }
        for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
            back(m.from, m.to);
        }
        back(jump_back, resume);
        if (!back_b && back_abs.size == k_abs_jump_max) {
            back(jump_back + k_t16_size, resume);
        }
        // A thread on the LDR.W of a 10-byte patch has run only its NOP; once the original
        // bytes are back, it restarts at the first.
        if (ahead != 0) {
            back(at + k_t16_size, at);
        }
        return p;
    }
} // namespace shng::detail::arm32
