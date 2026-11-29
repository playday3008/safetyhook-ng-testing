#include "arch/arm64/inline_plan.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <expected>
#include <span>
#include <tuple>

#include "arch/arm64/jumps.hpp"
#include "arch/arm64/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::arm64 {
    namespace {
        using decode::kind;

        /// Widest relocation of one instruction (BL, a conditional branch or a GPR literal load
        /// through the x16 or Xt literal form).
        constexpr std::size_t k_max_insn_reloc = k_max_reloc / k_max_reloc_insns;
        /// `B` reaches [-128 MiB, +128 MiB).
        constexpr std::uintptr_t k_b26_reach = std::uintptr_t {1} << 27;

        constexpr std::size_t k_max_insns = std::tuple_size_v<decltype(inline_analysis::insns)>;

        // Any analysis plan() accepts fits the plan: thunk, BTI, every instruction at its widest,
        // and an x16 jump back. The 16-byte abs_indirect patch steals only 4 of these.
        static_assert(k_abs_branch_size + k_insn_size + (k_max_insns * k_max_insn_reloc) +
                          k_abs_branch_size <=
                      std::tuple_size_v<decltype(inline_plan::trampoline)>);
        // Two thunk words, the BTI, the BR x16 inside the abs_indirect patch, three per relocated
        // instruction (relocate.hpp) and two for an x16 jump back.
        static_assert(2 + 1 + 1 + (k_max_insns * 3) + 2 <=
                      std::tuple_size_v<decltype(inline_plan::back_maps)>);
        static_assert(k_max_insns <= std::tuple_size_v<decltype(inline_plan::maps)>);
        static_assert(k_max_insns <= k_max_reloc_insns);
        static_assert(k_abs_branch_size <= std::tuple_size_v<decltype(inline_plan::patch)>);
        static_assert(k_max_insns * k_insn_size <=
                      std::tuple_size_v<decltype(inline_plan::original)>);

        auto patch_size_of(jump_form form) -> std::size_t {
            switch (form) {
                case jump_form::rel32:
                    return k_insn_size;
                case jump_form::abs_indirect:
                    return k_abs_branch_size;
                case jump_form::hot_patch:
                    return 0;
            }
            return 0;
        }

        auto relocated_bound(const decode::insn &i) -> std::size_t {
            switch (i.kind) {
                case kind::plain:
                case kind::ret:
                case kind::indirect_branch:
                    return k_insn_size;
                default:
                    return k_max_insn_reloc;
            }
        }

        /// Appends little-endian instruction words, as AArch64 fetches them on every host.
        class emitter {
          public:
            explicit emitter(std::span<std::uint8_t> out) : out_(out) {}

            auto word(std::uint32_t w) -> void {
                for (std::size_t i = 0; i < k_insn_size; ++i) {
                    // Bounded by the static_asserts above.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    out_[off_++] = static_cast<std::uint8_t>(w >> (8 * i));
                }
            }

            template<std::size_t N>
            auto words(const std::array<std::uint32_t, N> &ws) -> void {
                for (const std::uint32_t w : ws) {
                    word(w);
                }
            }

            auto bytes(std::span<const std::uint8_t> b) -> void {
                std::ranges::copy(b, out_.begin() + static_cast<std::ptrdiff_t>(off_));
                off_ += b.size();
            }

            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

          private:
            std::span<std::uint8_t> out_;
            std::size_t             off_ {};
        };
    } // namespace

    auto analyze(std::uintptr_t                target,
                 jump_form                     form,
                 bool                          allow_scratch_clobber,
                 std::span<const std::uint8_t> code) -> std::expected<inline_analysis, error> {
        const std::size_t need = patch_size_of(form);
        if (target == 0 || target % k_insn_size != 0 || need == 0) {
            return make_error(errc::invalid_argument, target);
        }
        // The absolute form loads its literal into x16 at the target, where it may be live.
        if (form == jump_form::abs_indirect && !allow_scratch_clobber) {
            return make_error(errc::ip_relative_out_of_range, target);
        }
        if (code.empty()) {
            return make_error(errc::failed_to_query, target);
        }

        auto dec = decode::decoder::open(decode::isa::aarch64);
        if (!dec) {
            return std::unexpected {dec.error()};
        }

        inline_analysis out {.target                = target,
                             .form                  = form,
                             .patch_size            = need,
                             .allow_scratch_clobber = allow_scratch_clobber};
        std::size_t     covered = 0;
        while (covered < need) {
            if (covered >= code.size()) {
                return make_error(errc::failed_to_query, target + covered);
            }
            const auto i = dec->decode(target + covered, code.subspan(covered));
            if (!i) {
                return std::unexpected {i.error()};
            }
            // Index bounded by need / k_insn_size, at most 4.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            out.insns[out.insn_count++] = *i;
            covered += i->length;
            // The words after a flow end may belong to something else, such as a literal pool
            // or the next function.
            if (covered < need && i->ends_flow) {
                return make_error(errc::not_enough_space, i->address);
            }
        }

        std::size_t size = k_insn_size; // BTI jc
        for (const auto &i : std::span {out.insns}.first(out.insn_count)) {
            size += relocated_bound(i);
        }
        if (form == jump_form::rel32) {
            // Thunk to a destination out of B reach of the target, and the B back.
            size += k_abs_branch_size + k_insn_size;
            out.trampoline_range =
                alloc::range_around(target, target + covered, k_b26_reach - size);
        } else {
            // Jump back through x16 if the trampoline ends up out of B reach.
            size += k_abs_branch_size;
            out.trampoline_range = alloc::anywhere;
        }
        out.trampoline_size = size;
        return out;
    }

    auto plan(const inline_analysis &a, std::uintptr_t destination, const alloc::allocation &t)
        -> std::expected<inline_plan, error> {
        if (a.insn_count == 0 || a.insn_count > k_max_insns || destination == 0 || t.exec == 0 ||
            t.exec % k_insn_size != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        const auto  insns  = std::span {a.insns}.first(a.insn_count);
        std::size_t stolen = 0;
        inline_plan p {.patch_address = a.target};
        emitter     original {p.original};
        for (const auto &i : insns) {
            original.bytes(std::span {i.bytes}.first(i.length));
            stolen += i.length;
        }
        p.patch_size = stolen;

        emitter patch {p.patch};
        emitter tramp {p.trampoline};
        if (a.form == jump_form::abs_indirect) {
            patch.words(encode_abs_branch(destination));
        } else {
            std::uintptr_t to = destination;
            if (!fits_b26(a.target, destination)) {
                tramp.words(encode_abs_branch(destination));
                to = t.exec;
            }
            const auto b = encode_b(a.target, to);
            if (!b) {
                return make_error(errc::ip_relative_out_of_range, a.target);
            }
            patch.word(*b);
        }

        p.original_entry = t.exec + tramp.offset();
        tramp.word(k_bti_jc);
        const auto rel = relocate(insns, t.exec + tramp.offset(), a.allow_scratch_clobber);
        if (!rel) {
            return std::unexpected {rel.error()};
        }
        tramp.bytes(std::span {rel->code}.first(rel->size));

        const std::uintptr_t resume    = a.target + stolen;
        const std::uintptr_t jump_back = t.exec + tramp.offset();
        bool                 back_abs  = false;
        if (const auto b = encode_b(jump_back, resume)) {
            tramp.word(*b);
        } else if (a.allow_scratch_clobber) {
            tramp.words(encode_abs_branch(resume));
            back_abs = true;
        } else {
            return make_error(errc::ip_relative_out_of_range, a.target);
        }
        if (tramp.offset() > t.size) {
            return make_error(errc::not_enough_space, t.exec);
        }
        p.trampoline_size = tramp.offset();

        std::ranges::copy(std::span {rel->maps}.first(rel->map_count), p.maps.begin());
        p.map_count = rel->map_count;

        const auto back = [&](std::uintptr_t from, std::uintptr_t to) -> void {
            // Bounded by the static_asserts above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.back_maps[p.back_count++] = threads::ip_map {.from = from, .to = to};
        };
        // A thread on the destination thunk or the BTI has not run any stolen instruction.
        if (p.original_entry != t.exec) {
            back(t.exec, a.target);
            back(t.exec + k_insn_size, a.target);
        }
        back(p.original_entry, a.target);
        for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
            back(m.from, m.to);
        }
        back(jump_back, resume);
        if (back_abs) {
            back(jump_back + k_insn_size, resume);
        }
        // A thread between the LDR x16 and the BR x16 of the patch has run none of the original
        // instructions; once they are restored it must restart at the target, not run the
        // second one alone. x16 is dead there.
        if (a.form == jump_form::abs_indirect) {
            back(a.target + k_insn_size, a.target);
        }
        return p;
    }
} // namespace shng::detail::arm64
