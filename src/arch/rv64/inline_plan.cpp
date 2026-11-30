#include "arch/rv64/inline_plan.hpp"

#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <expected>
#include <span>
#include <tuple>

#include "arch/rv64/jumps.hpp"
#include "arch/rv64/relocate.hpp"
#include "decode/decoder.hpp"

namespace shng::detail::rv64 {
    namespace {
        using decode::kind;

        constexpr std::size_t k_max_insns = std::tuple_size_v<decltype(inline_analysis::insns)>;
        constexpr std::size_t k_tramp_cap = std::tuple_size_v<decltype(inline_plan::trampoline)>;
        constexpr std::size_t k_back_cap  = std::tuple_size_v<decltype(inline_plan::back_maps)>;

        /// AUIPC reach for the trampoline, kept a page inside fits_pcrel32's
        /// [-2 GiB - 2 KiB, +2 GiB - 2 KiB).
        constexpr std::uintptr_t k_pcrel_limit = (std::uintptr_t {1} << 31) - 0x1000;
        /// JAL reach, [-1 MiB, +1 MiB) in even steps.
        constexpr std::uintptr_t k_jal_limit = (std::uintptr_t {1} << 20) - 2;

        /// Executed instructions of the destination thunk and of an absolute jump back.
        constexpr std::size_t k_abs_jump_insns = 3;
        /// Words of the patch past the first that run before its jump: the JALR of rel32, the LD
        /// and JALR of abs_indirect.
        constexpr std::size_t k_max_patch_ahead = 2;

        // The rel32 patch with a scratch register (8 bytes) steals at most four instructions;
        // its widest trampoline and ip maps fit any inline_plan, so only abs_indirect, which may
        // steal eight, is checked at run time.
        static_assert(k_abs_jump_max + (4 * k_max_insn_expansion) + (2 * k_insn_size) <=
                      k_tramp_cap);
        static_assert(k_abs_jump_insns + (4 * k_max_back_per_insn) + 2 + 1 <= k_back_cap);
        static_assert(k_max_insns <= std::tuple_size_v<decltype(inline_plan::maps)>);
        static_assert(k_max_insns <= k_max_reloc_insns);
        // abs_indirect covers at most 26 bytes plus the 2 a final 32-bit instruction overhangs.
        static_assert(k_abs_jump_max + 2 <= std::tuple_size_v<decltype(inline_plan::patch)>);
        static_assert(k_abs_jump_max + 2 <= std::tuple_size_v<decltype(inline_plan::original)>);

        auto relocated_bound(const decode::insn &i) -> std::size_t {
            switch (i.kind) {
                case kind::plain:
                case kind::ret:
                case kind::indirect_branch:
                    return i.length;
                default:
                    return k_max_insn_expansion;
            }
        }

        auto back_bound(const decode::insn &i) -> std::size_t {
            switch (i.kind) {
                case kind::plain:
                case kind::ret:
                case kind::indirect_branch:
                    return 1;
                default:
                    return k_max_back_per_insn;
            }
        }

        /// Appends to a fixed buffer; callers size the output before writing.
        class emitter {
          public:
            explicit emitter(std::span<std::uint8_t> out) : out_(out) {}

            auto bytes(std::span<const std::uint8_t> b) -> void {
                std::ranges::copy(b, out_.begin() + static_cast<std::ptrdiff_t>(off_));
                off_ += b.size();
            }

            auto u32(std::uint32_t w) -> void {
                // Bounded by the sizes checked before emitting.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                code_writer {out_.data() + off_}.u32(w);
                off_ += k_insn_size;
            }

            auto pad(std::size_t n) -> void {
                // Bounded by the sizes checked before emitting.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                code_writer {out_.data() + off_}.pad(n);
                off_ += n;
            }

            auto abs(const abs_jump &j) -> void { bytes(std::span {j.bytes}.first(j.size)); }

            [[nodiscard]] auto offset() const -> std::size_t { return off_; }

          private:
            std::span<std::uint8_t> out_;
            std::size_t             off_ {};
        };

        /// The jump back from `from` to `to`: JAL x0 when it reaches, else through `reg`.
        enum class back_form : std::uint8_t { jal, pcrel, abs };

        auto back_form_of(std::uintptr_t from, std::uintptr_t to, std::uint8_t reg)
            -> std::expected<back_form, error> {
            if (fits_jal(from, to)) {
                return back_form::jal;
            }
            if (reg == 0) {
                return make_error(errc::ip_relative_out_of_range, from);
            }
            return fits_pcrel32(from, to) ? back_form::pcrel : back_form::abs;
        }
    } // namespace

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto analyze(std::uintptr_t                target,
                 jump_form                     form,
                 std::uint8_t                  scratch_register,
                 patch_site                    site,
                 std::span<const std::uint8_t> code) -> std::expected<inline_analysis, error> {
        const bool reserved = scratch_register >= 2 && scratch_register <= 4;
        if (target == 0 || target % k_c_insn_size != 0 || form == jump_form::hot_patch ||
            reserved || scratch_register > k_t6) {
            return make_error(errc::invalid_argument, target);
        }
        const bool   entry = site == patch_site::function_entry;
        std::uint8_t s     = scratch_register;
        if (s == 0 && entry) {
            s = k_t1;
        }

        std::size_t need = 0;
        if (form == jump_form::abs_indirect) {
            // The absolute form needs a register to load its literal into.
            if (s == 0) {
                return make_error(errc::ip_relative_out_of_range, target);
            }
            need = abs_jump_size(target);
        } else {
            need = s != 0 ? 2 * k_insn_size : k_insn_size;
        }
        if (code.empty()) {
            return make_error(errc::failed_to_query, target);
        }

        auto dec = decode::decoder::open(decode::isa::rv64);
        if (!dec) {
            return std::unexpected {dec.error()};
        }

        inline_analysis out {.target = target, .form = form, .patch_size = need, .scratch = s};
        std::size_t     covered = 0;
        while (covered < need) {
            if (covered >= code.size()) {
                return make_error(errc::failed_to_query, target + covered);
            }
            if (out.insn_count == k_max_insns) {
                return make_error(errc::not_enough_space, target + covered);
            }
            const auto rest = code.subspan(covered);
            // The readable bytes end partway through this instruction: its length comes from
            // the low bits of its first halfword (11 means 32-bit).
            if (rest.size() < k_c_insn_size ||
                (rest.size() < k_insn_size && (rest.front() & 3U) == 3U)) {
                return make_error(errc::failed_to_query, target + covered);
            }
            const auto i = dec->decode(target + covered, rest);
            if (!i) {
                return std::unexpected {i.error()};
            }
            // Index bounded by the capacity guard above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            out.insns[out.insn_count++] = *i;
            covered += i->length;
            // The bytes after a flow end may belong to something else, such as a literal or the
            // next function.
            if (covered < need && i->ends_flow) {
                return make_error(errc::not_enough_space, i->address);
            }
        }
        // The possible partner of a final AUIPC. Undecodable bytes mean no partner.
        if (covered < code.size()) {
            if (const auto n = dec->decode(target + covered, code.subspan(covered))) {
                out.next = *n;
            }
        }

        const auto insns = std::span {out.insns}.first(out.insn_count);
        if (s != 0) {
            // t3..t6 are dead only at an entry patched through the default t1; a register the
            // user names is the only one known dead where they name it.
            out.resume_scratch = pick_scratch(insns, s, entry && scratch_register == 0);
            if (out.resume_scratch == 0) {
                return make_error(errc::unsupported_instruction, target);
            }
        }

        std::size_t size = 0;
        std::size_t back = 0;
        for (const auto &i : insns) {
            size += relocated_bound(i);
            back += back_bound(i);
        }
        std::uintptr_t reach = 0;
        if (form == jump_form::abs_indirect) {
            size += k_abs_jump_max;
            back += k_abs_jump_insns + k_max_patch_ahead;
            out.trampoline_range = alloc::anywhere;
        } else if (s != 0) {
            // The destination thunk, and the AUIPC/JALR back.
            size += k_abs_jump_max + (2 * k_insn_size);
            back += k_abs_jump_insns + 2 + 1;
            reach = k_pcrel_limit - size;
        } else {
            size += k_insn_size;
            back += 1;
            reach = k_jal_limit - size;
        }
        if (size > k_tramp_cap || back > k_back_cap) {
            return make_error(errc::not_enough_space, target);
        }
        out.trampoline_size = size;

        if (reach != 0) {
            out.trampoline_range = alloc::range_around(target, target + covered, reach);
            // Without R, a relocated jump or branch to outside the stolen bytes is a JAL, so
            // its target must be in JAL reach of the whole trampoline too.
            if (s == 0) {
                for (const auto &i : insns) {
                    if (i.kind == kind::rel_jump || i.kind == kind::cond_jump) {
                        const auto r            = alloc::range_around(i.target, i.target, reach);
                        out.trampoline_range.lo = std::max(out.trampoline_range.lo, r.lo);
                        out.trampoline_range.hi = std::min(out.trampoline_range.hi, r.hi);
                    }
                }
                if (out.trampoline_range.lo >= out.trampoline_range.hi) {
                    return make_error(errc::ip_relative_out_of_range, target);
                }
            }
        }
        return out;
    }

    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto plan(const inline_analysis &a, std::uintptr_t destination, const alloc::allocation &t)
        -> std::expected<inline_plan, error> {
        if (a.insn_count == 0 || a.insn_count > k_max_insns || destination == 0 || t.exec == 0 ||
            t.exec % k_c_insn_size != 0) {
            return make_error(errc::invalid_argument, a.target);
        }
        const auto           insns  = std::span {a.insns}.first(a.insn_count);
        const std::uintptr_t target = a.target;
        const std::uint8_t   s      = a.scratch;
        std::size_t          stolen = 0;
        inline_plan          p {.patch_address = target};
        emitter              original {p.original};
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
            patch.abs(encode_abs_jump(target, s, destination));
            ahead = 2;
        } else if (s != 0) {
            std::uintptr_t to = destination;
            if (!fits_pcrel32(target, destination)) {
                tramp.abs(encode_abs_jump(t.exec, s, destination));
                to = t.exec;
            }
            if (!fits_pcrel32(target, to)) {
                return make_error(errc::ip_relative_out_of_range, target);
            }
            for (const std::uint32_t w : encode_auipc_jalr(target, to, s, k_x0)) {
                patch.u32(w);
            }
            ahead = 1;
        } else {
            // No register to reach a thunk through: the destination itself must be in reach.
            const auto j = encode_jal(target, destination, k_x0);
            if (!j) {
                return make_error(errc::ip_relative_out_of_range, target);
            }
            patch.u32(*j);
        }
        if (patch.offset() > stolen) {
            return make_error(errc::invalid_argument, target);
        }
        // Not executed; C.NOP only for an odd halfword, which a stolen compressed instruction
        // left, so RVC is present.
        patch.pad(stolen - patch.offset());

        const std::size_t thunk  = tramp.offset();
        p.original_entry         = t.exec + thunk;
        const decode::insn *next = a.next.length != 0 ? &a.next : nullptr;
        const auto          rel  = relocate(insns, next, p.original_entry, a.resume_scratch);
        if (!rel) {
            return std::unexpected {rel.error()};
        }

        const std::uintptr_t resume    = target + stolen;
        const std::uintptr_t jump_back = p.original_entry + rel->size;
        const auto           bf        = back_form_of(jump_back, resume, a.resume_scratch);
        if (!bf) {
            return make_error(errc::ip_relative_out_of_range, target);
        }
        std::size_t back_size  = k_insn_size;
        std::size_t back_insns = 1;
        if (*bf == back_form::pcrel) {
            back_size  = 2 * k_insn_size;
            back_insns = 2;
        } else if (*bf == back_form::abs) {
            back_size  = abs_jump_size(jump_back);
            back_insns = k_abs_jump_insns;
        }
        const std::size_t total = thunk + rel->size + back_size;
        if (total > t.size || total > k_tramp_cap) {
            return make_error(errc::not_enough_space, t.exec);
        }
        const std::size_t thunk_insns = thunk != 0 ? k_abs_jump_insns : 0;
        if (thunk_insns + rel->back_count + back_insns + ahead > k_back_cap) {
            return make_error(errc::not_enough_space, target);
        }

        tramp.bytes(std::span {rel->code}.first(rel->size));
        switch (*bf) {
            case back_form::jal: {
                const auto j = encode_jal(jump_back, resume, k_x0);
                tramp.u32(*j);
                break;
            }
            case back_form::pcrel:
                for (const std::uint32_t w :
                     encode_auipc_jalr(jump_back, resume, a.resume_scratch, k_x0)) {
                    tramp.u32(w);
                }
                break;
            case back_form::abs:
                tramp.abs(encode_abs_jump(jump_back, a.resume_scratch, resume));
                break;
        }
        p.trampoline_size = tramp.offset();

        std::ranges::copy(std::span {rel->maps}.first(rel->map_count), p.maps.begin());
        p.map_count = rel->map_count;

        const auto back = [&](std::uintptr_t from_ip, std::uintptr_t to_ip) -> void {
            // Bounded by the count checked above.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            p.back_maps[p.back_count++] = threads::ip_map {.from = from_ip, .to = to_ip};
        };
        // A thread on the destination thunk has run only the patch, which wrote the dead s.
        for (std::size_t n = 0; n < thunk_insns; ++n) {
            back(t.exec + (n * k_insn_size), target);
        }
        for (const auto &m : std::span {rel->back_maps}.first(rel->back_count)) {
            back(m.from, m.to);
        }
        for (std::size_t n = 0; n < back_insns; ++n) {
            back(jump_back + (n * k_insn_size), resume);
        }
        // A thread past the patch's first word but before its jump has run only the AUIPC (and
        // LD) into the dead s, and none of the original instructions; once they are restored it
        // restarts at the first.
        for (std::size_t n = 1; n <= ahead; ++n) {
            back(target + (n * k_insn_size), target);
        }
        return p;
    }
} // namespace shng::detail::rv64
