#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <expected>
#include <span>

#include <shng/config.hpp>
#include <shng/detail/engine.hpp>
#include <shng/error.hpp>

#include "engine/breakpoint_registry.hpp"

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
#    include "arch/x86/breakpoint.hpp"
#elifdef SHNG_ARCH_ARM64
#    include "arch/arm64/breakpoint.hpp"
#    include "arch/arm64/jumps.hpp"
#    include "decode/decoder.hpp"
#    include "engine/readable.hpp"
#elifdef SHNG_ARCH_RV64
#    include <optional>

#    include "arch/rv64/breakpoint.hpp"
#    include "arch/rv64/jumps.hpp"
#    include "decode/decoder.hpp"
#    include "engine/readable.hpp"
#elifdef SHNG_ARCH_ARM32
#    include "arch/arm32/breakpoint.hpp"
#    include "arch/arm32/jumps.hpp"
#    include "arch/arm32/relocate.hpp"
#    include "decode/decoder.hpp"
#    include "engine/readable.hpp"
#endif

namespace shng::detail {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        return x86::analyze_breakpoint(target);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        return x86::plan_breakpoint(a, slot);
    }
#elifdef SHNG_ARCH_ARM64
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0 || target % arm64::k_insn_size != 0) {
            return make_error(errc::invalid_argument, target);
        }
        if (readable(target, arm64::k_insn_size) != arm64::k_insn_size) {
            return make_error(errc::failed_to_query, target);
        }
        std::array<std::uint8_t, arm64::k_insn_size> word {};
        std::memcpy(word.data(), reinterpret_cast<const void *>(target), word.size());
        auto dec = decode::decoder::open(decode::isa::aarch64);
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        const auto i = dec->decode(target, std::span {word});
        if (!i) {
            return std::unexpected {i.error()};
        }
        return arm64::analyze_breakpoint(*i);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        return arm64::plan_breakpoint(a, slot);
    }
#elifdef SHNG_ARCH_RV64
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0 || target % rv64::k_c_insn_size != 0) {
            return make_error(errc::invalid_argument, target);
        }
        // The instruction and the one after it, the possible partner of an AUIPC.
        std::array<std::uint8_t, 2 * rv64::k_insn_size> window {};
        const std::size_t                               avail = readable(target, window.size());
        if (avail < rv64::k_c_insn_size) {
            return make_error(errc::failed_to_query, target);
        }
        std::memcpy(window.data(), reinterpret_cast<const void *>(target), avail);
        const std::span bytes = std::span {window}.first(avail);
        auto            dec   = decode::decoder::open(decode::isa::rv64);
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        const auto i = dec->decode(target, bytes);
        if (!i) {
            return std::unexpected {i.error()};
        }
        // Unreadable or undecodable: no partner, as for an inline hook.
        std::optional<decode::insn> next;
        if (avail > i->length) {
            if (auto n = dec->decode(target + i->length, bytes.subspan(i->length))) {
                next = *n;
            }
        }
        return rv64::analyze_breakpoint(*i, next ? &*next : nullptr);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        return rv64::plan_breakpoint(a, slot);
    }
#elifdef SHNG_ARCH_ARM32
    namespace {
        /// The literal bytes a load at `i` reads, as they are now: nothing is patched yet.
        auto literals_of(const decode::insn &i)
            -> std::expected<std::span<const std::uint8_t>, error> {
            const auto window = arm32::literal_window_of(std::span {&i, 1});
            if (window.size != 0 && readable(window.address, window.size) != window.size) {
                return make_error(errc::failed_to_query, window.address);
            }
            return std::span {reinterpret_cast<const std::uint8_t *>(window.address), window.size};
        }
    } // namespace

    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        // Bit 0 selects the instruction set; the code starts at the address without it.
        const bool           thumb = (target & 1U) != 0;
        const std::uintptr_t at    = target & ~std::uintptr_t {1};
        if (at == 0 || (!thumb && at % arm32::k_a32_size != 0)) {
            return make_error(errc::invalid_argument, target);
        }
        std::array<std::uint8_t, arm32::k_a32_size> bytes {};
        const std::size_t                           avail = readable(at, bytes.size());
        if (avail < (thumb ? arm32::k_t16_size : arm32::k_a32_size)) {
            return make_error(errc::failed_to_query, target);
        }
        std::memcpy(bytes.data(), reinterpret_cast<const void *>(at), avail);
        auto dec = decode::decoder::open(thumb ? decode::isa::thumb : decode::isa::arm);
        if (!dec) {
            return std::unexpected {dec.error()};
        }
        const auto i = dec->decode(at, std::span {bytes}.first(avail));
        if (!i) {
            return std::unexpected {i.error()};
        }
        const auto literals = literals_of(*i);
        if (!literals) {
            return std::unexpected {literals.error()};
        }
        return arm32::analyze_breakpoint(*i, *literals);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation &slot)
        -> std::expected<breakpoint_plan, error> {
        const auto literals = literals_of(a.insn);
        if (!literals) {
            return std::unexpected {literals.error()};
        }
        return arm32::plan_breakpoint(a, slot, *literals);
    }
#else
    auto analyze_breakpoint(std::uintptr_t target) -> std::expected<breakpoint_analysis, error> {
        if (target == 0) {
            return make_error(errc::invalid_argument, target);
        }
        return make_error(errc::not_supported, target);
    }

    auto plan_breakpoint(const breakpoint_analysis &a, const alloc::allocation & /*slot*/)
        -> std::expected<breakpoint_plan, error> {
        return make_error(errc::not_supported, a.target);
    }
#endif
} // namespace shng::detail

namespace shng::detail::bp {
#if !defined(SHNG_ARCH_X86) && !defined(SHNG_ARCH_X64)
    namespace {
        /// The `T` at `offset` in `bytes`, which holds it.
        template<class T>
        auto load(std::span<const std::uint8_t> bytes, std::size_t offset) -> T {
            T v {};
            std::memcpy(&v, bytes.subspan(offset, sizeof(T)).data(), sizeof(T));
            return v;
        }
    } // namespace
#endif

    auto is_trap([[maybe_unused]] std::uintptr_t                address,
                 [[maybe_unused]] std::span<const std::uint8_t> bytes) -> bool {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        return !bytes.empty() && bytes.front() == x86::k_trap_opcode;
#elifdef SHNG_ARCH_ARM64
        // Any BRK, the hooks' and everybody else's: each one traps the same way.
        return bytes.size() >= sizeof(std::uint32_t) &&
               arm64::is_brk(load<std::uint32_t>(bytes, 0));
#elifdef SHNG_ARCH_RV64
        // EBREAK or C.EBREAK, the hooks' and everybody else's. The second halfword counts only
        // once the first says the instruction is 32 bits long.
        if (bytes.size() < sizeof(std::uint16_t)) {
            return false;
        }
        const auto h = load<std::uint16_t>(bytes, 0);
        if (h != (rv64::k_ebreak & 0xFFFFU)) {
            return h == rv64::k_c_ebreak;
        }
        return bytes.size() >= 2 * sizeof(h) &&
               rv64::is_ebreak(h, load<std::uint16_t>(bytes, sizeof(h)));
#elifdef SHNG_ARCH_ARM32
        // Any UDF, the hooks' and everybody else's, read in the state bit 0 names: each one
        // traps the same way. The second halfword of a T32 one counts only once the first
        // says the instruction is 32 bits long.
        if ((address & 1U) == 0) {
            return bytes.size() >= sizeof(std::uint32_t) &&
                   arm32::is_udf_a32(load<std::uint32_t>(bytes, 0));
        }
        if (bytes.size() < sizeof(std::uint16_t)) {
            return false;
        }
        const auto h = load<std::uint16_t>(bytes, 0);
        if (arm32::is_udf_t16(h)) {
            return true;
        }
        if (!arm32::is_udf_t32(h, 0xA000U)) {
            return false;
        }
        return bytes.size() >= 2 * sizeof(h) &&
               arm32::is_udf_t32(h, load<std::uint16_t>(bytes, sizeof(h)));
#else
        return false;
#endif
    }

    auto is_trap(std::uintptr_t address) -> bool {
        std::array<std::uint8_t, 4> bytes {};
        const std::size_t           n = peek(trap_code(address), bytes);
        return is_trap(address, std::span<const std::uint8_t> {bytes}.first(n));
    }

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
    auto is_two_byte_int3(std::span<const std::uint8_t> before_and_at) -> bool {
        return before_and_at.size() == 2 && before_and_at.front() == x86::k_int_n_opcode &&
               before_and_at.back() == x86::k_int_n_imm3;
    }

    auto is_two_byte_int3_at(std::uintptr_t address) -> bool {
        const std::size_t           lead = (address & (k_min_page - 1)) != 0 ? 1 : 0;
        std::array<std::uint8_t, 2> bytes {};
        const std::size_t           n = peek(address - lead, std::span {bytes}.first(lead + 1));
        return is_two_byte_int3(std::span<const std::uint8_t> {bytes}.first(n));
    }
#endif

#if defined(SHNG_DETAIL_BP_RETURN_TRAPS) && defined(SHNG_ARCH_RV64)
    auto return_literal(std::uintptr_t address) -> std::uintptr_t {
        // A return trap is 16-aligned, so its 16 bytes lie in the page of the EBREAK.
        if (address % rv64::k_return_trap_align != 0) {
            return 0;
        }
        std::array<std::uint8_t, rv64::k_return_trap_size> bytes {};
        if (peek(address, bytes) != bytes.size()) {
            return 0;
        }
        if (load<std::uint32_t>(bytes, 0) != rv64::k_ebreak ||
            load<std::uint32_t>(bytes, rv64::k_insn_size) != rv64::k_return_marker) {
            return 0;
        }
        return static_cast<std::uintptr_t>(load<std::uint64_t>(bytes, 8));
    }
#elifdef SHNG_DETAIL_BP_RETURN_TRAPS
    auto return_literal(std::uintptr_t address) -> std::uintptr_t {
        // The return trap's BRK is also every other one's, which may end a mapping.
        std::array<std::uint8_t, arm64::k_return_trap_size> bytes {};
        if (peek(address, bytes) != bytes.size()) {
            return 0;
        }
        if (load<std::uint32_t>(bytes, 0) != arm64::brk(arm64::k_return_imm) ||
            load<std::uint32_t>(bytes, arm64::k_insn_size) != arm64::k_return_marker) {
            return 0;
        }
        return static_cast<std::uintptr_t>(load<std::uint64_t>(bytes, 8));
    }
#endif
} // namespace shng::detail::bp
