#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng::detail::decode {
    enum class isa : std::uint8_t { x86_32, x86_64 };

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
    };

    /// `kind` says nothing about the immediate width: a 66-prefixed rel16 branch keeps its
    /// rel_* kind with imm_size 2.
    struct insn {
        std::uintptr_t address {};
        std::uint8_t   length {};
        decode::kind   kind {};
        /// Branch target or pc-relative effective address, 0 otherwise.
        std::uintptr_t target {};
        std::uint8_t   disp_offset {};
        std::uint8_t   disp_size {};
        std::uint8_t   imm_offset {};
        std::uint8_t   imm_size {};
        /// x86 condition code 0..15, meaningful for cond_jump only.
        std::uint8_t                 cond {};
        std::array<std::uint8_t, 15> bytes {};
    };

    /// One Capstone handle. Not thread-safe: decode reuses internal scratch state.
    class decoder {
      public:
        static auto open(isa mode) -> std::expected<decoder, error>;

        /// Decodes one instruction at the start of `bytes`, which lives at `address`.
        /// Never reads past `bytes.size()`.
        auto decode(std::uintptr_t address, std::span<const std::uint8_t> bytes) const
            -> std::expected<insn, error>;

        decoder(const decoder &)                     = delete;
        auto operator=(const decoder &) -> decoder & = delete;
        decoder(decoder &&other) noexcept;
        auto operator=(decoder &&other) noexcept -> decoder &;
        ~decoder();

      private:
        decoder(std::size_t handle, void *scratch, isa mode) noexcept
            : handle_(handle),
              scratch_(scratch),
              mode_(mode) {}

        std::size_t handle_ {};
        void       *scratch_ {};
        isa         mode_ {};
    };

    constexpr auto native_isa() -> isa {
#if defined(SHNG_ARCH_X64)
        return isa::x86_64;
#else
        return isa::x86_32;
#endif
    }
} // namespace shng::detail::decode
