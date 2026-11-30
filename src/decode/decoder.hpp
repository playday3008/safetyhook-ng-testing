#pragma once

#include <cstddef>
#include <cstdint>

#include <expected>
#include <span>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/insn.hpp>
#include <safetyhook-ng/error.hpp>

namespace shng::detail::decode {
    enum class isa : std::uint8_t { x86_32, x86_64, aarch64, rv64, arm, thumb };

    /// One Capstone handle. Not thread-safe: decode reuses internal scratch state.
    class decoder {
      public:
        static auto open(isa mode) -> std::expected<decoder, error>;

        /// Decodes one instruction at the start of `bytes`, which lives at `address`.
        /// Never reads past `bytes.size()`.
        [[nodiscard]] auto decode(std::uintptr_t address, std::span<const std::uint8_t> bytes) const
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

#ifdef SHNG_ARCH_X64
    constexpr auto native_isa() -> isa {
        return isa::x86_64;
    }
#elifdef SHNG_ARCH_X86
    constexpr auto native_isa() -> isa {
        return isa::x86_32;
    }
#elifdef SHNG_ARCH_ARM64
    constexpr auto native_isa() -> isa {
        return isa::aarch64;
    }
#elifdef SHNG_ARCH_RV64
    constexpr auto native_isa() -> isa {
        return isa::rv64;
    }
#elifdef SHNG_ARCH_ARM32
    constexpr auto native_isa() -> isa {
        return isa::arm;
    }
#else
#    error "unsupported architecture"
#endif

    /// The ARM32 instruction set at `address`: Thumb when bit 0 is set.
    constexpr auto isa_for(std::uintptr_t address) -> isa {
        return (address & 1U) != 0 ? isa::thumb : isa::arm;
    }
} // namespace shng::detail::decode
