#pragma once

#include <cstddef>
#include <cstdint>

#include <span>
#include <utility>

namespace shng::test {
    /// RWX copy of a byte sequence, freed on destruction.
    class code_buffer {
      public:
        code_buffer() = default;
        code_buffer(std::uintptr_t address, std::size_t size) : address_(address), size_(size) {}
        code_buffer(const code_buffer &)                     = delete;
        auto operator=(const code_buffer &) -> code_buffer & = delete;
        code_buffer(code_buffer &&other) noexcept
            : address_(std::exchange(other.address_, 0)),
              size_(std::exchange(other.size_, 0)) {}
        auto operator=(code_buffer &&other) noexcept -> code_buffer & {
            if (this != &other) {
                reset();
                address_ = std::exchange(other.address_, 0);
                size_    = std::exchange(other.size_, 0);
            }
            return *this;
        }
        ~code_buffer() { reset(); }

        [[nodiscard]] auto address() const -> std::uintptr_t { return address_; }
        [[nodiscard]] auto size() const -> std::size_t { return size_; }

        template<class Fn>
        [[nodiscard]] auto as() const -> Fn * {
            return reinterpret_cast<Fn *>(address_);
        }

      private:
        void reset();

        std::uintptr_t address_ {};
        std::size_t    size_ {};
    };

    /// Returns an empty buffer if allocation fails.
    auto make_code(std::span<const std::uint8_t> bytes) -> code_buffer;

    /// Like make_code, but at least `distance` and at most about `distance` + 64 MiB away
    /// from `from`, trying above and below in 1 MiB steps; an empty buffer if nothing could be
    /// mapped there. `size` bytes (rounded up to the page) are mapped, at least enough for `bytes`.
    auto make_code_away(std::uintptr_t                from,
                        std::uintptr_t                distance,
                        std::span<const std::uint8_t> bytes,
                        std::size_t                   size = 0) -> code_buffer;
} // namespace shng::test
