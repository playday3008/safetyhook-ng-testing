#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <expected>
#include <string_view>

#include <safetyhook-ng/error.hpp>

namespace shng::detail::pe {
    /// One data directory entry, already checked to lie inside the image.
    struct directory {
        std::uint32_t rva;
        std::uint32_t size;
    };

    /// A mapped PE image whose headers were validated. Every read through it is bounds-checked
    /// against SizeOfImage and checked to be in readable memory, so a malformed image gives
    /// errc::invalid_argument instead of a fault.
    struct image {
        std::uintptr_t            base {};
        std::uint32_t             size {};
        std::array<directory, 16> dirs {};
        std::uint32_t             dir_count {};
        /// Last region seen readable, so consecutive reads in one section query memory once.
        std::uintptr_t readable_lo {};
        std::uintptr_t readable_hi {};
    };

    /// Validates the DOS and NT headers at `base` for the native machine and optional header
    /// magic. Fails with errc::invalid_argument for a null base, unreadable headers, bad
    /// signatures, another architecture or a SizeOfImage that wraps the address space.
    auto open(std::uintptr_t base) -> std::expected<image, error>;

    /// Data directory `index`; errc::invalid_argument if it is absent, empty or not inside the
    /// image.
    auto data_directory(const image &img, std::size_t index) -> std::expected<directory, error>;

    /// Address of `length` bytes at `rva`; errc::invalid_argument if they are not all inside
    /// the image and readable.
    auto at(image &img, std::uint64_t rva, std::size_t length)
        -> std::expected<std::uintptr_t, error>;

    /// The NUL-terminated string at `rva`; errc::invalid_argument if it runs off the image.
    auto string_at(image &img, std::uint64_t rva) -> std::expected<std::string_view, error>;

    /// Copies the T at `rva`, which need not be aligned.
    template<class T>
    auto read(image &img, std::uint64_t rva) -> std::expected<T, error> {
        const auto address = at(img, rva, sizeof(T));
        if (!address) {
            return std::unexpected {address.error()};
        }
        T out {};
        std::memcpy(&out, reinterpret_cast<const void *>(*address), sizeof(T));
        return out;
    }
} // namespace shng::detail::pe
