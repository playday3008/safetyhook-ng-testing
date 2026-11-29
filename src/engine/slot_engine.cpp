#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>

#include <safetyhook-ng/detail/slot.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::detail {
    namespace {
        template<class T>
        auto cas(std::uintptr_t slot, T expected, T desired, const slot_io &io)
            -> std::expected<bool, error> {
            if (slot == 0 || slot % std::atomic_ref<T>::required_alignment != 0) {
                return make_error(errc::invalid_argument, slot);
            }
            // Write is added to the current protection rather than replacing it, so a slot that
            // shares a page with code never loses execute while it is written.
            const auto region = os::query(slot);
            if (!region) {
                return std::unexpected {region.error()};
            }
            if (region->free) {
                return make_error(errc::invalid_argument, slot);
            }
            const auto token =
                io.protect(slot, sizeof(T), region->prot | os::access::read | os::access::write);
            if (!token) {
                return std::unexpected {token.error()};
            }
            const bool swapped =
                std::atomic_ref<T> {*reinterpret_cast<T *>(slot)}.compare_exchange_strong(
                    expected,
                    desired,
                    std::memory_order_release,
                    std::memory_order_relaxed);
            io.restore(*token);
            return swapped;
        }
    } // namespace

    auto slot_load(std::uintptr_t slot, std::size_t width) -> std::expected<std::uintptr_t, error> {
        if (slot == 0 || (width != sizeof(std::uint32_t) && width != sizeof(std::uintptr_t)) ||
            slot % width != 0) {
            return make_error(errc::invalid_argument, slot);
        }
        const auto region = os::query(slot);
        if (!region) {
            return std::unexpected {region.error()};
        }
        // A naturally aligned word never crosses a page, so the region holding its first byte
        // holds all of it.
        if (region->free || !os::has(region->prot, os::access::read)) {
            return make_error(errc::invalid_argument, slot);
        }
        if (width == sizeof(std::uint32_t)) {
            return std::atomic_ref<std::uint32_t> {*reinterpret_cast<std::uint32_t *>(slot)}.load(
                std::memory_order_acquire);
        }
        return std::atomic_ref<std::uintptr_t> {*reinterpret_cast<std::uintptr_t *>(slot)}.load(
            std::memory_order_acquire);
    }

    auto slot_cas(std::uintptr_t slot,
                  std::uintptr_t expected,
                  std::uintptr_t desired,
                  const slot_io &io) -> std::expected<bool, error> {
        return cas(slot, expected, desired, io);
    }

    auto slot_cas32(std::uintptr_t slot,
                    std::uint32_t  expected,
                    std::uint32_t  desired,
                    const slot_io &io) -> std::expected<bool, error> {
        return cas(slot, expected, desired, io);
    }
} // namespace shng::detail
