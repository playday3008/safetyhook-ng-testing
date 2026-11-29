#include "support/code_buffer.hpp"

#include <cstring>

#include <algorithm>

#include <safetyhook-ng/os.hpp>

namespace shng::test {
    void code_buffer::reset() {
        if (address_ != 0) {
            os::free(address_, size_);
        }
        address_ = 0;
        size_    = 0;
    }

    auto make_code(std::span<const std::uint8_t> bytes) -> code_buffer {
        const auto page = os::info().page_size;
        const auto size = (bytes.size() + page - 1) / page * page;
        auto       mem  = os::allocate(size == 0 ? page : size,
                                       os::access::read | os::access::write | os::access::execute);
        if (!mem) {
            return {};
        }
        std::memcpy(reinterpret_cast<void *>(*mem), bytes.data(), bytes.size());
        os::flush_icache(*mem, bytes.size());
        return code_buffer {*mem, size == 0 ? page : size};
    }

    auto make_code_away(std::uintptr_t                from,
                        std::uintptr_t                distance,
                        std::span<const std::uint8_t> bytes,
                        std::size_t                   size) -> code_buffer {
        const auto    &info = os::info();
        const auto     rwx  = os::access::read | os::access::write | os::access::execute;
        constexpr auto step = std::uintptr_t {1} << 20;
        const auto     gran = info.allocation_granularity;
        const auto     page = info.page_size;
        const auto     len  = (std::max(size, bytes.size()) + page - 1) / page * page;
        constexpr auto max  = ~std::uintptr_t {0};
        for (std::uintptr_t n = 0; n < 64; ++n) {
            const std::uintptr_t off = distance + (n * step);
            // Rounding up keeps the mapping at least `distance` above `from`, rounding down
            // keeps its end at least `distance` below it.
            const std::uintptr_t up =
                from < max - off - gran - len ? (from + off + gran - 1) / gran * gran : 0;
            const std::uintptr_t down = from > off + len ? (from - off - len) / gran * gran : 0;
            for (const std::uintptr_t want : {up, down}) {
                if (want == 0 || want < info.min_address || want + len > info.max_address) {
                    continue;
                }
                if (const auto got = os::allocate_at(want, len, rwx)) {
                    if (!bytes.empty()) {
                        std::memcpy(reinterpret_cast<void *>(*got), bytes.data(), bytes.size());
                        os::flush_icache(*got, bytes.size());
                    }
                    return code_buffer {*got, len};
                }
            }
        }
        return {};
    }
} // namespace shng::test
