#include "support/code_buffer.hpp"

#include <cstring>

#include <algorithm>
#include <expected>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/error.hpp>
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
        const auto len  = size == 0 ? page : size;
        const auto rwx  = os::access::read | os::access::write | os::access::execute;
        std::expected<std::uintptr_t, error> mem = make_error(errc::no_memory_in_range);
#ifdef SHNG_ARCH_RV64
        // Hooks that reach with JAL (a mid hook without scratch_register, a call site's thunk)
        // need free memory within +/-1 MiB of the code. qemu-user can pack a mapping between
        // the libraries and the stack with no such room, so a span with that much on each side
        // is reserved, released and the code mapped in its middle.
        constexpr std::size_t room = std::size_t {1} << 20;
        if (const auto span = os::allocate(len + (2 * room), os::access::none)) {
            os::free(*span, len + (2 * room));
            mem = os::allocate_at(*span + room, len, rwx);
        }
#endif
        if (!mem) {
            mem = os::allocate(len, rwx);
        }
        if (!mem) {
            return {};
        }
        std::memcpy(reinterpret_cast<void *>(*mem), bytes.data(), bytes.size());
        os::flush_icache(*mem, bytes.size());
        return code_buffer {*mem, len};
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
