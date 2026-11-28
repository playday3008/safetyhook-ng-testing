#include "support/code_buffer.hpp"

#include <cstring>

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
} // namespace shng::test
