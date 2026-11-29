#include <cstdint>

#include <expected>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "policy/posix/mprotect_core.hpp"

namespace shng::detail::mprotect_core {
    auto kept_prot_at(std::uintptr_t /*address*/, os::access /*prot*/)
        -> std::expected<kept_prot, error> {
        // FreeBSD has no protection bit beyond read, write and execute for mprotect to drop.
        return kept_prot {.bits = 0, .end = ~std::uintptr_t {0}};
    }
} // namespace shng::detail::mprotect_core
