#pragma once

#include <cstdint>

#include <array>
#include <expected>
#include <string_view>

#include <safetyhook-ng/config.hpp>

namespace shng {
    /// Failure categories reported by every fallible operation.
    enum class errc : std::uint8_t {
        bad_allocation,
        no_memory_in_range,
        failed_to_query,
        failed_to_protect,
        failed_to_write,
        failed_to_decode,
        unsupported_instruction,
        ip_relative_out_of_range,
        not_enough_space,
        thread_freeze_failed,
        invalid_argument,
        not_enabled,
        already_enabled,
        /// The OS or CPU cannot provide what was asked for, such as a hardware breakpoint.
        not_supported,
    };

    /// Defined in policy/patch.hpp.
    enum class jump_form : std::uint8_t;

    /// One patch form that was tried and the reason it was rejected.
    struct attempt {
        jump_form      form {};
        errc           code {};
        std::uintptr_t address {};
    };

    /// What a fallible operation reports. When a hook tries several jump forms and every one
    /// fails, `code`, `address` and `os_code` describe the last failure and `attempts` lists
    /// each form tried; any other failure leaves `attempt_count` at 0.
    struct error {
        errc code {};
        /// Instruction or region the failure is about, 0 if none.
        std::uintptr_t address {};
        /// GetLastError, NTSTATUS or errno, 0 if none.
        std::uint32_t os_code {};
        /// The first `attempt_count` entries are the forms tried, in order.
        std::array<attempt, 4> attempts {};
        /// Number of valid entries in `attempts`. Saturates at 4 when more forms were tried.
        std::uint8_t attempt_count {};
    };

    /// Stable, human-readable name of an error code.
    SHNG_API auto to_string(errc code) -> std::string_view;

    /// Name of a jump form, spelled as its enumerator.
    SHNG_API auto to_string(jump_form form) -> std::string_view;

    [[nodiscard]] inline auto
        make_error(errc code, std::uintptr_t address = 0, std::uint32_t os_code = 0)
            -> std::unexpected<error> {
        return std::unexpected<error> {
            std::in_place,
            error {.code = code, .address = address, .os_code = os_code}};
    }
} // namespace shng
