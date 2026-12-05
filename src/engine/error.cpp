#include <cstddef>

#include <utility>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/policy/patch.hpp>

namespace shng {
    auto to_string(errc code) -> std::string_view {
        switch (code) {
            case errc::bad_allocation:
                return "bad_allocation";
            case errc::no_memory_in_range:
                return "no_memory_in_range";
            case errc::failed_to_query:
                return "failed_to_query";
            case errc::failed_to_protect:
                return "failed_to_protect";
            case errc::failed_to_write:
                return "failed_to_write";
            case errc::failed_to_decode:
                return "failed_to_decode";
            case errc::unsupported_instruction:
                return "unsupported_instruction";
            case errc::ip_relative_out_of_range:
                return "ip_relative_out_of_range";
            case errc::not_enough_space:
                return "not_enough_space";
            case errc::thread_freeze_failed:
                return "thread_freeze_failed";
            case errc::invalid_argument:
                return "invalid_argument";
            case errc::not_enabled:
                return "not_enabled";
            case errc::already_enabled:
                return "already_enabled";
            case errc::not_supported:
                return "not_supported";
        }
        return "unknown";
    }

    auto to_string(jump_form form) -> std::string_view {
        switch (form) {
            case jump_form::rel32:
                return "rel32";
            case jump_form::abs_indirect:
                return "abs_indirect";
            case jump_form::hot_patch:
                return "hot_patch";
        }
        return "unknown";
    }
} // namespace shng
